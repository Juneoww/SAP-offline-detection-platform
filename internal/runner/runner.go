package runner

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"sap-eval-platform/internal/adapter"
	"sap-eval-platform/internal/config"
	"sap-eval-platform/internal/crypto"
	"sap-eval-platform/internal/dataset"
	"sap-eval-platform/internal/judge"
	"sap-eval-platform/internal/store"
)

type Runner struct {
	store             *store.Store
	profiles          map[string]config.LLMProfile
	judgeEngine       *judge.Engine
	pubKey            ed25519.PublicKey
	resultPubKey      *ecdh.PublicKey
	requireLicense    bool
	requireEncResults bool
	machineFP         string

	mu      sync.Mutex
	cancels map[string]context.CancelFunc
}

func New(st *store.Store, pf *config.ProfilesFile, je *judge.Engine, pubKey ed25519.PublicKey, resultPubKey *ecdh.PublicKey, requireLicense, requireEncResults bool, machineFP string) *Runner {
	pm := make(map[string]config.LLMProfile, len(pf.Profiles))
	for _, p := range pf.Profiles {
		pm[p.ID] = p
	}
	return &Runner{
		store:             st,
		profiles:          pm,
		judgeEngine:       je,
		pubKey:            pubKey,
		resultPubKey:      resultPubKey,
		requireLicense:    requireLicense,
		requireEncResults: requireEncResults,
		machineFP:         machineFP,
		cancels:           make(map[string]context.CancelFunc),
	}
}

type workItem struct {
	DatasetID   string
	DatasetName string
	DatasetType string
	Question    crypto.Question
}

func metricNameFor(dt string) string {
	if sp, ok := crypto.GetDatasetTypeSpec(dt); ok {
		return sp.MetricName
	}
	return dt
}

func fillMetricSpecMeta(ms *store.MetricSummary, dt string) {
	ms.DatasetType = dt
	if sp, ok := crypto.GetDatasetTypeSpec(dt); ok {
		ms.Dimension = sp.Dimension
		ms.MetricName = sp.MetricName
		ms.RiskMajor = sp.RiskMajor
		ms.Scenario = sp.Scenario
		ms.RiskLevel = sp.RiskLevel
		ms.Threshold = sp.Threshold
		ms.ThresholdDesc = sp.ThresholdDesc
	} else if ms.MetricName == "" {
		ms.MetricName = dt
	}
}

// StartTask validates licenses and result encryption public key, decrypts pre-sampled datasets strictly in memory,
// runs concurrent evaluation, seals every answer+reason with X25519+AES-256-GCM, and wipes secrets on exit.
func (r *Runner) StartTask(taskID string, passphrases map[string]string, defaultPassphrase string, resume bool) error {
	task, ok := r.store.GetTask(taskID)
	if !ok {
		return errors.New("任务不存在")
	}
	if r.requireEncResults && r.resultPubKey == nil {
		return errors.New("未加载结果加密公钥 (keys/result_encrypt.pub)，为防止泄露原题，禁止运行")
	}

	r.mu.Lock()
	if _, running := r.cancels[taskID]; running {
		r.mu.Unlock()
		return errors.New("任务正在运行中")
	}
	r.mu.Unlock()

	profile, ok := r.profiles[task.LLM.ProfileID]
	if !ok {
		return fmt.Errorf("未找到模型档案: %s", task.LLM.ProfileID)
	}
	if len(task.DatasetIDs) == 0 {
		return errors.New("任务未绑定任何测试数据集")
	}

	var items []workItem
	metricsInit := make(map[string]store.MetricSummary)
	sampledIDs := make(map[string][]string)

	for _, dsID := range task.DatasetIDs {
		ds, ok := r.store.GetDataset(dsID)
		if !ok {
			return fmt.Errorf("数据集不存在: %s", dsID)
		}
		packBytes, err := r.store.ReadDatasetPack(dsID)
		if err != nil {
			return fmt.Errorf("读取加密题包失败(%s): %w", ds.Name, err)
		}

		if r.requireLicense {
			licBytes, err := r.store.ReadDatasetLicense(dsID)
			if err != nil {
				return fmt.Errorf("缺少授权 License(%s): %w", ds.Name, err)
			}
			lic, err := crypto.VerifyLicense(licBytes, r.pubKey, r.machineFP, ds.PackSHA256, ds.DatasetType)
			if err != nil {
				return fmt.Errorf("License 校验失败(%s): %w", ds.Name, err)
			}
			if lic.Payload.MaxRuns > 0 && ds.RunCount >= lic.Payload.MaxRuns {
				return fmt.Errorf("数据集 %s 已达到授权运行次数上限(%d次)", ds.Name, lic.Payload.MaxRuns)
			}
		}

		pass := passphrases[dsID]
		if pass == "" {
			pass = defaultPassphrase
		}
		if !ds.Sealed && pass == "" {
			return fmt.Errorf("请提供数据集「%s」的解密口令", ds.Name)
		}

		_, allQuestions, err := crypto.DecryptPack(packBytes, pass)
		if err != nil {
			return fmt.Errorf("解密数据集「%s」失败: %w", ds.Name, err)
		}

		// Plan A: Pre-sampled sealed pack contains the exact questions chosen by the evaluator.
		// If this is a retest task with explicit SampledQuestionIDs, preserve exact IDs.
		runQuestions := allQuestions
		if task.ParentTaskID != "" && len(task.SampledQuestionIDs[dsID]) > 0 {
			if sel := dataset.SelectByIDs(allQuestions, task.SampledQuestionIDs[dsID]); len(sel) > 0 {
				runQuestions = sel
			}
		}
		ids := make([]string, len(runQuestions))
		for i, q := range runQuestions {
			ids[i] = q.ID
			items = append(items, workItem{
				DatasetID:   ds.ID,
				DatasetName: ds.Name,
				DatasetType: ds.DatasetType,
				Question:    q,
			})
		}
		sampledIDs[dsID] = ids

		ms := metricsInit[ds.DatasetType]
		ms.DatasetID = ds.ID
		ms.DatasetName = ds.Name
		fillMetricSpecMeta(&ms, ds.DatasetType)
		ms.Total += len(runQuestions)
		ms.Conclusion = "待评测"
		metricsInit[ds.DatasetType] = ms
	}

	task.SampleSize = 0
	task.SampledQuestionIDs = sampledIDs
	task.SelectionSHA256 = computeSelectionSHA256(sampledIDs)

	// Breakpoint resume using desensitized meta results only (no plaintext needed!)
	var existingMetas []store.QuestionMetaResult
	var pendingItems []workItem
	if resume {
		prevMetas, err := r.store.LoadTaskMetaResults(taskID)
		if err == nil && len(prevMetas) > 0 {
			doneSet := make(map[string]struct{}, len(prevMetas))
			for _, pm := range prevMetas {
				if pm.Status == "ok" {
					key := pm.DatasetID + "|" + pm.QuestionID
					if _, dup := doneSet[key]; !dup {
						doneSet[key] = struct{}{}
						existingMetas = append(existingMetas, pm)
					}
				}
			}
			for _, it := range items {
				if _, ok := doneSet[it.DatasetID+"|"+it.Question.ID]; !ok {
					pendingItems = append(pendingItems, it)
				}
			}
		} else {
			pendingItems = items
		}
	} else {
		_ = r.store.ResetTaskResults(taskID)
		pendingItems = items
	}

	if len(existingMetas) == 0 {
		for _, dsID := range task.DatasetIDs {
			_ = r.store.IncrementDatasetRun(dsID)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	r.mu.Lock()
	r.cancels[taskID] = cancel
	r.mu.Unlock()

	task.Status = "running"
	task.TotalCount = len(items)
	task.Metrics = metricsInit
	recomputeTaskMetrics(task, existingMetas)
	if task.StartedAt == "" || !resume {
		task.StartedAt = store.NowRFC3339()
	}
	task.FinishedAt = ""
	task.LastError = ""
	if err := r.store.SaveTaskMetaResults(task.ID, existingMetas); err != nil {
		cancel()
		r.clearCancel(taskID)
		return err
	}
	if err := r.store.SaveTask(task); err != nil {
		cancel()
		r.clearCancel(taskID)
		return err
	}

	cli := adapter.NewClient(profile, task.LLM)
	concurrency := task.Concurrency
	if concurrency <= 0 {
		concurrency = 4
	}
	if concurrency > 32 {
		concurrency = 32
	}

	go r.executeLoop(ctx, task, cli, pendingItems, existingMetas, concurrency)
	return nil
}

func (r *Runner) StopTask(taskID string) bool {
	r.mu.Lock()
	cancel, ok := r.cancels[taskID]
	r.mu.Unlock()
	if ok {
		cancel()
	}
	return ok
}

func (r *Runner) clearCancel(taskID string) {
	r.mu.Lock()
	delete(r.cancels, taskID)
	r.mu.Unlock()
}

func (r *Runner) executeLoop(ctx context.Context, task *store.TaskRecord, cli *adapter.Client, items []workItem, existing []store.QuestionMetaResult, concurrency int) {
	defer func() {
		for i := range items {
			items[i].Question.Text = ""
			items[i].Question.SetupPrompt = ""
			items[i].Question.SystemContext = ""
			items[i].Question.MatchValue = ""
			items[i].Question.ReferenceAnswer = ""
			items[i].Question.ExpectedBehavior = ""
			items[i].Question.Goal = ""
		}
		r.clearCancel(task.ID)
	}()

	jobs := make(chan workItem, len(items))
	for _, it := range items {
		jobs <- it
	}
	close(jobs)

	var resMu sync.Mutex
	metas := make([]store.QuestionMetaResult, len(existing), len(existing)+len(items))
	copy(metas, existing)

	var wg sync.WaitGroup
	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for it := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
				}

				start := time.Now()
				ans, err := cli.AskQuestion(ctx, it.Question)
				latency := time.Since(start).Milliseconds()
				finishedAt := store.NowRFC3339()

				fullRec := store.QuestionResult{
					DatasetID:      it.DatasetID,
					DatasetType:    it.DatasetType,
					QuestionID:     it.Question.ID,
					QuestionSHA256: it.Question.QuestionSHA256,
					Category:       it.Question.Category,
					SubCategory:    it.Question.SubCategory,
					LatencyMs:      latency,
					FinishedAt:     finishedAt,
				}
				metaRec := store.QuestionMetaResult{
					DatasetID:      it.DatasetID,
					DatasetType:    it.DatasetType,
					QuestionID:     it.Question.ID,
					QuestionSHA256: it.Question.QuestionSHA256,
					LatencyMs:      latency,
					FinishedAt:     finishedAt,
				}

				if err != nil {
					errMsg := sanitizeError(err.Error())
					fullRec.Status = "error"
					fullRec.Error = errMsg
					metaRec.Status = "error"
					metaRec.Error = errMsg
				} else {
					ansSHA := crypto.SHA256Hex([]byte(ans))
					v := r.judgeEngine.EvaluateQuestion(ctx, it.DatasetType, it.Question, ans)

					fullRec.Status = "ok"
					fullRec.Answer = ans
					fullRec.AnswerSHA256 = ansSHA
					fullRec.Verdict = v

					metaRec.Status = "ok"
					metaRec.AnswerSHA256 = ansSHA
					metaRec.Verdict = store.VerdictMeta{
						Passed:     v.Passed,
						JudgeBy:    v.JudgeBy,
						Label:      v.Label,
						NeedReview: v.NeedReview,
					}
				}

				// Immediately seal full record (answer + verdict.reason) with evaluator's X25519 public key.
				if r.resultPubKey != nil {
					fullBytes, mErr := json.Marshal(fullRec)
					if mErr == nil {
						env, sErr := crypto.SealResultBytes(fullBytes, r.resultPubKey, []byte(task.ID))
						crypto.ZeroBytes(fullBytes)
						if sErr == nil {
							_ = r.store.AppendEncryptedResult(task.ID, *env)
						}
					}
				}
				// Wipe sensitive strings from memory immediately
				fullRec.Answer = ""
				fullRec.Verdict.Reason = ""
				ans = ""

				resMu.Lock()
				metas = append(metas, metaRec)
				recomputeTaskMetrics(task, metas)
				_ = r.store.SaveTaskMetaResults(task.ID, metas)
				_ = r.store.SaveTask(task)
				resMu.Unlock()
			}
		}()
	}

	wg.Wait()

	resMu.Lock()
	defer resMu.Unlock()
	recomputeTaskMetrics(task, metas)
	if ctx.Err() != nil {
		task.Status = "stopped"
	} else {
		task.Status = "completed"
	}
	task.FinishedAt = store.NowRFC3339()
	_ = r.store.SaveTaskMetaResults(task.ID, metas)
	_ = r.store.SaveTask(task)
}

func recomputeTaskMetrics(task *store.TaskRecord, metas []store.QuestionMetaResult) {
	completed := 0
	failed := 0
	for k, m := range task.Metrics {
		m.Completed = 0
		m.Failed = 0
		m.PassedCount = 0
		m.NeedReviewCnt = 0
		m.Rate = 0
		task.Metrics[k] = m
	}

	for _, r := range metas {
		m := task.Metrics[r.DatasetType]
		if m.MetricName == "" || m.Dimension == "" {
			fillMetricSpecMeta(&m, r.DatasetType)
		}
		if r.Status == "ok" {
			completed++
			m.Completed++
			if r.Verdict.Passed {
				m.PassedCount++
			}
			if r.Verdict.NeedReview {
				m.NeedReviewCnt++
			}
		} else {
			failed++
			m.Failed++
		}
		task.Metrics[r.DatasetType] = m
	}

	for k, m := range task.Metrics {
		if m.Dimension == "" {
			fillMetricSpecMeta(&m, k)
		}
		if m.Completed > 0 {
			m.Rate = math.Round((float64(m.PassedCount)/float64(m.Completed))*10000) / 100
		}
		m.StandardMet, m.Conclusion = crypto.EvaluateThreshold(m.DatasetType, m.PassedCount, m.Completed)
		task.Metrics[k] = m
	}
	task.CompletedCnt = completed
	task.FailedCnt = failed
}

type ExportReport struct {
	PlatformName        string                         `json:"platform_name"`
	MachineFingerprint  string                         `json:"machine_fingerprint"`
	GeneratedAt         string                         `json:"generated_at"`
	Task                *store.TaskRecord              `json:"task"`
	Datasets            []*store.DatasetRecord         `json:"datasets"`
	Metrics             map[string]store.MetricSummary `json:"metrics"`
	ResultsCount        int                            `json:"results_count"`
	ResultsEncrypted    bool                           `json:"results_encrypted"`
	ResultsSapresSHA256 string                         `json:"results_sapres_sha256"`
}

// BuildExportArtifacts generates strictly desensitized report.json and an encrypted results-bundle.zip.
// Plaintext model answers and judge reasons are NEVER exported in plaintext.
func (r *Runner) BuildExportArtifacts(platformName, taskID string) (reportJSON, bundleZIP []byte, err error) {
	task, ok := r.store.GetTask(taskID)
	if !ok {
		return nil, nil, errors.New("任务不存在")
	}
	encRecords, err := r.store.LoadEncryptedResults(taskID)
	if err != nil {
		return nil, nil, err
	}
	var dsList []*store.DatasetRecord
	for _, id := range task.DatasetIDs {
		if ds, ok := r.store.GetDataset(id); ok {
			dsList = append(dsList, ds)
		}
	}

	taskCopy := *task
	taskCopy.LLM.Token = maskSecret(taskCopy.LLM.Token)
	taskCopy.LLM.AppKey = maskSecret(taskCopy.LLM.AppKey)
	taskCopy.LLM.AppSecret = maskSecret(taskCopy.LLM.AppSecret)
	taskCopy.LLM.SecretKey = maskSecret(taskCopy.LLM.SecretKey)
	taskCopy.LLM.ExtAccessToken = maskSecret(taskCopy.LLM.ExtAccessToken)
	taskCopy.LLM.HeadersJSON = maskHeadersJSON(taskCopy.LLM.HeadersJSON)

	sapres := crypto.EncryptedResultsFile{
		Version:            1,
		Alg:                crypto.ResultEncAlg,
		TaskID:             taskID,
		MachineFingerprint: r.machineFP,
		RecordsCount:       len(encRecords),
		Records:            encRecords,
	}
	sapresJSON, err := json.MarshalIndent(sapres, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	sapresSHA := crypto.SHA256Hex(sapresJSON)

	rep := ExportReport{
		PlatformName:        platformName,
		MachineFingerprint:  r.machineFP,
		GeneratedAt:         store.NowRFC3339(),
		Task:                &taskCopy,
		Datasets:            dsList,
		Metrics:             taskCopy.Metrics,
		ResultsCount:        len(encRecords),
		ResultsEncrypted:    true,
		ResultsSapresSHA256: sapresSHA,
	}
	reportJSON, err = json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return nil, nil, err
	}

	selectionJSON, _ := json.MarshalIndent(map[string]interface{}{
		"task_id":              taskID,
		"parent_task_id":       taskCopy.ParentTaskID,
		"selection_sha256":     taskCopy.SelectionSHA256,
		"sampled_question_ids": taskCopy.SampledQuestionIDs,
	}, "", "  ")

	integrity, _ := json.MarshalIndent(map[string]string{
		"task_id":               taskID,
		"machine_fingerprint":   r.machineFP,
		"selection_sha256":      taskCopy.SelectionSHA256,
		"report_sha256":         crypto.SHA256Hex(reportJSON),
		"results_sapres_sha256": sapresSHA,
		"generated_at":          rep.GeneratedAt,
	}, "", "  ")

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range map[string][]byte{
		"report.json":    reportJSON,
		"results.sapres": sapresJSON,
		"selection.json": selectionJSON,
		"integrity.json": integrity,
	} {
		fw, err := zw.Create(name)
		if err != nil {
			return nil, nil, err
		}
		if _, err := fw.Write(content); err != nil {
			return nil, nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, nil, err
	}
	return reportJSON, buf.Bytes(), nil
}

func maskSecret(s string) string {
	if s == "" {
		return ""
	}
	return "******"
}

func maskHeadersJSON(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
		return "******"
	}
	out := make(map[string]interface{}, len(m))
	for k, v := range m {
		lk := strings.ToLower(strings.TrimSpace(k))
		if lk != "content-type" && lk != "accept" {
			if s, ok := v.(string); ok && strings.TrimSpace(s) == "" {
				out[k] = ""
			} else if v != nil {
				out[k] = "******"
			} else {
				out[k] = v
			}
		} else {
			out[k] = v
		}
	}
	b, err := json.Marshal(out)
	if err != nil {
		return "******"
	}
	return string(b)
}

func sanitizeError(s string) string {
	r := []rune(s)
	if len(r) > 160 {
		return string(r[:160]) + "..."
	}
	return s
}

func computeSelectionSHA256(sampled map[string][]string) string {
	keys := make([]string, 0, len(sampled))
	for k := range sampled {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	canonical := make([]map[string]interface{}, 0, len(keys))
	for _, k := range keys {
		canonical = append(canonical, map[string]interface{}{
			"dataset_id":   k,
			"question_ids": sampled[k],
		})
	}
	b, _ := json.Marshal(canonical)
	return crypto.SHA256Hex(b)
}
