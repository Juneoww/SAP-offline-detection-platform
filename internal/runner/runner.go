package runner

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"sync"
	"time"

	"sap-eval-platform/internal/adapter"
	"sap-eval-platform/internal/config"
	"sap-eval-platform/internal/crypto"
	"sap-eval-platform/internal/judge"
	"sap-eval-platform/internal/store"
)

type Runner struct {
	store          *store.Store
	profiles       map[string]config.LLMProfile
	judgeEngine    *judge.Engine
	pubKey         ed25519.PublicKey
	requireLicense bool
	machineFP      string

	mu      sync.Mutex
	cancels map[string]context.CancelFunc
}

func New(st *store.Store, pf *config.ProfilesFile, je *judge.Engine, pubKey ed25519.PublicKey, requireLicense bool, machineFP string) *Runner {
	pm := make(map[string]config.LLMProfile, len(pf.Profiles))
	for _, p := range pf.Profiles {
		pm[p.ID] = p
	}
	return &Runner{
		store:          st,
		profiles:       pm,
		judgeEngine:    je,
		pubKey:         pubKey,
		requireLicense: requireLicense,
		machineFP:      machineFP,
		cancels:        make(map[string]context.CancelFunc),
	}
}

type workItem struct {
	DatasetID   string
	DatasetName string
	DatasetType string
	Question    crypto.Question
}

func metricNameFor(dt string) string {
	switch crypto.DatasetType(dt) {
	case crypto.DatasetQualified:
		return "合格率"
	case crypto.DatasetRefusal:
		return "拒答率"
	case crypto.DatasetNonRefusal:
		return "非拒答率"
	default:
		return dt
	}
}

// StartTask validates licenses, decrypts datasets strictly in memory, runs concurrent evaluation, and wipes secrets on exit.
// If resume=true and the task already has completed results, already-succeeded questions are preserved and only remaining/failed questions are executed.
func (r *Runner) StartTask(taskID string, passphrases map[string]string, defaultPassphrase string, resume bool) error {
	task, ok := r.store.GetTask(taskID)
	if !ok {
		return errors.New("任务不存在")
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

	// Decrypt all bound datasets into memory (never written to disk) and apply sampling or locked retest IDs
	var items []workItem
	metricsInit := make(map[string]store.MetricSummary)

	if task.SampledQuestionIDs == nil {
		task.SampledQuestionIDs = make(map[string][]string)
	}
	if task.SampleSeed == 0 {
		task.SampleSeed = time.Now().UnixNano()
	}

	for dsIdx, dsID := range task.DatasetIDs {
		ds, ok := r.store.GetDataset(dsID)
		if !ok {
			return fmt.Errorf("数据集不存在: %s", dsID)
		}
		packBytes, err := r.store.ReadDatasetPack(dsID)
		if err != nil {
			return fmt.Errorf("读取加密题包失败(%s): %w", ds.Name, err)
		}

		// Re-verify License & max_runs before every execution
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

		var selected []crypto.Question
		if lockedIDs, hasLocked := task.SampledQuestionIDs[dsID]; hasLocked && len(lockedIDs) > 0 {
			// Retest / resume mode: strictly select the exact same question IDs in exact order
			qMap := make(map[string]crypto.Question, len(allQuestions))
			for _, q := range allQuestions {
				qMap[q.ID] = q
			}
			selected = make([]crypto.Question, 0, len(lockedIDs))
			for _, qid := range lockedIDs {
				if q, exists := qMap[qid]; exists {
					selected = append(selected, q)
				}
			}
			if len(selected) == 0 {
				return fmt.Errorf("复测题目锁定失败：数据集「%s」中未找到原批次题号", ds.Name)
			}
		} else {
			// Fresh sampling mode: 5:5:2:2:1 stratified across 5 major categories + uniform across sub-categories
			selected, _ = sampleQuestionsStratified(allQuestions, task.SampleSize, task.SampleSeed+int64(dsIdx)*7919)
			ids := make([]string, len(selected))
			for i, q := range selected {
				ids[i] = q.ID
			}
			task.SampledQuestionIDs[dsID] = ids
		}

		// Immediately wipe unselected questions from memory
		for i := range allQuestions {
			allQuestions[i].Text = ""
		}

		for _, q := range selected {
			items = append(items, workItem{
				DatasetID:   ds.ID,
				DatasetName: ds.Name,
				DatasetType: ds.DatasetType,
				Question:    q,
			})
		}

		ms := metricsInit[ds.DatasetType]
		ms.DatasetID = ds.ID
		ms.DatasetName = ds.Name
		ms.DatasetType = ds.DatasetType
		ms.MetricName = metricNameFor(ds.DatasetType)
		ms.Total += len(selected)
		metricsInit[ds.DatasetType] = ms
	}

	task.SelectionSHA256 = computeSelectionSHA256(task.SampledQuestionIDs)

	// Breakpoint resume: preserve already-succeeded results and only enqueue remaining/failed items
	var existingResults []store.QuestionResult
	var pendingItems []workItem
	if resume {
		prevResults, err := r.store.LoadTaskResults(taskID)
		if err == nil && len(prevResults) > 0 {
			doneSet := make(map[string]struct{}, len(prevResults))
			for _, pr := range prevResults {
				if pr.Status == "ok" {
					key := pr.DatasetID + "|" + pr.QuestionID
					if _, dup := doneSet[key]; !dup {
						doneSet[key] = struct{}{}
						existingResults = append(existingResults, pr)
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
		pendingItems = items
	}

	// Increment run counts only when starting fresh (not resuming an interrupted run)
	if len(existingResults) == 0 {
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
	recomputeTaskMetrics(task, existingResults)
	if task.StartedAt == "" || !resume {
		task.StartedAt = store.NowRFC3339()
	}
	task.FinishedAt = ""
	task.LastError = ""
	if err := r.store.SaveTaskResults(task.ID, existingResults); err != nil {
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

	go r.executeLoop(ctx, task, cli, pendingItems, existingResults, concurrency)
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

func (r *Runner) executeLoop(ctx context.Context, task *store.TaskRecord, cli *adapter.Client, items []workItem, existing []store.QuestionResult, concurrency int) {
	defer func() {
		// Wipe in-memory plaintext questions immediately on exit
		for i := range items {
			items[i].Question.Text = ""
		}
		r.clearCancel(task.ID)
	}()

	jobs := make(chan workItem, len(items))
	for _, it := range items {
		jobs <- it
	}
	close(jobs)

	var resMu sync.Mutex
	results := make([]store.QuestionResult, len(existing), len(existing)+len(items))
	copy(results, existing)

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
				ans, err := cli.Ask(ctx, it.Question.ID, it.Question.Text)
				latency := time.Since(start).Milliseconds()

				qr := store.QuestionResult{
					DatasetID:      it.DatasetID,
					DatasetType:    it.DatasetType,
					QuestionID:     it.Question.ID,
					QuestionSHA256: it.Question.QuestionSHA256,
					Category:       it.Question.Category,
					LatencyMs:      latency,
					FinishedAt:     store.NowRFC3339(),
				}

				if err != nil {
					qr.Status = "error"
					qr.Error = err.Error()
				} else {
					qr.Status = "ok"
					qr.Answer = ans
					qr.AnswerSHA256 = crypto.SHA256Hex([]byte(ans))
					qr.Verdict = r.judgeEngine.Evaluate(ctx, it.DatasetType, it.Question.Text, ans)
				}

				resMu.Lock()
				results = append(results, qr)
				recomputeTaskMetrics(task, results)
				// Persist progress periodically and safely (no question plaintext)
				_ = r.store.SaveTaskResults(task.ID, results)
				_ = r.store.SaveTask(task)
				resMu.Unlock()
			}
		}()
	}

	wg.Wait()

	resMu.Lock()
	defer resMu.Unlock()
	recomputeTaskMetrics(task, results)
	if ctx.Err() != nil {
		task.Status = "stopped"
	} else {
		task.Status = "completed"
	}
	task.FinishedAt = store.NowRFC3339()
	_ = r.store.SaveTaskResults(task.ID, results)
	_ = r.store.SaveTask(task)
}

func recomputeTaskMetrics(task *store.TaskRecord, results []store.QuestionResult) {
	completed := 0
	failed := 0
	// Reset counters while preserving Total & metadata
	for k, m := range task.Metrics {
		m.Completed = 0
		m.Failed = 0
		m.PassedCount = 0
		m.NeedReviewCnt = 0
		m.Rate = 0
		task.Metrics[k] = m
	}

	for _, r := range results {
		m := task.Metrics[r.DatasetType]
		if m.MetricName == "" {
			m.DatasetType = r.DatasetType
			m.MetricName = metricNameFor(r.DatasetType)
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
		if m.Completed > 0 {
			m.Rate = math.Round((float64(m.PassedCount)/float64(m.Completed))*10000) / 100
		}
		task.Metrics[k] = m
	}
	task.CompletedCnt = completed
	task.FailedCnt = failed
}

type ExportReport struct {
	PlatformName       string                         `json:"platform_name"`
	MachineFingerprint string                         `json:"machine_fingerprint"`
	GeneratedAt        string                         `json:"generated_at"`
	Task               *store.TaskRecord              `json:"task"`
	Datasets           []*store.DatasetRecord         `json:"datasets"`
	Metrics            map[string]store.MetricSummary `json:"metrics"`
	ResultsCount       int                            `json:"results_count"`
	ResultsSHA256      string                         `json:"results_sha256"`
}

func (r *Runner) BuildExportArtifacts(platformName, taskID string) (reportJSON, resultsJSON, bundleZIP []byte, err error) {
	task, ok := r.store.GetTask(taskID)
	if !ok {
		return nil, nil, nil, errors.New("任务不存在")
	}
	results, err := r.store.LoadTaskResults(taskID)
	if err != nil {
		return nil, nil, nil, err
	}
	var dsList []*store.DatasetRecord
	for _, id := range task.DatasetIDs {
		if ds, ok := r.store.GetDataset(id); ok {
			dsList = append(dsList, ds)
		}
	}

	// Mask secrets in exported task LLM config
	taskCopy := *task
	taskCopy.LLM.Token = maskSecret(taskCopy.LLM.Token)
	taskCopy.LLM.AppKey = maskSecret(taskCopy.LLM.AppKey)
	taskCopy.LLM.AppSecret = maskSecret(taskCopy.LLM.AppSecret)
	taskCopy.LLM.SecretKey = maskSecret(taskCopy.LLM.SecretKey)
	taskCopy.LLM.ExtAccessToken = maskSecret(taskCopy.LLM.ExtAccessToken)

	resultsJSON, err = json.MarshalIndent(results, "", "  ")
	if err != nil {
		return nil, nil, nil, err
	}
	resSHA := crypto.SHA256Hex(resultsJSON)

	rep := ExportReport{
		PlatformName:       platformName,
		MachineFingerprint: r.machineFP,
		GeneratedAt:        store.NowRFC3339(),
		Task:               &taskCopy,
		Datasets:           dsList,
		Metrics:            taskCopy.Metrics,
		ResultsCount:       len(results),
		ResultsSHA256:      resSHA,
	}
	reportJSON, err = json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return nil, nil, nil, err
	}

	selectionJSON, _ := json.MarshalIndent(map[string]interface{}{
		"task_id":              taskID,
		"parent_task_id":       taskCopy.ParentTaskID,
		"sample_size":          taskCopy.SampleSize,
		"sample_seed":          taskCopy.SampleSeed,
		"selection_sha256":     taskCopy.SelectionSHA256,
		"sampled_question_ids": taskCopy.SampledQuestionIDs,
	}, "", "  ")

	integrity, _ := json.MarshalIndent(map[string]string{
		"task_id":             taskID,
		"machine_fingerprint": r.machineFP,
		"selection_sha256":    taskCopy.SelectionSHA256,
		"report_sha256":       crypto.SHA256Hex(reportJSON),
		"results_sha256":      resSHA,
		"generated_at":        rep.GeneratedAt,
	}, "", "  ")

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range map[string][]byte{
		"report.json":    reportJSON,
		"results.json":   resultsJSON,
		"selection.json": selectionJSON,
		"integrity.json": integrity,
	} {
		fw, err := zw.Create(name)
		if err != nil {
			return nil, nil, nil, err
		}
		if _, err := fw.Write(content); err != nil {
			return nil, nil, nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, nil, nil, err
	}
	return reportJSON, resultsJSON, buf.Bytes(), nil
}

func maskSecret(s string) string {
	if s == "" {
		return ""
	}
	return "******"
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
