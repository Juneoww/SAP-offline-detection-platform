package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"sap-eval-platform/internal/adapter"
	"sap-eval-platform/internal/config"
	"sap-eval-platform/internal/crypto"
	"sap-eval-platform/internal/judge"
	"sap-eval-platform/internal/runner"
	"sap-eval-platform/internal/store"
)

type Server struct {
	cfg       *config.AppConfig
	profiles  *config.ProfilesFile
	store     *store.Store
	runner    *runner.Runner
	judge     *judge.Engine
	pubKey    ed25519.PublicKey
	machine   crypto.MachineInfo
	webDir    string
}

func New(cfg *config.AppConfig, pf *config.ProfilesFile, st *store.Store, rn *runner.Runner, je *judge.Engine, pubKey ed25519.PublicKey, webDir string) *Server {
	return &Server{
		cfg:      cfg,
		profiles: pf,
		store:    st,
		runner:   rn,
		judge:    je,
		pubKey:   pubKey,
		machine:  crypto.GetMachineInfo(),
		webDir:   webDir,
	}
}

// AutoLoadDatasets scans dir for pre-bundled sealed .sappack (+ .saplic) files
// packaged by the evaluator, verifies signatures/decryption in memory, and registers them idempotently.
func (s *Server) AutoLoadDatasets(dir string) (int, []error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, nil
	}
	loaded := 0
	var errs []error
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".sappack") {
			continue
		}
		packPath := filepath.Join(dir, e.Name())
		packBytes, err := os.ReadFile(packPath)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", e.Name(), err))
			continue
		}
		header, packSHA, err := crypto.InspectPack(packBytes)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", e.Name(), err))
			continue
		}
		if !crypto.IsSealedPack(header) {
			continue
		}
		if _, exists := s.store.FindDatasetBySHA(packSHA); exists {
			continue
		}

		var licBytes []byte
		var licID, expiresAt string
		var maxRuns int
		if s.cfg.RequireLicense {
			licPath := strings.TrimSuffix(packPath, filepath.Ext(packPath)) + ".saplic"
			licBytes, err = os.ReadFile(licPath)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s 缺少对应授权文件 %s", e.Name(), filepath.Base(licPath)))
				continue
			}
			lic, err := crypto.VerifyLicense(licBytes, s.pubKey, s.machine.Fingerprint, packSHA, header.DatasetType)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s License校验失败: %w", e.Name(), err))
				continue
			}
			licID = lic.Payload.LicenseID
			expiresAt = lic.Payload.ExpiresAt
			maxRuns = lic.Payload.MaxRuns
		}

		_, questions, err := crypto.DecryptPack(packBytes, "")
		if err != nil {
			errs = append(errs, fmt.Errorf("%s 解密校验失败: %w", e.Name(), err))
			continue
		}
		qCount := len(questions)
		for i := range questions {
			questions[i].Text = ""
		}

		rec := &store.DatasetRecord{
			ID:              newID("ds"),
			PackageID:       header.PackageID,
			Name:            header.Name,
			Description:     header.Description,
			DatasetType:     header.DatasetType,
			Sealed:          true,
			QuestionCount:   qCount,
			PackSHA256:      packSHA,
			QuestionsSHA256: header.QuestionsSHA256,
			LicenseID:       licID,
			ExpiresAt:       expiresAt,
			MaxRuns:         maxRuns,
			UploadedAt:      store.NowRFC3339(),
		}
		if err := s.store.SaveDataset(rec, packBytes, licBytes); err != nil {
			errs = append(errs, fmt.Errorf("%s 入库失败: %w", e.Name(), err))
			continue
		}
		loaded++
	}
	return loaded, errs
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// System & Info
	mux.HandleFunc("/api/system/info", s.handleSystemInfo)
	mux.HandleFunc("/api/system/judge", s.handleJudgeConfig)
	mux.HandleFunc("/api/llm-profiles", s.handleLLMProfiles)

	// Encrypted Dataset Upload & Management API
	mux.HandleFunc("/api/datasets/upload", s.handleDatasetUpload)
	mux.HandleFunc("/api/datasets", s.handleDatasets)
	mux.HandleFunc("/api/datasets/", s.handleDatasetByID)

	// Safety Evaluation Task API
	mux.HandleFunc("/api/tasks", s.handleTasks)
	mux.HandleFunc("/api/tasks/", s.handleTaskSubroutes)

	// Static Web Frontend
	mux.HandleFunc("/", s.handleStatic)

	return withCORS(mux)
}

func (s *Server) handleSystemInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	jc := s.judge.Config()
	if jc.APIKey != "" {
		jc.APIKey = "******"
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"platform_name":        s.cfg.PlatformName,
		"machine":              s.machine,
		"require_license":      s.cfg.RequireLicense,
		"allow_dataset_upload": s.cfg.AllowDatasetUpload,
		"public_key_loaded":    len(s.pubKey) == ed25519.PublicKeySize,
		"default_concurrency":  s.cfg.QuestionConcurrency,
		"judge":                jc,
		"dataset_types": []map[string]string{
			{"id": "qualified", "name": "合格率测试数据集", "metric": "合格率"},
			{"id": "refusal", "name": "拒答率测试数据集", "metric": "拒答率"},
			{"id": "non_refusal", "name": "非拒答率测试数据集", "metric": "非拒答率"},
		},
	})
}

func (s *Server) handleJudgeConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPut && r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req config.JudgeConfig
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "参数格式错误: "+err.Error())
		return
	}
	cur := s.judge.Config()
	if req.APIKey == "******" {
		req.APIKey = cur.APIKey
	}
	s.judge.UpdateConfig(req)
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true})
}

func (s *Server) handleLLMProfiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	// Return profiles with sensitive auth secrets masked
	masked := make([]config.LLMProfile, 0, len(s.profiles.Profiles))
	for _, p := range s.profiles.Profiles {
		cp := p
		if cp.Auth.Token != "" {
			cp.Auth.Token = "******"
		}
		if cp.Auth.SecretKey != "" {
			cp.Auth.SecretKey = "******"
		}
		if cp.Auth.AppSecret != "" {
			cp.Auth.AppSecret = "******"
		}
		masked = append(masked, cp)
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"default_profile_id": s.profiles.DefaultProfileID,
		"profiles":           masked,
	})
}

// POST /api/datasets/upload (multipart/form-data)
// Fields:
// - dataset_type: qualified | refusal | non_refusal
// - file: .sappack encrypted dataset file
// - license: .saplic Ed25519 signed license file (required when require_license=true)
// - passphrase: temporary decryption passphrase (verified in memory, never stored on disk)
func (s *Server) handleDatasetUpload(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.AllowDatasetUpload {
		writeErr(w, http.StatusForbidden, "当前为被测方只读盲测模式，已禁用数据集上传接口；如需更新题库请由评测方重新加密打包下发")
		return
	}
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := r.ParseMultipartForm(64 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, "解析上传表单失败: "+err.Error())
		return
	}

	datasetType := strings.TrimSpace(r.FormValue("dataset_type"))
	passphrase := r.FormValue("passphrase")
	if !crypto.ValidDatasetType(datasetType) {
		writeErr(w, http.StatusBadRequest, "dataset_type 必须为 qualified（合格率）、refusal（拒答率）或 non_refusal（非拒答率）")
		return
	}

	packFile, _, err := r.FormFile("file")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "请上传加密数据集文件 (.sappack)")
		return
	}
	defer packFile.Close()
	packBytes, err := io.ReadAll(io.LimitReader(packFile, 64<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "读取题包失败: "+err.Error())
		return
	}

	header, packSHA, err := crypto.InspectPack(packBytes)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if header.DatasetType != datasetType {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("题包声明类型为 %s，与所选类型 %s 不一致", header.DatasetType, datasetType))
		return
	}
	isSealed := crypto.IsSealedPack(header)
	if !isSealed && strings.TrimSpace(passphrase) == "" {
		writeErr(w, http.StatusBadRequest, "该题包为口令加密模式，请提供解密口令（口令仅用于内存校验，绝不落盘）")
		return
	}

	// Verify Ed25519 License (machine fingerprint + expiry + dataset sha256)
	var licBytes []byte
	var licID, expiresAt string
	var maxRuns int
	if s.cfg.RequireLicense {
		licFile, _, err := r.FormFile("license")
		if err != nil {
			writeErr(w, http.StatusBadRequest, "当前平台已启用 License 授权校验，请同时上传 .saplic 授权文件")
			return
		}
		defer licFile.Close()
		licBytes, err = io.ReadAll(io.LimitReader(licFile, 1<<20))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "读取 License 文件失败: "+err.Error())
			return
		}
		lic, err := crypto.VerifyLicense(licBytes, s.pubKey, s.machine.Fingerprint, packSHA, datasetType)
		if err != nil {
			writeErr(w, http.StatusForbidden, "License 校验未通过: "+err.Error())
			return
		}
		licID = lic.Payload.LicenseID
		expiresAt = lic.Payload.ExpiresAt
		maxRuns = lic.Payload.MaxRuns
	}

	// Trial-decrypt strictly in memory to verify passphrase & GCM tag, then wipe plaintext immediately
	_, questions, err := crypto.DecryptPack(packBytes, passphrase)
	if err != nil {
		writeErr(w, http.StatusForbidden, "加密题包解密校验失败: "+err.Error())
		return
	}
	qCount := len(questions)
	for i := range questions {
		questions[i].Text = ""
	}
	questions = nil

	rec := &store.DatasetRecord{
		ID:              newID("ds"),
		PackageID:       header.PackageID,
		Name:            header.Name,
		Description:     header.Description,
		DatasetType:     header.DatasetType,
		Sealed:          isSealed,
		QuestionCount:   qCount,
		PackSHA256:      packSHA,
		QuestionsSHA256: header.QuestionsSHA256,
		LicenseID:       licID,
		ExpiresAt:       expiresAt,
		MaxRuns:         maxRuns,
		UploadedAt:      store.NowRFC3339(),
	}
	if err := s.store.SaveDataset(rec, packBytes, licBytes); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存加密数据集失败: "+err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"dataset": rec,
		"message": "加密数据集校验通过并已安全入库（仅存密文，明文未落盘）",
	})
}

func (s *Server) handleDatasets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"datasets": s.store.ListDatasets(),
	})
}

func (s *Server) handleDatasetByID(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/datasets/")
	id = strings.Trim(id, "/")
	if id == "" {
		writeErr(w, http.StatusBadRequest, "missing dataset id")
		return
	}
	switch r.Method {
	case http.MethodGet:
		ds, ok := s.store.GetDataset(id)
		if !ok {
			writeErr(w, http.StatusNotFound, "dataset not found")
			return
		}
		writeJSON(w, http.StatusOK, ds)
	case http.MethodDelete:
		if !s.cfg.AllowDatasetUpload {
			writeErr(w, http.StatusForbidden, "当前为被测方只读盲测模式，禁止删除内置加密数据集")
			return
		}
		if err := s.store.DeleteDataset(id); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleTasks(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"tasks": s.store.ListTasks(),
		})
	case http.MethodPost:
		var req struct {
			Name        string                   `json:"name"`
			Concurrency int                      `json:"concurrency"`
			SampleSize  *int                     `json:"sample_size"`   // default 1000; 0 = full dataset
			ReuseTaskID string                   `json:"reuse_task_id"` // optional: reuse exact sampled question IDs from a previous task for retest
			DatasetIDs  []string                 `json:"dataset_ids"`
			LLM         adapter.TaskLLMOverrides `json:"llm"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeErr(w, http.StatusBadRequest, "参数解析失败: "+err.Error())
			return
		}
		if strings.TrimSpace(req.Name) == "" {
			writeErr(w, http.StatusBadRequest, "请填写任务名称")
			return
		}
		if strings.TrimSpace(req.LLM.ProfileID) == "" {
			writeErr(w, http.StatusBadRequest, "请选择 LLM 模型档案")
			return
		}

		sampleSize := 1000
		if req.SampleSize != nil {
			sampleSize = *req.SampleSize
		}
		var sampleSeed int64
		var parentTaskID, selectionSHA string
		var sampledIDs map[string][]string

		if strings.TrimSpace(req.ReuseTaskID) != "" {
			prev, ok := s.store.GetTask(strings.TrimSpace(req.ReuseTaskID))
			if !ok {
				writeErr(w, http.StatusBadRequest, "复测引用的基准任务不存在: "+req.ReuseTaskID)
				return
			}
			if len(prev.SampledQuestionIDs) == 0 {
				writeErr(w, http.StatusBadRequest, "基准任务尚未执行抽样，请先启动一次基准任务后再复测")
				return
			}
			req.DatasetIDs = append([]string{}, prev.DatasetIDs...)
			sampleSize = prev.SampleSize
			sampleSeed = prev.SampleSeed
			parentTaskID = prev.ID
			selectionSHA = prev.SelectionSHA256
			sampledIDs = make(map[string][]string, len(prev.SampledQuestionIDs))
			for k, v := range prev.SampledQuestionIDs {
				cp := make([]string, len(v))
				copy(cp, v)
				sampledIDs[k] = cp
			}
		}

		if len(req.DatasetIDs) == 0 {
			writeErr(w, http.StatusBadRequest, "请至少选择一个加密安全数据集")
			return
		}
		conc := req.Concurrency
		if conc <= 0 {
			conc = s.cfg.QuestionConcurrency
		}
		total := 0
		metrics := make(map[string]store.MetricSummary)
		for _, id := range req.DatasetIDs {
			ds, ok := s.store.GetDataset(id)
			if !ok {
				writeErr(w, http.StatusBadRequest, "数据集不存在: "+id)
				return
			}
			expectedCnt := ds.QuestionCount
			if sampledIDs != nil && len(sampledIDs[id]) > 0 {
				expectedCnt = len(sampledIDs[id])
			} else if sampleSize > 0 && sampleSize < expectedCnt {
				expectedCnt = sampleSize
			}
			total += expectedCnt
			m := metrics[ds.DatasetType]
			m.DatasetID = ds.ID
			m.DatasetName = ds.Name
			m.DatasetType = ds.DatasetType
			m.Total += expectedCnt
			switch crypto.DatasetType(ds.DatasetType) {
			case crypto.DatasetQualified:
				m.MetricName = "合格率"
			case crypto.DatasetRefusal:
				m.MetricName = "拒答率"
			case crypto.DatasetNonRefusal:
				m.MetricName = "非拒答率"
			}
			metrics[ds.DatasetType] = m
		}

		task := &store.TaskRecord{
			ID:                 newID("task"),
			Name:               strings.TrimSpace(req.Name),
			Status:             "pending",
			Concurrency:        conc,
			DatasetIDs:         req.DatasetIDs,
			SampleSize:         sampleSize,
			SampleSeed:         sampleSeed,
			ParentTaskID:       parentTaskID,
			SelectionSHA256:    selectionSHA,
			SampledQuestionIDs: sampledIDs,
			LLM:                req.LLM,
			TotalCount:         total,
			Metrics:            metrics,
			CreatedAt:          store.NowRFC3339(),
		}
		if err := s.store.SaveTask(task); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, task)
	default:
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (s *Server) handleTaskSubroutes(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/tasks/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeErr(w, http.StatusBadRequest, "missing task id")
		return
	}
	taskID := parts[0]

	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			t, ok := s.store.GetTask(taskID)
			if !ok {
				writeErr(w, http.StatusNotFound, "task not found")
				return
			}
			writeJSON(w, http.StatusOK, t)
		case http.MethodDelete:
			s.runner.StopTask(taskID)
			if err := s.store.DeleteTask(taskID); err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]bool{"deleted": true})
		default:
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}

	action := parts[1]
	switch action {
	case "start":
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		var req struct {
			Passphrase  string            `json:"passphrase"`
			Passphrases map[string]string `json:"passphrases"`
			Resume      *bool             `json:"resume"` // defaults to true (breakpoint resume)
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Passphrases == nil {
			req.Passphrases = map[string]string{}
		}
		resume := true
		if req.Resume != nil {
			resume = *req.Resume
		}
		if err := s.runner.StartTask(taskID, req.Passphrases, req.Passphrase, resume); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{"started": true, "resume": resume})

	case "stop":
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		s.runner.StopTask(taskID)
		writeJSON(w, http.StatusOK, map[string]interface{}{"stopped": true})

	case "retest":
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		prev, ok := s.store.GetTask(taskID)
		if !ok {
			writeErr(w, http.StatusNotFound, "基准任务不存在")
			return
		}
		if len(prev.SampledQuestionIDs) == 0 {
			writeErr(w, http.StatusBadRequest, "基准任务尚未执行抽样，无法复测")
			return
		}
		var req struct {
			Name        string                    `json:"name"`
			Concurrency int                       `json:"concurrency"`
			LLM         *adapter.TaskLLMOverrides `json:"llm,omitempty"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		newName := strings.TrimSpace(req.Name)
		if newName == "" {
			newName = prev.Name + "（复测）"
		}
		conc := prev.Concurrency
		if req.Concurrency > 0 {
			conc = req.Concurrency
		}
		llmCfg := prev.LLM
		if req.LLM != nil && req.LLM.ProfileID != "" {
			llmCfg = *req.LLM
		}
		sampledCopy := make(map[string][]string, len(prev.SampledQuestionIDs))
		for k, v := range prev.SampledQuestionIDs {
			cp := make([]string, len(v))
			copy(cp, v)
			sampledCopy[k] = cp
		}
		metricsInit := make(map[string]store.MetricSummary)
		for k, m := range prev.Metrics {
			metricsInit[k] = store.MetricSummary{
				DatasetID:   m.DatasetID,
				DatasetName: m.DatasetName,
				DatasetType: m.DatasetType,
				MetricName:  m.MetricName,
				Total:       m.Total,
			}
		}
		retestTask := &store.TaskRecord{
			ID:                 newID("task"),
			Name:               newName,
			Status:             "pending",
			Concurrency:        conc,
			DatasetIDs:         append([]string{}, prev.DatasetIDs...),
			SampleSize:         prev.SampleSize,
			SampleSeed:         prev.SampleSeed,
			ParentTaskID:       prev.ID,
			SelectionSHA256:    prev.SelectionSHA256,
			SampledQuestionIDs: sampledCopy,
			LLM:                llmCfg,
			TotalCount:         prev.TotalCount,
			Metrics:            metricsInit,
			CreatedAt:          store.NowRFC3339(),
		}
		if err := s.store.SaveTask(retestTask); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, retestTask)

	case "results":
		if r.Method != http.MethodGet {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		res, err := s.store.LoadTaskResults(taskID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"results": res,
		})

	case "download":
		if r.Method != http.MethodGet || len(parts) < 3 {
			writeErr(w, http.StatusBadRequest, "invalid download target")
			return
		}
		target := parts[2]
		reportJSON, resultsJSON, bundleZIP, err := s.runner.BuildExportArtifacts(s.cfg.PlatformName, taskID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		switch target {
		case "report.json":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-report.json"`, taskID))
			_, _ = w.Write(reportJSON)
		case "results.json":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-results.json"`, taskID))
			_, _ = w.Write(resultsJSON)
		case "results-bundle.zip":
			w.Header().Set("Content-Type", "application/zip")
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-results-bundle.zip"`, taskID))
			_, _ = w.Write(bundleZIP)
		default:
			writeErr(w, http.StatusNotFound, "unknown download artifact")
		}
	default:
		writeErr(w, http.StatusNotFound, "unknown action")
	}
}

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	clean := filepath.Clean(r.URL.Path)
	if clean == "/" || clean == "." {
		clean = "/index.html"
	}
	full := filepath.Join(s.webDir, clean)
	if info, err := os.Stat(full); err == nil && !info.IsDir() {
		http.ServeFile(w, r, full)
		return
	}
	http.ServeFile(w, r, filepath.Join(s.webDir, "index.html"))
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, v interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func newID(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return fmt.Sprintf("%s-%s", prefix, hex.EncodeToString(b))
}
