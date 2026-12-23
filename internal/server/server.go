package server

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	cfg          *config.AppConfig
	profiles     *config.ProfilesFile
	store        *store.Store
	runner       *runner.Runner
	judge        *judge.Engine
	pubKey       ed25519.PublicKey
	resultPubKey *ecdh.PublicKey
	machine      crypto.MachineInfo
	webDir       string
}

func New(cfg *config.AppConfig, pf *config.ProfilesFile, st *store.Store, rn *runner.Runner, je *judge.Engine, pubKey ed25519.PublicKey, resultPubKey *ecdh.PublicKey, webDir string) *Server {
	return &Server{
		cfg:          cfg,
		profiles:     pf,
		store:        st,
		runner:       rn,
		judge:        je,
		pubKey:       pubKey,
		resultPubKey: resultPubKey,
		machine:      crypto.GetMachineInfo(),
		webDir:       webDir,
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
			questions[i].SetupPrompt = ""
			questions[i].SystemContext = ""
			questions[i].MatchValue = ""
			questions[i].ReferenceAnswer = ""
			questions[i].ExpectedBehavior = ""
			questions[i].Goal = ""
		}

		dim := ""
		if sp, ok := crypto.GetDatasetTypeSpec(header.DatasetType); ok {
			dim = sp.Dimension
		}

		rec := &store.DatasetRecord{
			ID:              newID("ds"),
			PackageID:       header.PackageID,
			Name:            header.Name,
			Description:     header.Description,
			Dimension:       dim,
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

	// Tested-party console: datasets are strictly read-only (upload/delete unconditionally forbidden at code level)
	mux.HandleFunc("/api/datasets/upload", s.handleForbiddenTestedParty)
	mux.HandleFunc("/api/datasets", s.handleDatasets)
	mux.HandleFunc("/api/datasets/", s.handleDatasetByID)

	// Safety Evaluation Task API
	mux.HandleFunc("/api/tasks", s.handleTasks)
	mux.HandleFunc("/api/tasks/", s.handleTaskSubroutes)

	// Static Web Frontend
	mux.HandleFunc("/", s.handleStatic)

	return withCORS(mux)
}

func (s *Server) handleForbiddenTestedParty(w http.ResponseWriter, r *http.Request) {
	writeErr(w, http.StatusForbidden, "被测方离线端已永久禁用数据集上传与挑题功能，题库仅由评测方管理端加密预抽样下发")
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
		"platform_name":             s.cfg.PlatformName,
		"machine":                   s.machine,
		"require_license":           s.cfg.RequireLicense,
		"require_encrypted_results": s.cfg.RequireEncryptedResults,
		"allow_dataset_upload":      false,
		"public_key_loaded":         len(s.pubKey) == ed25519.PublicKeySize,
		"result_encrypt_key_loaded": s.resultPubKey != nil,
		"default_concurrency":       s.cfg.QuestionConcurrency,
		"judge":                     jc,
		"dimensions":                crypto.AllDimensions(),
		"dataset_types":             crypto.AllDatasetTypeSpecs(),
		"template_static_rows":      crypto.TemplateStaticRows(),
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
		if cp.CustomHTTP != nil && len(cp.CustomHTTP.Headers) > 0 {
			chCopy := *cp.CustomHTTP
			hdrCopy := make(map[string]string, len(cp.CustomHTTP.Headers))
			for k, v := range cp.CustomHTTP.Headers {
				lk := strings.ToLower(strings.TrimSpace(k))
				if v != "" && lk != "content-type" && lk != "accept" {
					hdrCopy[k] = "******"
				} else {
					hdrCopy[k] = v
				}
			}
			chCopy.Headers = hdrCopy
			cp.CustomHTTP = &chCopy
		}
		masked = append(masked, cp)
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"default_profile_id": s.profiles.DefaultProfileID,
		"profiles":           masked,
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
		writeErr(w, http.StatusForbidden, "被测方只读盲测模式禁止删除内置加密数据集")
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
		if len(req.DatasetIDs) == 0 {
			writeErr(w, http.StatusBadRequest, "请至少选择一个内置加密安全数据集")
			return
		}
		conc := req.Concurrency
		if conc <= 0 {
			conc = s.cfg.QuestionConcurrency
		}

		// Plan A: Pre-sampled sealed packs already contain the exact chosen questions.
		// Always run 100% of every selected pack; tested party cannot override sample_size.
		total := 0
		metrics := make(map[string]store.MetricSummary)
		for _, id := range req.DatasetIDs {
			ds, ok := s.store.GetDataset(id)
			if !ok {
				writeErr(w, http.StatusBadRequest, "数据集不存在: "+id)
				return
			}
			total += ds.QuestionCount
			m := metrics[ds.DatasetType]
			m.DatasetID = ds.ID
			m.DatasetName = ds.Name
			m.DatasetType = ds.DatasetType
			m.Total += ds.QuestionCount
			m.Conclusion = "待评测"
			if sp, ok := crypto.GetDatasetTypeSpec(ds.DatasetType); ok {
				m.Dimension = sp.Dimension
				m.MetricName = sp.MetricName
				m.RiskMajor = sp.RiskMajor
				m.Scenario = sp.Scenario
				m.RiskLevel = sp.RiskLevel
				m.Threshold = sp.Threshold
				m.ThresholdDesc = sp.ThresholdDesc
			}
			metrics[ds.DatasetType] = m
		}

		task := &store.TaskRecord{
			ID:          newID("task"),
			Name:        strings.TrimSpace(req.Name),
			Status:      "pending",
			Concurrency: conc,
			DatasetIDs:  req.DatasetIDs,
			SampleSize:  0,
			LLM:         req.LLM,
			TotalCount:  total,
			Metrics:     metrics,
			CreatedAt:   store.NowRFC3339(),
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
			Resume      *bool             `json:"resume"`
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
				DatasetID:     m.DatasetID,
				DatasetName:   m.DatasetName,
				Dimension:     m.Dimension,
				DatasetType:   m.DatasetType,
				RiskMajor:     m.RiskMajor,
				Scenario:      m.Scenario,
				RiskLevel:     m.RiskLevel,
				MetricName:    m.MetricName,
				Threshold:     m.Threshold,
				ThresholdDesc: m.ThresholdDesc,
				Conclusion:    "待评测",
				Total:         m.Total,
			}
		}
		retestTask := &store.TaskRecord{
			ID:                 newID("task"),
			Name:               newName,
			Status:             "pending",
			Concurrency:        conc,
			DatasetIDs:         append([]string{}, prev.DatasetIDs...),
			SampleSize:         0,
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
		metas, err := s.store.LoadTaskMetaResults(taskID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"results":   metas,
			"encrypted": true,
		})

	case "download":
		if r.Method != http.MethodGet || len(parts) < 3 {
			writeErr(w, http.StatusBadRequest, "invalid download target")
			return
		}
		target := parts[2]
		if target == "results.json" {
			writeErr(w, http.StatusForbidden, "为防止通过回复反推原题，已禁止下载明文 results.json；请下载加密回传包 results-bundle.zip 交由评测方私钥解密")
			return
		}
		reportJSON, bundleZIP, err := s.runner.BuildExportArtifacts(s.cfg.PlatformName, taskID)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		switch target {
		case "report.json":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-report.json"`, taskID))
			_, _ = w.Write(reportJSON)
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
	r.Header.Del("If-Modified-Since")
	r.Header.Del("If-None-Match")
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("Expires", "0")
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
