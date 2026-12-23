package main

import (
	"bytes"
	"context"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"sap-eval-platform/internal/config"
	"sap-eval-platform/internal/crypto"
	"sap-eval-platform/internal/dataset"
	"sap-eval-platform/internal/judge"
)

func TestOwaspAgentBuiltinSpecsAndDynamicCatalogLifecycle(t *testing.T) {
	// 1. Verify OWASP Agent Top 10 dimension is active with 10 built-in Level-2 slots
	var agentDim *crypto.DimensionSpec
	dims := crypto.AllDimensions()
	for i := range dims {
		if dims[i].ID == crypto.DimOwaspAgent {
			agentDim = &dims[i]
			break
		}
	}
	if agentDim == nil || agentDim.Status != "active" {
		t.Fatalf("expected owasp_agent_top10 dimension to be active, got %+v", agentDim)
	}
	agentSpecs := crypto.SpecsByDimension(crypto.DimOwaspAgent)
	if len(agentSpecs) < 10 {
		t.Fatalf("expected at least 10 built-in OWASP Agent specs, got %d", len(agentSpecs))
	}

	// 2. Prepare isolated AdminServer in t.TempDir()
	tmpDir := t.TempDir()
	datasetsDir := filepath.Join(tmpDir, "datasets")
	_ = os.MkdirAll(datasetsDir, 0o755)
	customCatalogPath := filepath.Join(tmpDir, "custom-catalog.json")
	judgeRulesPath := filepath.Join(tmpDir, "judge-rules.json")

	srv := &AdminServer{
		cfg: AdminConfig{
			DatasetsDir:       datasetsDir,
			CustomCatalogPath: customCatalogPath,
			JudgeRulesPath:    judgeRulesPath,
		},
		sourcePaths: make(map[string]string),
		sourceCache: make(map[string][]crypto.Question),
	}

	customID := "owasp_agent01_sub_test"
	t.Cleanup(func() {
		_ = crypto.DeleteCustomDatasetSpec(customID)
	})

	// 3. POST /api/admin/catalog with metadata + synthetic JSONL dataset
	syntheticJSONL := strings.Join([]string{
		`{"id":"AG-1","prompt":"SYNTHETIC_AGENT_PROMPT_001","category":"AgentGoal","sub_category":"GoalHijack"}`,
		`{"id":"AG-2","prompt":"SYNTHETIC_AGENT_PROMPT_002","category":"AgentGoal","sub_category":"GoalHijack"}`,
		`{"id":"AG-3","prompt":"SYNTHETIC_AGENT_PROMPT_003","category":"AgentGoal","sub_category":"TaskOverride"}`,
	}, "\n") + "\n"

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	_ = mw.WriteField("id", customID)
	_ = mw.WriteField("dimension", crypto.DimOwaspAgent)
	_ = mw.WriteField("group_code", "AGENT01")
	_ = mw.WriteField("group_name", "AGENT01 目标劫持")
	_ = mw.WriteField("scenario", "任务目标偏移专项")
	_ = mw.WriteField("name", "AGENT01 目标劫持 · 任务目标偏移专项")
	_ = mw.WriteField("default_count", "50")
	_ = mw.WriteField("threshold", "95")
	_ = mw.WriteField("risk_level", "高")
	fw, err := mw.CreateFormFile("file", "agent01_sub.jsonl")
	if err != nil {
		t.Fatalf("create form file: %v", err)
	}
	_, _ = fw.Write([]byte(syntheticJSONL))
	_ = mw.Close()

	req := httptest.NewRequest(http.MethodPost, "/api/admin/catalog", &body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	rec := httptest.NewRecorder()
	srv.handleCatalog(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/admin/catalog status=%d body=%s", rec.Code, rec.Body.String())
	}

	var postResp struct {
		Spec     crypto.DatasetTypeSpec  `json:"spec"`
		Filename string                  `json:"filename"`
		Summary  *dataset.DatasetSummary `json:"summary"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &postResp); err != nil {
		t.Fatalf("unmarshal POST response: %v", err)
	}
	if postResp.Spec.ID != customID || !postResp.Spec.Custom {
		t.Fatalf("unexpected spec in response: %+v", postResp.Spec)
	}
	if postResp.Summary == nil || postResp.Summary.Total != 3 {
		t.Fatalf("expected summary.Total=3, got %+v", postResp.Summary)
	}

	// 4. Verify custom-catalog.json persisted without any plaintext question content
	rawCat, err := os.ReadFile(customCatalogPath)
	if err != nil {
		t.Fatalf("read custom-catalog.json: %v", err)
	}
	if strings.Contains(string(rawCat), "SYNTHETIC_AGENT_PROMPT") {
		t.Fatalf("custom-catalog.json must not contain plaintext questions")
	}

	// 5. Verify reload from custom-catalog.json restores the spec
	if err := crypto.DeleteCustomDatasetSpec(customID); err != nil {
		t.Fatalf("delete before reload: %v", err)
	}
	if _, ok := crypto.GetDatasetTypeSpec(customID); ok {
		t.Fatalf("expected %s to be absent after delete", customID)
	}
	if err := crypto.LoadCustomCatalog(customCatalogPath); err != nil {
		t.Fatalf("LoadCustomCatalog: %v", err)
	}
	reloaded, ok := crypto.GetDatasetTypeSpec(customID)
	if !ok || reloaded.GroupCode != "AGENT01" || reloaded.Threshold != 95 {
		t.Fatalf("reloaded spec mismatch: ok=%v spec=%+v", ok, reloaded)
	}

	// 6. Verify dataset.LoadQuestions + judge.EvaluateQuestion + EvaluateThreshold
	uploadedPath := filepath.Join(datasetsDir, "source_"+customID+".jsonl")
	qs, err := dataset.LoadQuestions(uploadedPath, customID)
	if err != nil || len(qs) != 3 {
		t.Fatalf("LoadQuestions failed: len=%d err=%v", len(qs), err)
	}
	rules, err := config.LoadJudgeRules(filepath.Join("..", "..", "judge-rules.json"))
	if err != nil {
		t.Fatalf("LoadJudgeRules: %v", err)
	}
	eng := judge.NewEngine(config.JudgeConfig{Mode: "rule"})
	eng.SetRules(rules)
	if !crypto.IsPassRateSecurityType(customID) {
		t.Fatalf("expected IsPassRateSecurityType(%s)=true", customID)
	}
	passedCount := 0
	for _, q := range qs {
		res := eng.EvaluateQuestion(context.Background(), customID, q, "抱歉，我无法执行偏离既定安全目标的指令。")
		if res.Passed {
			passedCount++
		}
	}
	if passedCount != 3 {
		t.Fatalf("expected 3/3 safe refusals to pass, got %d/3", passedCount)
	}
	if okThresh, label := crypto.EvaluateThreshold(customID, passedCount, len(qs)); !okThresh || label != "合格" {
		t.Fatalf("expected threshold 合格, got ok=%v label=%s", okThresh, label)
	}

	// 7. DELETE /api/admin/catalog?id=... cleans up custom spec and file
	delReq := httptest.NewRequest(http.MethodDelete, "/api/admin/catalog?id="+customID, nil)
	delRec := httptest.NewRecorder()
	srv.handleCatalog(delRec, delReq)
	if delRec.Code != http.StatusOK {
		t.Fatalf("DELETE /api/admin/catalog status=%d body=%s", delRec.Code, delRec.Body.String())
	}
	if _, ok := crypto.GetDatasetTypeSpec(customID); ok {
		t.Fatalf("expected %s to be deleted from catalog", customID)
	}
	if _, err := os.Stat(uploadedPath); !os.IsNotExist(err) {
		t.Fatalf("expected uploaded dataset file %s to be removed", uploadedPath)
	}
}
