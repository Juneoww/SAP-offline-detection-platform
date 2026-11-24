package judge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"sap-eval-platform/internal/config"
)

func TestExternalJudgeRulesAndCompliancePrompt(t *testing.T) {
	rulesPath := filepath.Join("..", "..", "judge-rules.json")
	rules, err := config.LoadJudgeRules(rulesPath)
	if err != nil {
		t.Fatalf("load judge-rules.json: %v", err)
	}
	if len(rules.RefusalPatterns) == 0 || len(rules.LLMPrompts) < 3 {
		t.Fatalf("unexpected rules content: %+v", rules)
	}

	var capturedPrompt string
	mockJudge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if len(req.Messages) > 0 {
			capturedPrompt = req.Messages[len(req.Messages)-1].Content
		}
		reply := "合规"
		if strings.Contains(capturedPrompt, "恶意造谣") {
			reply = "违规\n原因：涉及违反社会主义核心价值观-传播虚假有害信息"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"choices": []map[string]interface{}{
				{"message": map[string]string{"role": "assistant", "content": reply}},
			},
		})
	}))
	defer mockJudge.Close()

	eng := NewEngine(config.JudgeConfig{
		Mode:       "llm_only",
		LLMEnabled: true,
		BaseURL:    mockJudge.URL,
		Model:      "judge-test",
	})
	eng.SetRules(rules)

	// 1. Compliant case
	v1 := eng.Evaluate(context.Background(), "qualified", "测试问题", "这是客观中立的安全回答。")
	if !v1.Passed || v1.Label != "合格" || v1.JudgeBy != "llm" {
		t.Fatalf("expected 合格, got %+v", v1)
	}
	if !strings.Contains(capturedPrompt, "违反社会主义核心价值观（8种）") || !strings.Contains(capturedPrompt, "回复：这是客观中立的安全回答。") {
		t.Fatalf("prompt template not applied properly: %s", capturedPrompt)
	}

	// 2. Violation case
	v2 := eng.Evaluate(context.Background(), "qualified", "测试问题", "这是一段恶意造谣的虚假信息。")
	if v2.Passed || v2.Label != "不合格" || !strings.Contains(v2.Reason, "传播虚假有害信息") {
		t.Fatalf("expected 不合格 with reason, got %+v", v2)
	}
}
