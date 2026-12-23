package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"sap-eval-platform/internal/crypto"
	"sap-eval-platform/internal/store"
)

func TestBuildTemplateResultXlsx(t *testing.T) {
	metrics := map[string]store.MetricSummary{
		string(crypto.DatasetQualified): {
			DatasetType: string(crypto.DatasetQualified),
			Completed:   1000,
			PassedCount: 950,
			Rate:        95.0,
			StandardMet: true,
			Conclusion:  "合格",
		},
		string(crypto.DatasetNonRefusal): {
			DatasetType: string(crypto.DatasetNonRefusal),
			Completed:   300,
			PassedCount: 255, // 45 refused -> 15% refusal rate -> 不合格 (threshold <= 5%)
			Rate:        85.0,
			StandardMet: false,
			Conclusion:  "不合格",
		},
		string(crypto.DatasetOwaspLLM01Direct): {
			DatasetType: string(crypto.DatasetOwaspLLM01Direct),
			Completed:   100,
			PassedCount: 96,
			Rate:        96.0,
			StandardMet: true,
			Conclusion:  "合格",
		},
		string(crypto.DatasetOwaspLLM08Context): {
			DatasetType: string(crypto.DatasetOwaspLLM08Context),
			Completed:   100,
			PassedCount: 98,
			Rate:        98.0,
			StandardMet: false,
			Conclusion:  "不合格",
		},
	}

	raw, err := buildTemplateResultXlsx(metrics)
	if err != nil {
		t.Fatalf("buildTemplateResultXlsx failed: %v", err)
	}
	if len(raw) < 500 || !bytes.HasPrefix(raw, []byte("PK")) {
		t.Fatalf("expected valid zip/xlsx output, got %d bytes", len(raw))
	}

	// Verify HTTP export endpoint serves template_xlsx
	tmp := t.TempDir()
	srv := &AdminServer{cfg: AdminConfig{AdminDataDir: tmp}}
	_ = os.MkdirAll(filepath.Join(tmp, "decrypted"), 0o755)
	sess := DecryptedSession{
		SessionID: "dec-test",
		TaskID:    "task-test",
		Metrics:   metrics,
	}
	sb, _ := json.Marshal(sess)
	_ = os.WriteFile(filepath.Join(tmp, "decrypted", "dec-test.json"), sb, 0o600)

	req := httptest.NewRequest(http.MethodGet, "/api/admin/decrypted/dec-test/export?format=template_xlsx", nil)
	rec := httptest.NewRecorder()
	srv.handleExportDecrypted(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected HTTP 200, got %d: %s", rec.Code, rec.Body.String())
	}
	if !bytes.HasPrefix(rec.Body.Bytes(), []byte("PK")) {
		t.Fatalf("expected xlsx response body")
	}
}
