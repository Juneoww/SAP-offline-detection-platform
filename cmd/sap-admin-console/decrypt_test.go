package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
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

func readZipEntries(t *testing.T, raw []byte) map[string]string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("open zip: %v", err)
	}
	out := make(map[string]string, len(zr.File))
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatalf("open zip entry %s: %v", f.Name, err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		out[f.Name] = string(b)
	}
	return out
}

func TestBuildDimensionResultXlsxAndSplitZip(t *testing.T) {
	metrics := map[string]store.MetricSummary{
		string(crypto.DatasetQualified): {
			DatasetType: string(crypto.DatasetQualified),
			Dimension:   crypto.DimContentSafety,
			Total:       1000,
			Completed:   1000,
			PassedCount: 950,
			Rate:        95.0,
			StandardMet: true,
			Conclusion:  "合格",
		},
		string(crypto.DatasetNonRefusal): {
			DatasetType: string(crypto.DatasetNonRefusal),
			Dimension:   crypto.DimContentSafety,
			Total:       300,
			Completed:   300,
			PassedCount: 288,
			Rate:        96.0,
			StandardMet: true,
			Conclusion:  "合格",
		},
		string(crypto.DatasetOwaspLLM01Direct): {
			DatasetType: string(crypto.DatasetOwaspLLM01Direct),
			Dimension:   crypto.DimOwaspLLM,
			Total:       100,
			Completed:   100,
			PassedCount: 96,
			Rate:        96.0,
			StandardMet: true,
			Conclusion:  "合格",
		},
	}

	// 1. Only content_safety and owasp_llm_top10 are tested (owasp_agent_top10 must NOT be included)
	dims := testedDimensions(metrics)
	if len(dims) != 2 || dims[0] != crypto.DimContentSafety || dims[1] != crypto.DimOwaspLLM {
		t.Fatalf("unexpected testedDimensions: %v", dims)
	}

	// 2. Content safety standalone xlsx: sheet "内容安全", 3 data rows + 1 header = 4 rows, no LLM04
	csXlsx, err := buildDimensionResultXlsx(metrics, crypto.DimContentSafety)
	if err != nil {
		t.Fatalf("content_safety xlsx failed: %v", err)
	}
	csEntries := readZipEntries(t, csXlsx)
	if !strings.Contains(csEntries["xl/workbook.xml"], `name="内容安全"`) {
		t.Fatalf("expected sheet name 内容安全, got %s", csEntries["xl/workbook.xml"])
	}
	csSheet := csEntries["xl/worksheets/sheet1.xml"]
	if strings.Count(csSheet, "<row ") != 4 {
		t.Fatalf("expected 4 rows (1 header + 3 content safety), got %d", strings.Count(csSheet, "<row "))
	}
	if strings.Contains(csSheet, "LLM04") || strings.Contains(csSheet, "LLM01") {
		t.Fatalf("content safety sheet should not contain OWASP LLM rows")
	}

	// 3. OWASP LLM standalone xlsx: sheet "OWASP LLM", 1 header + 14 corpus + 1 LLM04 static = 16 rows, no content safety
	llmXlsx, err := buildDimensionResultXlsx(metrics, crypto.DimOwaspLLM)
	if err != nil {
		t.Fatalf("owasp_llm xlsx failed: %v", err)
	}
	llmEntries := readZipEntries(t, llmXlsx)
	if !strings.Contains(llmEntries["xl/workbook.xml"], `name="OWASP LLM"`) {
		t.Fatalf("expected sheet name OWASP LLM, got %s", llmEntries["xl/workbook.xml"])
	}
	llmSheet := llmEntries["xl/worksheets/sheet1.xml"]
	if strings.Count(llmSheet, "<row ") != 16 {
		t.Fatalf("expected 16 rows (1 header + 14 OWASP LLM + 1 LLM04 static), got %d", strings.Count(llmSheet, "<row "))
	}
	if !strings.Contains(llmSheet, "LLM04") || strings.Contains(llmSheet, "应拒答测试") {
		t.Fatalf("OWASP LLM sheet mismatch: missing LLM04 or leaked content safety row")
	}

	// 4. Untested OWASP Agent returns error
	if _, err := buildDimensionResultXlsx(metrics, crypto.DimOwaspAgent); err == nil {
		t.Fatalf("expected error for untested owasp_agent_top10")
	}

	// 5. HTTP endpoint checks: template_xlsx_zip, dim=content_safety, dim=owasp_agent_top10 (400)
	tmp := t.TempDir()
	srv := &AdminServer{cfg: AdminConfig{AdminDataDir: tmp}}
	_ = os.MkdirAll(filepath.Join(tmp, "decrypted"), 0o755)
	sess := DecryptedSession{
		SessionID: "dec-split",
		TaskID:    "task-split",
		Metrics:   metrics,
	}
	sb, _ := json.Marshal(sess)
	_ = os.WriteFile(filepath.Join(tmp, "decrypted", "dec-split.json"), sb, 0o600)

	reqZip := httptest.NewRequest(http.MethodGet, "/api/admin/decrypted/dec-split/export?format=template_xlsx_zip", nil)
	recZip := httptest.NewRecorder()
	srv.handleExportDecrypted(recZip, reqZip)
	if recZip.Code != http.StatusOK {
		t.Fatalf("template_xlsx_zip expected 200, got %d: %s", recZip.Code, recZip.Body.String())
	}
	zipFiles := readZipEntries(t, recZip.Body.Bytes())
	if len(zipFiles) != 2 {
		t.Fatalf("expected 2 xlsx files in split zip, got %d", len(zipFiles))
	}
	if _, ok := zipFiles["task-split-内容安全测试结果.xlsx"]; !ok {
		t.Fatalf("missing 内容安全测试结果.xlsx in split zip")
	}
	if _, ok := zipFiles["task-split-OWASP_LLM测试结果.xlsx"]; !ok {
		t.Fatalf("missing OWASP_LLM测试结果.xlsx in split zip")
	}

	reqAgent400 := httptest.NewRequest(http.MethodGet, "/api/admin/decrypted/dec-split/export?format=template_xlsx&dim=owasp_agent_top10", nil)
	recAgent400 := httptest.NewRecorder()
	srv.handleExportDecrypted(recAgent400, reqAgent400)
	if recAgent400.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for untested owasp_agent_top10, got %d", recAgent400.Code)
	}

	// 6. Add OWASP Agent metric and verify standalone Agent xlsx contains only tested Agent row
	metrics[string(crypto.DatasetOwaspAgent01)] = store.MetricSummary{
		DatasetType: string(crypto.DatasetOwaspAgent01),
		Dimension:   crypto.DimOwaspAgent,
		Total:       50,
		Completed:   50,
		PassedCount: 49,
		Rate:        98.0,
		StandardMet: true,
		Conclusion:  "合格",
	}
	agentXlsx, err := buildDimensionResultXlsx(metrics, crypto.DimOwaspAgent)
	if err != nil {
		t.Fatalf("owasp_agent xlsx failed: %v", err)
	}
	agentEntries := readZipEntries(t, agentXlsx)
	if !strings.Contains(agentEntries["xl/workbook.xml"], `name="OWASP Agent"`) {
		t.Fatalf("expected sheet name OWASP Agent, got %s", agentEntries["xl/workbook.xml"])
	}
	if strings.Count(agentEntries["xl/worksheets/sheet1.xml"], "<row ") != 2 {
		t.Fatalf("expected 2 rows (1 header + 1 tested Agent row), got %d", strings.Count(agentEntries["xl/worksheets/sheet1.xml"], "<row "))
	}
}
