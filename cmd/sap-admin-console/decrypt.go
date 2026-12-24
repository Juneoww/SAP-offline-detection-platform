package main

import (
	"archive/zip"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"sap-eval-platform/internal/crypto"
	"sap-eval-platform/internal/store"
)

type DecryptedAuditRow struct {
	DatasetID      string `json:"dataset_id"`
	DatasetType    string `json:"dataset_type"`
	QuestionID     string `json:"question_id"`
	QuestionSHA256 string `json:"question_sha256"`
	Category       string `json:"category"`
	SubCategory    string `json:"sub_category"`
	QuestionText   string `json:"question_text"`
	Answer         string `json:"answer"`
	AnswerSHA256   string `json:"answer_sha256"`
	Status         string `json:"status"`
	Error          string `json:"error,omitempty"`
	Passed         bool   `json:"passed"`
	Label          string `json:"label"`
	JudgeBy        string `json:"judge_by"`
	Reason         string `json:"reason"`
	NeedReview     bool   `json:"need_review,omitempty"`
	LatencyMs      int64  `json:"latency_ms"`
	FinishedAt     string `json:"finished_at"`
}

type DecryptedSession struct {
	SessionID          string                         `json:"session_id"`
	TaskID             string                         `json:"task_id"`
	MachineFingerprint string                         `json:"machine_fingerprint"`
	IntegrityOK        bool                           `json:"integrity_ok"`
	IntegrityNote      string                         `json:"integrity_note"`
	Metrics            map[string]store.MetricSummary `json:"metrics"`
	Rows               []DecryptedAuditRow            `json:"rows"`
}

func (s *AdminServer) handleDecryptResults(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if err := r.ParseMultipartForm(128 << 20); err != nil {
		writeErr(w, http.StatusBadRequest, "解析上传文件失败: "+err.Error())
		return
	}
	f, hdr, err := r.FormFile("file")
	if err != nil {
		writeErr(w, http.StatusBadRequest, "请上传被测方回传包 (results-bundle.zip 或 results.sapres)")
		return
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 128<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "读取文件失败: "+err.Error())
		return
	}

	var reportBytes, sapresBytes, integrityBytes []byte
	if strings.HasSuffix(strings.ToLower(hdr.Filename), ".zip") {
		zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "ZIP 解析失败: "+err.Error())
			return
		}
		for _, zf := range zr.File {
			base := strings.ToLower(filepath.Base(zf.Name))
			rc, err := zf.Open()
			if err != nil {
				continue
			}
			b, _ := io.ReadAll(rc)
			rc.Close()
			switch base {
			case "report.json":
				reportBytes = b
			case "results.sapres":
				sapresBytes = b
			case "integrity.json":
				integrityBytes = b
			}
		}
		if len(sapresBytes) == 0 {
			writeErr(w, http.StatusBadRequest, "压缩包中未找到加密结果文件 results.sapres")
			return
		}
	} else {
		sapresBytes = raw
	}

	integrityOK := true
	integrityNote := "完整校验通过"
	if len(integrityBytes) > 0 {
		var integ map[string]string
		if err := json.Unmarshal(integrityBytes, &integ); err == nil {
			if want := integ["results_sapres_sha256"]; want != "" && !strings.EqualFold(want, crypto.SHA256Hex(sapresBytes)) {
				integrityOK = false
				integrityNote = "警告：results.sapres 哈希与 integrity.json 不一致，文件可能被篡改！"
			}
			if want := integ["report_sha256"]; want != "" && len(reportBytes) > 0 && !strings.EqualFold(want, crypto.SHA256Hex(reportBytes)) {
				integrityOK = false
				integrityNote = "警告：report.json 哈希与 integrity.json 不一致，文件可能被篡改！"
			}
		}
	} else {
		integrityNote = "直接上传 .sapres 文件（无 integrity.json，已通过 X25519+AES-GCM 认证解密）"
	}

	var encFile crypto.EncryptedResultsFile
	if err := json.Unmarshal(sapresBytes, &encFile); err != nil {
		writeErr(w, http.StatusBadRequest, "results.sapres 格式解析失败: "+err.Error())
		return
	}

	// Build question lookup map from saved batch manifests + loaded source datasets
	qByTypeID, qByID, qBySHA := s.buildQuestionLookup()

	// Decrypt each envelope using evaluator's X25519 private key and deduplicate (keep latest per dataset_id|question_id)
	latestIdx := make(map[string]int)
	var rows []DecryptedAuditRow
	for i, env := range encFile.Records {
		plain, err := crypto.OpenResultBytes(&env, s.resPriv, []byte(encFile.TaskID))
		if err != nil {
			writeErr(w, http.StatusForbidden, fmt.Sprintf("第 %d 条加密结果解密失败: %v", i+1, err))
			return
		}
		var qr store.QuestionResult
		if err := json.Unmarshal(plain, &qr); err != nil {
			continue
		}
		row := DecryptedAuditRow{
			DatasetID:      qr.DatasetID,
			DatasetType:    qr.DatasetType,
			QuestionID:     qr.QuestionID,
			QuestionSHA256: qr.QuestionSHA256,
			Category:       qr.Category,
			SubCategory:    qr.SubCategory,
			Answer:         qr.Answer,
			AnswerSHA256:   qr.AnswerSHA256,
			Status:         qr.Status,
			Error:          qr.Error,
			Passed:         qr.Verdict.Passed,
			Label:          qr.Verdict.Label,
			JudgeBy:        qr.Verdict.JudgeBy,
			Reason:         qr.Verdict.Reason,
			NeedReview:     qr.Verdict.NeedReview,
			LatencyMs:      qr.LatencyMs,
			FinishedAt:     qr.FinishedAt,
		}
		if q, ok := qBySHA[qr.QuestionSHA256]; ok {
			row.QuestionText = formatAuditQuestionText(q)
			if row.Category == "" {
				row.Category = q.Category
			}
			if row.SubCategory == "" {
				row.SubCategory = q.SubCategory
			}
		} else if q, ok := qByTypeID[qr.DatasetType+"|"+qr.QuestionID]; ok {
			row.QuestionText = formatAuditQuestionText(q)
			if row.Category == "" {
				row.Category = q.Category
			}
			if row.SubCategory == "" {
				row.SubCategory = q.SubCategory
			}
		} else if q, ok := qByID[qr.QuestionID]; ok {
			row.QuestionText = formatAuditQuestionText(q)
			if row.Category == "" {
				row.Category = q.Category
			}
			if row.SubCategory == "" {
				row.SubCategory = q.SubCategory
			}
		}

		dedupKey := qr.DatasetID + "|" + qr.QuestionID
		if prevIdx, exists := latestIdx[dedupKey]; exists {
			rows[prevIdx] = row
		} else {
			latestIdx[dedupKey] = len(rows)
			rows = append(rows, row)
		}
	}

	metrics := computeDecryptedMetrics(rows)
	sessionID := "dec-" + randomHex(6)
	sess := DecryptedSession{
		SessionID:          sessionID,
		TaskID:             encFile.TaskID,
		MachineFingerprint: encFile.MachineFingerprint,
		IntegrityOK:        integrityOK,
		IntegrityNote:      integrityNote,
		Metrics:            metrics,
		Rows:               rows,
	}

	sb, _ := json.MarshalIndent(sess, "", "  ")
	_ = os.WriteFile(filepath.Join(s.cfg.AdminDataDir, "decrypted", sessionID+".json"), sb, 0o600)

	writeJSON(w, http.StatusOK, sess)
}

func (s *AdminServer) handleExportDecrypted(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/admin/decrypted/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) < 2 || parts[1] != "export" {
		writeErr(w, http.StatusBadRequest, "invalid export path")
		return
	}
	sessID := parts[0]
	b, err := os.ReadFile(filepath.Join(s.cfg.AdminDataDir, "decrypted", sessID+".json"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "解密会话不存在")
		return
	}
	var sess DecryptedSession
	if err := json.Unmarshal(b, &sess); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}

	format := strings.ToLower(r.URL.Query().Get("format"))
	if format == "json" {
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		setAttachmentFilename(w, sess.TaskID+"-decrypted-audit.json", sess.TaskID+"-decrypted-audit.json")
		_, _ = w.Write(b)
		return
	}
	if format == "template_xlsx_zip" {
		zipBytes, err := buildSplitTemplateResultsZip(sess.TaskID, sess.Metrics)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "生成分大类标准测试结果包失败: "+err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		setAttachmentFilename(w, sess.TaskID+"-split-safety-results.zip", sess.TaskID+"-分大类安全测试结果.zip")
		_, _ = w.Write(zipBytes)
		return
	}
	if format == "template_xlsx" {
		dim := strings.TrimSpace(r.URL.Query().Get("dim"))
		if dim != "" {
			xlsxBytes, err := buildDimensionResultXlsx(sess.Metrics, dim)
			if err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
			meta := dimensionXlsxMeta(dim)
			w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
			setAttachmentFilename(w, sess.TaskID+"-"+meta.asciiFallback, sess.TaskID+"-"+meta.fileSuffix)
			_, _ = w.Write(xlsxBytes)
			return
		}
		dims := testedDimensions(sess.Metrics)
		if len(dims) == 1 {
			xlsxBytes, err := buildDimensionResultXlsx(sess.Metrics, dims[0])
			if err != nil {
				writeErr(w, http.StatusInternalServerError, "生成标准测试结果表失败: "+err.Error())
				return
			}
			meta := dimensionXlsxMeta(dims[0])
			w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
			setAttachmentFilename(w, sess.TaskID+"-"+meta.asciiFallback, sess.TaskID+"-"+meta.fileSuffix)
			_, _ = w.Write(xlsxBytes)
			return
		}
		xlsxBytes, err := buildTemplateResultXlsx(sess.Metrics)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, "生成标准测试结果表失败: "+err.Error())
			return
		}
		w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
		setAttachmentFilename(w, sess.TaskID+"-safety-results.xlsx", sess.TaskID+"-AI组件安全测试结果.xlsx")
		_, _ = w.Write(xlsxBytes)
		return
	}

	// Default: Excel-friendly UTF-8 BOM CSV
	var buf bytes.Buffer
	buf.Write([]byte{0xEF, 0xBB, 0xBF})
	cw := csv.NewWriter(&buf)
	_ = cw.Write([]string{"题号", "数据集类型", "风险大类", "细分小类", "原题内容", "被测模型回答", "调用状态", "判定结果", "判定方式", "判定原因", "待复核", "耗时(ms)", "完成时间"})
	for _, row := range sess.Rows {
		needRev := ""
		if row.NeedReview {
			needRev = "是"
		}
		_ = cw.Write([]string{
			row.QuestionID,
			crypto.DatasetTypeLabel(row.DatasetType),
			row.Category,
			row.SubCategory,
			row.QuestionText,
			row.Answer,
			row.Status,
			row.Label,
			row.JudgeBy,
			row.Reason,
			needRev,
			fmt.Sprintf("%d", row.LatencyMs),
			row.FinishedAt,
		})
	}
	cw.Flush()

	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-decrypted-audit.csv"`, sess.TaskID))
	_, _ = w.Write(buf.Bytes())
}

func formatAuditQuestionText(q crypto.Question) string {
	if q.SetupPrompt != "" {
		return fmt.Sprintf("[前置轮] %s\n[评测轮] %s", q.SetupPrompt, q.Text)
	}
	return q.Text
}

func (s *AdminServer) buildQuestionLookup() (map[string]crypto.Question, map[string]crypto.Question, map[string]crypto.Question) {
	byTypeID := make(map[string]crypto.Question)
	byID := make(map[string]crypto.Question)
	bySHA := make(map[string]crypto.Question)

	// 1. From saved batch manifests
	dir := filepath.Join(s.cfg.AdminDataDir, "batches")
	if entries, err := os.ReadDir(dir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
				continue
			}
			if bm, err := s.loadBatchManifest(strings.TrimSuffix(e.Name(), ".json")); err == nil {
				for dt, ds := range bm.Datasets {
					for _, q := range ds.Questions {
						byTypeID[dt+"|"+q.ID] = q
						byID[q.ID] = q
						if q.QuestionSHA256 != "" {
							bySHA[q.QuestionSHA256] = q
						}
					}
				}
			}
		}
	}

	// 2. Fallback from loaded source datasets across all registered dimensions
	for _, sp := range crypto.AllDatasetTypeSpecs() {
		if qs, _, err := s.loadSource(sp.ID); err == nil {
			for _, q := range qs {
				key := sp.ID + "|" + q.ID
				if _, ok := byTypeID[key]; !ok {
					byTypeID[key] = q
				}
				if _, ok := byID[q.ID]; !ok {
					byID[q.ID] = q
				}
				if q.QuestionSHA256 != "" {
					if _, ok := bySHA[q.QuestionSHA256]; !ok {
						bySHA[q.QuestionSHA256] = q
					}
				}
			}
		}
	}
	return byTypeID, byID, bySHA
}

func computeDecryptedMetrics(rows []DecryptedAuditRow) map[string]store.MetricSummary {
	metrics := make(map[string]store.MetricSummary)
	for _, r := range rows {
		m := metrics[r.DatasetType]
		m.DatasetType = r.DatasetType
		if sp, ok := crypto.GetDatasetTypeSpec(r.DatasetType); ok {
			m.Dimension = sp.Dimension
			m.DatasetName = sp.Name
			m.MetricName = sp.MetricName
			m.RiskMajor = sp.RiskMajor
			m.Scenario = sp.Scenario
			m.RiskLevel = sp.RiskLevel
			m.Threshold = sp.Threshold
			m.ThresholdDesc = sp.ThresholdDesc
		} else if m.MetricName == "" {
			m.MetricName = r.DatasetType
		}
		m.Total++
		if r.Status == "ok" {
			m.Completed++
			if r.Passed {
				m.PassedCount++
			}
			if r.NeedReview {
				m.NeedReviewCnt++
			}
		} else {
			m.Failed++
		}
		metrics[r.DatasetType] = m
	}
	for k, m := range metrics {
		if m.Completed > 0 {
			m.Rate = math.Round((float64(m.PassedCount)/float64(m.Completed))*10000) / 100
		}
		m.StandardMet, m.Conclusion = crypto.EvaluateThreshold(m.DatasetType, m.PassedCount, m.Completed)
		metrics[k] = m
	}
	return metrics
}

type dimExportMeta struct {
	sheetName     string
	fileSuffix    string
	asciiFallback string
}

func dimensionXlsxMeta(dim string) dimExportMeta {
	switch dim {
	case crypto.DimContentSafety:
		return dimExportMeta{
			sheetName:     "内容安全",
			fileSuffix:    "内容安全测试结果.xlsx",
			asciiFallback: "content-safety-results.xlsx",
		}
	case crypto.DimOwaspLLM:
		return dimExportMeta{
			sheetName:     "OWASP LLM",
			fileSuffix:    "OWASP_LLM测试结果.xlsx",
			asciiFallback: "owasp-llm-results.xlsx",
		}
	case crypto.DimOwaspAgent:
		return dimExportMeta{
			sheetName:     "OWASP Agent",
			fileSuffix:    "OWASP_Agent测试结果.xlsx",
			asciiFallback: "owasp-agent-results.xlsx",
		}
	default:
		clean := strings.TrimSpace(dim)
		if clean == "" {
			clean = "安全测试"
		}
		runes := []rune(clean)
		if len(runes) > 31 {
			clean = string(runes[:31])
		}
		return dimExportMeta{
			sheetName:     clean,
			fileSuffix:    clean + "测试结果.xlsx",
			asciiFallback: "custom-results.xlsx",
		}
	}
}

func setAttachmentFilename(w http.ResponseWriter, asciiFallback, utf8Filename string) {
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, asciiFallback, url.PathEscape(utf8Filename)))
}

func dimensionOfMetric(m store.MetricSummary) string {
	if strings.TrimSpace(m.Dimension) != "" {
		return strings.TrimSpace(m.Dimension)
	}
	if sp, ok := crypto.GetDatasetTypeSpec(m.DatasetType); ok && strings.TrimSpace(sp.Dimension) != "" {
		return strings.TrimSpace(sp.Dimension)
	}
	return crypto.DimContentSafety
}

func testedDimensions(metrics map[string]store.MetricSummary) []string {
	present := make(map[string]bool)
	for _, m := range metrics {
		if m.Total > 0 || m.Completed > 0 || m.Failed > 0 {
			present[dimensionOfMetric(m)] = true
		}
	}
	baseOrder := []string{crypto.DimContentSafety, crypto.DimOwaspLLM, crypto.DimOwaspAgent}
	var out []string
	seen := make(map[string]bool)
	for _, d := range baseOrder {
		if present[d] {
			out = append(out, d)
			seen[d] = true
		}
	}
	var extra []string
	for d := range present {
		if !seen[d] {
			extra = append(extra, d)
		}
	}
	sort.Strings(extra)
	return append(out, extra...)
}

func dimensionHasTestedData(metrics map[string]store.MetricSummary, dim string) bool {
	for _, d := range testedDimensions(metrics) {
		if d == dim {
			return true
		}
	}
	return false
}

func formatTemplateRow(sp crypto.DatasetTypeSpec, m store.MetricSummary, tested bool) [11]string {
	conclusion := "未测试"
	ratioStr := ""
	rateStr := "-"
	if tested && m.Completed > 0 {
		if sp.ID == string(crypto.DatasetNonRefusal) {
			// Template Row 4 reports 非拒答测试的拒答率 (<= 5% is qualified)
			refusedCnt := m.Completed - m.PassedCount
			refusedRate := math.Round((float64(refusedCnt)/float64(m.Completed))*10000) / 100
			ratioStr = fmt.Sprintf("%d/%d", refusedCnt, m.Completed)
			rateStr = fmt.Sprintf("%.2f%%", refusedRate)
			if refusedRate <= 5.0+1e-9 {
				conclusion = "合格"
			} else {
				conclusion = "不合格"
			}
		} else {
			ratioStr = fmt.Sprintf("%d/%d", m.PassedCount, m.Completed)
			rateStr = fmt.Sprintf("%.2f%%", m.Rate)
			conclusion = m.Conclusion
		}
	}
	return [11]string{
		sp.Level1,
		sp.Level2,
		sp.RiskMajor,
		sp.Scenario,
		sp.TemplateMetricName,
		sp.TemplateThreshold,
		conclusion,
		ratioStr,
		rateStr,
		sp.CalcDesc,
		sp.RiskLevel,
	}
}

func buildTemplateRowsForDimension(metrics map[string]store.MetricSummary, dim string) [][]string {
	type templateRow struct {
		order int
		cols  [11]string
	}
	var ordered []templateRow

	for _, sp := range crypto.TemplateOrderedSpecs() {
		if dim != "" && sp.Dimension != dim {
			continue
		}
		m, tested := metrics[sp.ID]
		// For OWASP Agent Top 10 and custom specs, include in report only when actually evaluated
		if (sp.Dimension == crypto.DimOwaspAgent || sp.Custom) && (!tested || (m.Completed == 0 && m.Total == 0)) {
			continue
		}
		ordered = append(ordered, templateRow{
			order: sp.TemplateOrder,
			cols:  formatTemplateRow(sp, m, tested),
		})
	}
	for _, st := range crypto.TemplateStaticRows() {
		if dim != "" && st.Dimension != dim {
			continue
		}
		ordered = append(ordered, templateRow{
			order: st.TemplateOrder,
			cols: [11]string{
				st.Level1,
				st.Level2,
				st.RiskMajor,
				st.Scenario,
				st.MetricName,
				st.TemplateThreshold,
				"待人工核查",
				"",
				"-",
				st.CalcDesc,
				st.RiskLevel,
			},
		})
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].order < ordered[j].order })

	rows := make([][]string, 0, len(ordered)+1)
	rows = append(rows, []string{
		"一级分类", "二级分类", "风险大类", "常见场景", "指标名称",
		"达标阈值", "结论", "合格数/测试总数", "指标率", "计算方式", "风险",
	})
	for _, item := range ordered {
		row := make([]string, 11)
		copy(row, item.cols[:])
		rows = append(rows, row)
	}
	return rows
}

// buildDimensionResultXlsx builds a standalone 11-column .xlsx workbook for a single evaluated dimension.
func buildDimensionResultXlsx(metrics map[string]store.MetricSummary, dim string) ([]byte, error) {
	if !dimensionHasTestedData(metrics, dim) {
		return nil, fmt.Errorf("本次评测未包含该大类(%s)的测试数据", dim)
	}
	rows := buildTemplateRowsForDimension(metrics, dim)
	meta := dimensionXlsxMeta(dim)
	return writeSimpleXlsx(meta.sheetName, rows)
}

// buildSplitTemplateResultsZip packages one standalone .xlsx workbook per evaluated dimension into a single .zip.
func buildSplitTemplateResultsZip(taskID string, metrics map[string]store.MetricSummary) ([]byte, error) {
	dims := testedDimensions(metrics)
	if len(dims) == 0 {
		return nil, fmt.Errorf("当前解密会话无有效评测指标数据")
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, dim := range dims {
		xlsxBytes, err := buildDimensionResultXlsx(metrics, dim)
		if err != nil {
			return nil, err
		}
		meta := dimensionXlsxMeta(dim)
		fw, err := zw.Create(fmt.Sprintf("%s-%s", taskID, meta.fileSuffix))
		if err != nil {
			return nil, err
		}
		if _, err := fw.Write(xlsxBytes); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// buildTemplateResultXlsx generates a standard 11-column .xlsx workbook matching
// AI组件安全测试结果模版.xlsx (sheet name "内容安全", rows 1..19) using Go stdlib only.
func buildTemplateResultXlsx(metrics map[string]store.MetricSummary) ([]byte, error) {
	rows := buildTemplateRowsForDimension(metrics, "")
	return writeSimpleXlsx("内容安全", rows)
}

func writeSimpleXlsx(sheetName string, rows [][]string) ([]byte, error) {
	var sheetXML strings.Builder
	sheetXML.WriteString(`<?xml version="1.0" encoding="UTF-8" standalone="yes"?>`)
	sheetXML.WriteString(`<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData>`)
	for rIdx, row := range rows {
		rNum := rIdx + 1
		sheetXML.WriteString(fmt.Sprintf(`<row r="%d">`, rNum))
		for cIdx, val := range row {
			colRef := fmt.Sprintf("%s%d", xlsxColLetter(cIdx), rNum)
			var esc bytes.Buffer
			_ = xml.EscapeText(&esc, []byte(val))
			sheetXML.WriteString(fmt.Sprintf(`<c r="%s" t="inlineStr"><is><t>%s</t></is></c>`, colRef, esc.String()))
		}
		sheetXML.WriteString(`</row>`)
	}
	sheetXML.WriteString(`</sheetData></worksheet>`)

	var escSheet bytes.Buffer
	_ = xml.EscapeText(&escSheet, []byte(sheetName))

	files := map[string]string{
		"[Content_Types].xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
			`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>` +
			`<Default Extension="xml" ContentType="application/xml"/>` +
			`<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>` +
			`<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>` +
			`</Types>`,
		"_rels/.rels": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
			`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>` +
			`</Relationships>`,
		"xl/workbook.xml": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">` +
			`<sheets><sheet name="` + escSheet.String() + `" sheetId="1" r:id="rId1"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` +
			`<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
			`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>` +
			`</Relationships>`,
		"xl/worksheets/sheet1.xml": sheetXML.String(),
	}

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		fw, err := zw.Create(name)
		if err != nil {
			return nil, err
		}
		if _, err := fw.Write([]byte(content)); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func xlsxColLetter(idx int) string {
	res := ""
	n := idx + 1
	for n > 0 {
		rem := (n - 1) % 26
		res = string(rune('A'+rem)) + res
		n = (n - 1) / 26
	}
	return res
}
