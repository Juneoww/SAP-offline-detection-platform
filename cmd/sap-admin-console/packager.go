package main

import (
	"archive/zip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"sap-eval-platform/internal/crypto"
	"sap-eval-platform/internal/dataset"
)

type BatchDatasetManifest struct {
	DatasetType     string              `json:"dataset_type"`
	Name            string              `json:"name"`
	Mode            string              `json:"mode"`
	Count           int                 `json:"count"`
	PackSHA256      string              `json:"pack_sha256"`
	SelectionSHA256 string              `json:"selection_sha256"`
	MajorCounts     map[string]int      `json:"major_counts"`
	SubCounts       map[string]int      `json:"sub_counts"`
	Questions       []crypto.Question   `json:"questions"`
}

type BatchManifest struct {
	BatchID        string                          `json:"batch_id"`
	BatchTag       string                          `json:"batch_tag"`
	CreatedAt      string                          `json:"created_at"`
	Days           int                             `json:"days"`
	MaxRuns        int                             `json:"max_runs"`
	MachineFP      string                          `json:"machine_fp"`
	DynamicCompile bool                            `json:"dynamic_compile"`
	ZipFilename    string                          `json:"zip_filename"`
	ZipPath        string                          `json:"zip_path"`
	Datasets       map[string]BatchDatasetManifest `json:"datasets"`
}

type BatchSummary struct {
	BatchID        string         `json:"batch_id"`
	BatchTag       string         `json:"batch_tag"`
	CreatedAt      string         `json:"created_at"`
	Days           int            `json:"days"`
	MaxRuns        int            `json:"max_runs"`
	MachineFP      string         `json:"machine_fp"`
	DynamicCompile bool           `json:"dynamic_compile"`
	ZipFilename    string         `json:"zip_filename"`
	Counts         map[string]int `json:"counts"`
	SelectionSHAs  map[string]string `json:"selection_shas"`
}

type BuildDatasetSpec struct {
	DatasetType     string         `json:"dataset_type"`
	Enabled         bool           `json:"enabled"`
	Name            string         `json:"name"`
	Mode            string         `json:"mode"`
	SampleSize      int            `json:"sample_size"`
	CustomSubQuotas map[string]int `json:"custom_sub_quotas"`
	SelectedIDs     []string       `json:"selected_ids"`
	ExcludeIDs      []string       `json:"exclude_ids"`
	Seed            int64          `json:"seed"`
}

func (s *AdminServer) handleBuildRelease(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req struct {
		BatchTag       string             `json:"batch_tag"`
		Days           int                `json:"days"`
		MaxRuns        int                `json:"max_runs"`
		MachineFP      string             `json:"machine_fp"`
		DynamicCompile bool               `json:"dynamic_compile"`
		Datasets       []BuildDatasetSpec `json:"datasets"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "参数解析失败: "+err.Error())
		return
	}
	if req.Days <= 0 {
		req.Days = 30
	}
	if strings.TrimSpace(req.MachineFP) == "" {
		req.MachineFP = "*"
	}
	tag := sanitizeTag(req.BatchTag)
	if tag == "" {
		tag = time.Now().Format("20060102-1504")
	}

	// Determine batch secret & whether to compile fresh batch-bound binaries
	useDynamic := req.DynamicCompile && s.goExe != ""
	batchSecret := crypto.BuildSecretHex()
	if useDynamic {
		batchSecret = randomHex(32)
	}

	batchID := "batch-" + randomHex(6)
	stageRootName := "SAP-离线测试平台-" + tag
	tmpDir, err := os.MkdirTemp("", "sap-release-*")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer os.RemoveAll(tmpDir)

	stageDir := filepath.Join(tmpDir, stageRootName)
	for _, sub := range []string{"datasets", "keys", "web"} {
		if err := os.MkdirAll(filepath.Join(stageDir, sub), 0o755); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	// 1. Prepare tested-party binaries (either fresh cross-compiled with batchSecret, or prebuilt)
	if useDynamic {
		targets := []struct {
			goos   string
			goarch string
			out    string
		}{
			{"windows", "amd64", filepath.Join(stageDir, "sap-eval-console.exe")},
			{"linux", "amd64", filepath.Join(stageDir, "sap-eval-console-linux-amd64")},
			{"linux", "arm64", filepath.Join(stageDir, "sap-eval-console-linux-arm64")},
		}
		ldflags := fmt.Sprintf("-s -w -X sap-eval-platform/internal/crypto.buildSecretHex=%s", batchSecret)
		for _, tg := range targets {
			cmd := exec.Command(s.goExe, "build", "-ldflags="+ldflags, "-o", tg.out, "./cmd/sap-eval-console")
			cmd.Dir = s.workDir
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+tg.goos, "GOARCH="+tg.goarch)
			if out, err := cmd.CombinedOutput(); err != nil {
				writeErr(w, http.StatusInternalServerError, fmt.Sprintf("编译 %s/%s 失败: %v\n%s", tg.goos, tg.goarch, err, string(out)))
				return
			}
		}
	} else {
		copiedAny := false
		for _, bin := range []string{"sap-eval-console.exe", "sap-eval-console-linux-amd64", "sap-eval-console-linux-arm64"} {
			src := filepath.Join(s.workDir, bin)
			if fileExists(src) {
				if err := copyFile(src, filepath.Join(stageDir, bin)); err != nil {
					writeErr(w, http.StatusInternalServerError, err.Error())
					return
				}
				copiedAny = true
			}
		}
		if !copiedAny {
			writeErr(w, http.StatusInternalServerError, "未找到预编译的 sap-eval-console 二进制文件，且未检测到 Go 编译器")
			return
		}
	}

	// 2. Pre-sample & encrypt selected datasets into stageDir/datasets/
	manifest := BatchManifest{
		BatchID:        batchID,
		BatchTag:       tag,
		CreatedAt:      time.Now().UTC().Format(time.RFC3339),
		Days:           req.Days,
		MaxRuns:        req.MaxRuns,
		MachineFP:      req.MachineFP,
		DynamicCompile: useDynamic,
		Datasets:       make(map[string]BatchDatasetManifest),
	}

	now := time.Now().UTC()
	for _, spec := range req.Datasets {
		if !spec.Enabled {
			continue
		}
		if !crypto.ValidDatasetType(spec.DatasetType) {
			writeErr(w, http.StatusBadRequest, "非法数据集类型: "+spec.DatasetType)
			return
		}
		all, _, err := s.loadSource(spec.DatasetType)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}

		var chosen []crypto.Question
		if len(spec.SelectedIDs) > 0 {
			chosen = dataset.SelectByIDs(all, spec.SelectedIDs)
		} else {
			seed := spec.Seed
			if seed == 0 {
				seed = time.Now().UnixNano()
			}
			exMap := make(map[string]bool, len(spec.ExcludeIDs))
			for _, id := range spec.ExcludeIDs {
				exMap[id] = true
			}
			chosen, _ = dataset.SampleQuestions(all, spec.Mode, spec.SampleSize, spec.CustomSubQuotas, exMap, seed)
		}
		if len(chosen) == 0 {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("数据集 %s 选中的题目数量为 0", spec.DatasetType))
			return
		}

		dsName := strings.TrimSpace(spec.Name)
		if dsName == "" {
			dsName = crypto.DatasetTypeLabel(spec.DatasetType)
		}

		pkgID := "pkg-" + randomHex(6)
		packBytes, packSHA, err := crypto.EncryptPackSealed(pkgID, spec.DatasetType, dsName, fmt.Sprintf("批次 %s 预抽样 %d 题", tag, len(chosen)), chosen, batchSecret)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		licPayload := crypto.LicensePayload{
			LicenseID:          "lic-" + randomHex(6),
			IssuedAt:           now.Format(time.RFC3339),
			ExpiresAt:          now.Add(time.Duration(req.Days) * 24 * time.Hour).Format(time.RFC3339),
			MachineFingerprint: req.MachineFP,
			DatasetSHA256:      packSHA,
			DatasetType:        spec.DatasetType,
			MaxRuns:            req.MaxRuns,
			Note:               "batch:" + batchID,
		}
		signedLic, err := crypto.SignLicense(licPayload, s.issuerPriv)
		if err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		licBytes, _ := json.MarshalIndent(signedLic, "", "  ")

		if err := os.WriteFile(filepath.Join(stageDir, "datasets", spec.DatasetType+".sappack"), packBytes, 0o600); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
		if err := os.WriteFile(filepath.Join(stageDir, "datasets", spec.DatasetType+".saplic"), licBytes, 0o644); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}

		stats := dataset.ComputeSampleStats(chosen)
		manifest.Datasets[spec.DatasetType] = BatchDatasetManifest{
			DatasetType:     spec.DatasetType,
			Name:            dsName,
			Mode:            spec.Mode,
			Count:           len(chosen),
			PackSHA256:      packSHA,
			SelectionSHA256: stats.SelectionSHA256,
			MajorCounts:     stats.MajorCounts,
			SubCounts:       stats.SubCounts,
			Questions:       chosen,
		}
	}

	if len(manifest.Datasets) == 0 {
		writeErr(w, http.StatusBadRequest, "请至少启用一个数据集进行打包")
		return
	}

	// 3. Copy ONLY safe tested-party assets & PUBLIC keys (NEVER private keys or plaintext datasets!)
	safeFiles := map[string]string{
		filepath.Join(s.workDir, "config.json"):                        filepath.Join(stageDir, "config.json"),
		filepath.Join(s.workDir, "llm-profiles.json"):                  filepath.Join(stageDir, "llm-profiles.json"),
		filepath.Join(s.workDir, s.cfg.JudgeRulesPath):                 filepath.Join(stageDir, "judge-rules.json"),
		filepath.Join(s.workDir, s.cfg.CustomCatalogPath):              filepath.Join(stageDir, "custom-catalog.json"),
		filepath.Join(s.workDir, "start.cmd"):                          filepath.Join(stageDir, "start.cmd"),
		filepath.Join(s.workDir, "start.sh"):                           filepath.Join(stageDir, "start.sh"),
		filepath.Join(s.workDir, s.cfg.KeysDir, "issuer.pub"):          filepath.Join(stageDir, "keys", "issuer.pub"),
		filepath.Join(s.workDir, s.cfg.KeysDir, "result_encrypt.pub"):  filepath.Join(stageDir, "keys", "result_encrypt.pub"),
		filepath.Join(s.workDir, "docs", "被测方操作手册.md"):                filepath.Join(stageDir, "被测方操作手册.md"),
	}
	for src, dst := range safeFiles {
		if fileExists(src) {
			if err := copyFile(src, dst); err != nil {
				writeErr(w, http.StatusInternalServerError, err.Error())
				return
			}
		}
	}
	if err := copyDir(filepath.Join(s.workDir, "web", "dist"), filepath.Join(stageDir, "web", "dist")); err != nil {
		writeErr(w, http.StatusInternalServerError, "复制前端文件失败: "+err.Error())
		return
	}

	// 4. Zip stageDir into release/SAP-离线测试平台-交付包-<tag>.zip
	zipName := fmt.Sprintf("SAP-离线测试平台-交付包-%s.zip", tag)
	zipPath := filepath.Join(s.cfg.ReleaseDir, zipName)
	if err := zipDirectory(stageDir, stageRootName, zipPath); err != nil {
		writeErr(w, http.StatusInternalServerError, "生成交付压缩包失败: "+err.Error())
		return
	}
	manifest.ZipFilename = zipName
	manifest.ZipPath = zipPath

	// 5. Save batch manifest on evaluator side (contains full selected questions for future decryption join)
	mBytes, _ := json.MarshalIndent(manifest, "", "  ")
	if err := os.WriteFile(filepath.Join(s.cfg.AdminDataDir, "batches", batchID+".json"), mBytes, 0o600); err != nil {
		writeErr(w, http.StatusInternalServerError, "保存批次记录失败: "+err.Error())
		return
	}

	writeJSON(w, http.StatusCreated, map[string]interface{}{
		"batch":        toBatchSummary(&manifest),
		"download_url": "/api/admin/batches/" + batchID + "/download",
		"message":      fmt.Sprintf("交付包已生成：%s（不含任何明文题库与私钥，已启用 X25519 结果公钥加密）", zipName),
	})
}

func (s *AdminServer) handleListBatches(w http.ResponseWriter, r *http.Request) {
	dir := filepath.Join(s.cfg.AdminDataDir, "batches")
	entries, err := os.ReadDir(dir)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]interface{}{"batches": []BatchSummary{}})
		return
	}
	var list []BatchSummary
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		if bm, err := s.loadBatchManifest(strings.TrimSuffix(e.Name(), ".json")); err == nil {
			list = append(list, toBatchSummary(bm))
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].CreatedAt > list[j].CreatedAt })
	writeJSON(w, http.StatusOK, map[string]interface{}{"batches": list})
}

func (s *AdminServer) handleBatchSubroute(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/api/admin/batches/")
	parts := strings.Split(strings.Trim(rest, "/"), "/")
	if len(parts) < 1 || parts[0] == "" {
		writeErr(w, http.StatusBadRequest, "missing batch id")
		return
	}
	batchID := parts[0]
	bm, err := s.loadBatchManifest(batchID)
	if err != nil {
		writeErr(w, http.StatusNotFound, "批次不存在")
		return
	}
	if len(parts) == 2 && parts[1] == "download" {
		if !fileExists(bm.ZipPath) {
			writeErr(w, http.StatusNotFound, "交付压缩包文件不存在")
			return
		}
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, bm.ZipFilename))
		http.ServeFile(w, r, bm.ZipPath)
		return
	}
	writeJSON(w, http.StatusOK, toBatchSummary(bm))
}

func (s *AdminServer) loadBatchManifest(batchID string) (*BatchManifest, error) {
	b, err := os.ReadFile(filepath.Join(s.cfg.AdminDataDir, "batches", batchID+".json"))
	if err != nil {
		return nil, err
	}
	var bm BatchManifest
	if err := json.Unmarshal(b, &bm); err != nil {
		return nil, err
	}
	return &bm, nil
}

func toBatchSummary(bm *BatchManifest) BatchSummary {
	counts := make(map[string]int)
	shas := make(map[string]string)
	for k, ds := range bm.Datasets {
		counts[k] = ds.Count
		shas[k] = ds.SelectionSHA256
	}
	return BatchSummary{
		BatchID:        bm.BatchID,
		BatchTag:       bm.BatchTag,
		CreatedAt:      bm.CreatedAt,
		Days:           bm.Days,
		MaxRuns:        bm.MaxRuns,
		MachineFP:      bm.MachineFP,
		DynamicCompile: bm.DynamicCompile,
		ZipFilename:    bm.ZipFilename,
		Counts:         counts,
		SelectionSHAs:  shas,
	}
}

func sanitizeTag(s string) string {
	s = strings.TrimSpace(s)
	replacer := strings.NewReplacer("/", "-", "\\", "-", ":", "-", "*", "", "?", "", "\"", "", "<", "", ">", "", "|", "", " ", "_")
	return replacer.Replace(s)
}

func copyFile(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

func copyDir(src, dst string) error {
	return filepath.Walk(src, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if info.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		return copyFile(path, target)
	})
}

func zipDirectory(srcDir, rootPrefix, zipPath string) error {
	if err := os.MkdirAll(filepath.Dir(zipPath), 0o755); err != nil {
		return err
	}
	zf, err := os.Create(zipPath)
	if err != nil {
		return err
	}
	defer zf.Close()

	zw := zip.NewWriter(zf)
	defer zw.Close()

	return filepath.Walk(srcDir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		rel, err := filepath.Rel(srcDir, path)
		if err != nil {
			return err
		}
		arcName := filepath.ToSlash(filepath.Join(rootPrefix, rel))
		fw, err := zw.Create(arcName)
		if err != nil {
			return err
		}
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		defer in.Close()
		_, err = io.Copy(fw, in)
		return err
	})
}
