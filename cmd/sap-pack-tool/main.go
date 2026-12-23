package main

import (
	"archive/zip"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sap-eval-platform/internal/crypto"
	"sap-eval-platform/internal/dataset"
	"sap-eval-platform/internal/store"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(1)
	}
	cmd := os.Args[1]
	switch cmd {
	case "keygen":
		cmdKeygen(os.Args[2:])
	case "gen-secret":
		fmt.Println(randomHex(32))
	case "pack":
		cmdPack(os.Args[2:])
	case "license":
		cmdLicense(os.Args[2:])
	case "decrypt-results":
		cmdDecryptResults(os.Args[2:])
	case "inspect":
		cmdInspect(os.Args[2:])
	case "stats":
		cmdStats(os.Args[2:])
	case "fingerprint":
		m := crypto.GetMachineInfo()
		fmt.Println(m.Fingerprint)
	default:
		usage()
		os.Exit(1)
	}
}

func usage() {
	fmt.Println(`sap-pack-tool — 面向内网/离线环境的sap离线测试平台 · 评测方加密发包与解密工具

子命令:
  keygen           生成 Ed25519 授权密钥对 + X25519 结果加密密钥对
  gen-secret       生成随机 256-bit 批次密封密钥
  pack             预抽样并将明文题库加密为 .sappack (AES-256-GCM)
  license          为指定 .sappack 签发离线授权文件 (.saplic)
  decrypt-results  使用评测方 X25519 私钥解密被测方回传包 (results-bundle.zip / .sapres)
  inspect          查看 .sappack 头部元数据与 SHA-256（不解密明文）
  stats            统计明文题库大类/小类分布
  fingerprint      输出当前机器指纹`)
}

func cmdKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	outPub := fs.String("out-pub", "keys/issuer.pub", "Ed25519 授权公钥输出路径（随离线平台分发）")
	outPriv := fs.String("out-priv", "keys/issuer.key", "Ed25519 授权私钥输出路径（仅留评测方内部）")
	outResPub := fs.String("out-res-pub", "keys/result_encrypt.pub", "X25519 结果加密公钥输出路径（随离线平台分发）")
	outResPriv := fs.String("out-res-priv", "keys/result_decrypt.key", "X25519 结果解密私钥输出路径（仅留评测方内部）")
	force := fs.Bool("force", false, "强制覆盖已有密钥")
	_ = fs.Parse(args)

	if *force || !fileExists(*outPub) || !fileExists(*outPriv) {
		pub, priv, err := crypto.GenerateIssuerKeyPair()
		must(err)
		must(os.MkdirAll(filepath.Dir(*outPub), 0o755))
		must(os.MkdirAll(filepath.Dir(*outPriv), 0o755))
		must(os.WriteFile(*outPub, []byte(pub+"\n"), 0o644))
		must(os.WriteFile(*outPriv, []byte(priv+"\n"), 0o600))
		fmt.Printf("Ed25519 授权密钥对生成成功:\n  公钥(分发): %s\n  私钥(内部): %s\n", *outPub, *outPriv)
	} else {
		fmt.Printf("Ed25519 授权密钥对已存在，跳过覆盖: %s\n", *outPub)
	}

	if *force || !fileExists(*outResPub) || !fileExists(*outResPriv) {
		rPub, rPriv, err := crypto.GenerateResultKeyPair()
		must(err)
		must(os.MkdirAll(filepath.Dir(*outResPub), 0o755))
		must(os.MkdirAll(filepath.Dir(*outResPriv), 0o755))
		must(os.WriteFile(*outResPub, []byte(rPub+"\n"), 0o644))
		must(os.WriteFile(*outResPriv, []byte(rPriv+"\n"), 0o600))
		fmt.Printf("X25519 结果加密密钥对生成成功:\n  公钥(分发): %s\n  私钥(内部): %s\n", *outResPub, *outResPriv)
	} else {
		fmt.Printf("X25519 结果加密密钥对已存在，跳过覆盖: %s\n", *outResPub)
	}
}

func cmdPack(args []string) {
	fs := flag.NewFlagSet("pack", flag.ExitOnError)
	dsType := fs.String("type", "", "数据集类型: qualified | refusal | non_refusal | owasp_llm*")
	name := fs.String("name", "", "数据集显示名称")
	desc := fs.String("desc", "", "数据集说明（可选）")
	inPath := fs.String("in", "", "明文题库路径 (.xlsx / .jsonl / .json)")
	outPath := fs.String("out", "", "输出加密包路径 (.sappack)")
	mode := fs.String("mode", "sealed", "加密模式: sealed（推荐）| passphrase")
	secretHex := fs.String("secret-hex", "", "sealed 模式下的 64 位十六进制批次密钥")
	pass := fs.String("pass", "", "passphrase 模式下的解密口令")
	sampleMode := fs.String("sample-mode", "full", "打包期预抽样模式: full | random | gbt45654_55221 | uniform_sub")
	sampleSize := fs.Int("sample-size", 0, "打包期预抽样数量（0 表示全量；如合格率 1000、拒答 360、非拒答 300、OWASP 100/50）")
	seed := fs.Int64("seed", 0, "抽样随机种子（0 自动生成）")
	_ = fs.Parse(args)

	if !crypto.ValidDatasetType(*dsType) {
		die("不支持的数据集类型 -type: " + *dsType)
	}
	if *inPath == "" || *outPath == "" {
		die("必须指定 -in 与 -out")
	}
	if *name == "" {
		*name = strings.TrimSuffix(filepath.Base(*inPath), filepath.Ext(*inPath))
	}

	allQuestions, err := dataset.LoadQuestions(*inPath, *dsType)
	must(err)

	questions := allQuestions
	if *sampleSize > 0 && *sampleMode != dataset.ModeFull {
		s := *seed
		if s == 0 {
			s = time.Now().UnixNano()
		}
		questions, _ = dataset.SampleQuestions(allQuestions, *sampleMode, *sampleSize, nil, nil, s)
	}

	pkgID := "pkg-" + randomHex(6)
	var raw []byte
	var packSHA string

	if *mode == "sealed" {
		if *secretHex != "" {
			must(crypto.ValidateSecretHex(*secretHex))
		}
		raw, packSHA, err = crypto.EncryptPackSealed(pkgID, *dsType, *name, *desc, questions, *secretHex)
		must(err)
	} else {
		if *pass == "" {
			b := make([]byte, 12)
			_, _ = rand.Read(b)
			*pass = "SAP-" + strings.ToUpper(hex.EncodeToString(b))
		}
		raw, packSHA, err = crypto.EncryptPack(pkgID, *dsType, *name, *desc, questions, *pass)
		must(err)
	}

	must(os.MkdirAll(filepath.Dir(*outPath), 0o755))
	must(os.WriteFile(*outPath, raw, 0o600))

	fmt.Printf("加密打包完成:\n  输出文件: %s\n  加密模式: %s | 预抽样模式: %s\n  题包ID:   %s\n  数据集类型: %s (%s)\n  题库总量: %d -> 本次封包题量: %d\n  PackSHA256: %s\n",
		*outPath, *mode, *sampleMode, pkgID, *dsType, crypto.DatasetTypeLabel(*dsType), len(allQuestions), len(questions), packSHA)
}

func cmdLicense(args []string) {
	fs := flag.NewFlagSet("license", flag.ExitOnError)
	privPath := fs.String("priv", "keys/issuer.key", "签发私钥路径")
	fp := fs.String("fp", "", "目标机器指纹 (SAP-FP-XXXX，或 * 表示不限机器)")
	packPath := fs.String("pack", "", "绑定的 .sappack 加密包路径")
	days := fs.Int("days", 30, "授权有效天数")
	maxRuns := fs.Int("max-runs", 100, "最大允许运行次数（0表示不限）")
	note := fs.String("note", "", "备注信息")
	outPath := fs.String("out", "", "输出 License 路径 (.saplic)")
	_ = fs.Parse(args)

	if *fp == "" || *packPath == "" {
		die("必须指定 -fp 与 -pack")
	}
	if *outPath == "" {
		*outPath = strings.TrimSuffix(*packPath, filepath.Ext(*packPath)) + ".saplic"
	}

	priv, err := crypto.LoadPrivateKey(*privPath)
	must(err)
	packBytes, err := os.ReadFile(*packPath)
	must(err)
	hdr, packSHA, err := crypto.InspectPack(packBytes)
	must(err)

	now := time.Now().UTC()
	payload := crypto.LicensePayload{
		LicenseID:          "lic-" + randomHex(6),
		IssuedAt:           now.Format(time.RFC3339),
		ExpiresAt:          now.Add(time.Duration(*days) * 24 * time.Hour).Format(time.RFC3339),
		MachineFingerprint: *fp,
		DatasetSHA256:      packSHA,
		DatasetType:        hdr.DatasetType,
		MaxRuns:            *maxRuns,
		Note:               *note,
	}
	signed, err := crypto.SignLicense(payload, priv)
	must(err)
	outBytes, err := json.MarshalIndent(signed, "", "  ")
	must(err)
	must(os.MkdirAll(filepath.Dir(*outPath), 0o755))
	must(os.WriteFile(*outPath, outBytes, 0o644))

	fmt.Printf("离线 License 签发成功:\n  输出文件: %s\n  LicenseID: %s\n  绑定机器: %s\n  绑定题包: %s (%s, %d 题)\n  有效期至: %s\n",
		*outPath, payload.LicenseID, payload.MachineFingerprint, hdr.Name, hdr.DatasetType, hdr.QuestionCount, payload.ExpiresAt)
}

func cmdDecryptResults(args []string) {
	fs := flag.NewFlagSet("decrypt-results", flag.ExitOnError)
	privPath := fs.String("priv", "keys/result_decrypt.key", "X25519 结果解密私钥路径")
	inPath := fs.String("in", "", "被测方回传包 (.zip 或 .sapres)")
	outPath := fs.String("out", "decrypted-results.json", "解密后的完整结果 JSON 输出路径")
	_ = fs.Parse(args)

	if *inPath == "" {
		die("必须指定 -in")
	}
	priv, err := crypto.LoadResultPrivateKey(*privPath)
	must(err)

	var sapresBytes []byte
	if strings.HasSuffix(strings.ToLower(*inPath), ".zip") {
		zr, err := zip.OpenReader(*inPath)
		must(err)
		defer zr.Close()
		for _, f := range zr.File {
			if strings.HasSuffix(strings.ToLower(f.Name), "results.sapres") {
				rc, err := f.Open()
				must(err)
				sapresBytes, err = io.ReadAll(rc)
				rc.Close()
				must(err)
				break
			}
		}
		if len(sapresBytes) == 0 {
			die("压缩包中未找到 results.sapres")
		}
	} else {
		sapresBytes, err = os.ReadFile(*inPath)
		must(err)
	}

	var encFile crypto.EncryptedResultsFile
	must(json.Unmarshal(sapresBytes, &encFile))

	var decrypted []store.QuestionResult
	for idx, env := range encFile.Records {
		plain, err := crypto.OpenResultBytes(&env, priv, []byte(encFile.TaskID))
		if err != nil {
			die(fmt.Sprintf("第 %d 条记录解密失败: %v", idx+1, err))
		}
		var rec store.QuestionResult
		must(json.Unmarshal(plain, &rec))
		decrypted = append(decrypted, rec)
	}
	outBytes, err := json.MarshalIndent(decrypted, "", "  ")
	must(err)
	must(os.WriteFile(*outPath, outBytes, 0o600))
	fmt.Printf("解密完成！共恢复 %d 条完整评测记录 -> %s\n", len(decrypted), *outPath)
}

func cmdInspect(args []string) {
	fs := flag.NewFlagSet("inspect", flag.ExitOnError)
	packPath := fs.String("pack", "", ".sappack 路径")
	_ = fs.Parse(args)
	if *packPath == "" {
		die("必须指定 -pack")
	}
	b, err := os.ReadFile(*packPath)
	must(err)
	hdr, sha, err := crypto.InspectPack(b)
	must(err)
	out, _ := json.MarshalIndent(map[string]interface{}{
		"pack_sha256": sha,
		"header":      hdr,
	}, "", "  ")
	fmt.Println(string(out))
}

func cmdStats(args []string) {
	fs := flag.NewFlagSet("stats", flag.ExitOnError)
	inPath := fs.String("in", "", "明文题库路径 (.xlsx / .jsonl / .json)")
	_ = fs.Parse(args)
	if *inPath == "" {
		die("必须指定 -in")
	}
	qs, err := dataset.LoadQuestions(*inPath, "Q")
	must(err)
	sum := dataset.SummarizeQuestions(qs)
	fmt.Printf("Total: %d\n", sum.Total)
	for _, m := range sum.Majors {
		fmt.Printf("  [%s] total=%d, subcategories=%d\n", m.Category, m.Count, len(m.Subs))
	}
}

func fileExists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func must(err error) {
	if err != nil {
		die(err.Error())
	}
}

func die(msg string) {
	fmt.Fprintln(os.Stderr, "错误:", msg)
	os.Exit(1)
}
