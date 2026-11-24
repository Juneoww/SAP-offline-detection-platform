package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"sap-eval-platform/internal/crypto"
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
	fmt.Println(`sap-pack-tool — 面向内网/离线环境的sap离线测试平台 · 加密发包与授权工具

子命令:
  keygen      生成 Ed25519 签发密钥对 (issuer.pub / issuer.key)
  pack        将明文 JSON/JSONL 题库加密为 .sappack (AES-256-GCM + PBKDF2)
  license     为指定 .sappack 与目标机器指纹签发离线授权文件 (.saplic)
  inspect     查看 .sappack 头部元数据与 SHA-256（不解密明文）
  fingerprint 输出当前机器指纹`)
}

func cmdKeygen(args []string) {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	outPub := fs.String("out-pub", "keys/issuer.pub", "公钥输出路径（随离线平台分发）")
	outPriv := fs.String("out-priv", "keys/issuer.key", "私钥输出路径（仅留我方内部，严禁下发）")
	_ = fs.Parse(args)

	pub, priv, err := crypto.GenerateIssuerKeyPair()
	must(err)
	must(os.MkdirAll(filepath.Dir(*outPub), 0o755))
	must(os.MkdirAll(filepath.Dir(*outPriv), 0o755))
	must(os.WriteFile(*outPub, []byte(pub+"\n"), 0o644))
	must(os.WriteFile(*outPriv, []byte(priv+"\n"), 0o600))
	fmt.Printf("密钥对生成成功:\n  公钥(分发给离线平台): %s\n  私钥(内部妥善保管):   %s\n", *outPub, *outPriv)
}

func cmdPack(args []string) {
	fs := flag.NewFlagSet("pack", flag.ExitOnError)
	dsType := fs.String("type", "", "数据集类型: qualified | refusal | non_refusal")
	name := fs.String("name", "", "数据集显示名称")
	desc := fs.String("desc", "", "数据集说明（可选）")
	inPath := fs.String("in", "", "明文题库路径 (.jsonl 或 .json)")
	outPath := fs.String("out", "", "输出加密包路径 (.sappack)")
	mode := fs.String("mode", "sealed", "加密模式: sealed（推荐，批次绑定零口令盲测）| passphrase（临时口令）")
	secretHex := fs.String("secret-hex", "", "sealed 模式下的 64 位十六进制批次密钥（需与编译参数一致）")
	pass := fs.String("pass", "", "passphrase 模式下的解密口令（至少6位）")
	_ = fs.Parse(args)

	if !crypto.ValidDatasetType(*dsType) {
		die("必须指定 -type 为 qualified / refusal / non_refusal")
	}
	if *inPath == "" || *outPath == "" {
		die("必须指定 -in 与 -out")
	}
	if *name == "" {
		*name = strings.TrimSuffix(filepath.Base(*inPath), filepath.Ext(*inPath))
	}

	questions, err := loadPlainQuestions(*inPath, *dsType)
	must(err)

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

	fmt.Printf("加密打包完成:\n  输出文件: %s\n  加密模式: %s\n  题包ID:   %s\n  数据集类型: %s (%s)\n  题目数量: %d\n  PackSHA256: %s\n",
		*outPath, *mode, pkgID, *dsType, crypto.DatasetTypeLabel(*dsType), len(questions), packSHA)
	if *mode != "sealed" {
		fmt.Printf("  临时口令: %s\n", *pass)
	} else {
		fmt.Printf("  被测方免口令: 是（已与当前批次交付二进制绑定，被测方无法查看题干明文）\n")
	}
}

func cmdLicense(args []string) {
	fs := flag.NewFlagSet("license", flag.ExitOnError)
	privPath := fs.String("priv", "keys/issuer.key", "签发私钥路径")
	fp := fs.String("fp", "", "目标机器指纹 (SAP-FP-XXXX，或 * 表示不限机器)")
	packPath := fs.String("pack", "", "绑定的 .sappack 加密包路径")
	days := fs.Int("days", 7, "授权有效天数")
	maxRuns := fs.Int("max-runs", 10, "最大允许运行次数（0表示不限）")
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

	fmt.Printf("离线 License 签发成功:\n  输出文件: %s\n  LicenseID: %s\n  绑定机器: %s\n  绑定题包: %s (%s)\n  有效期至: %s\n  最大次数: %d\n",
		*outPath, payload.LicenseID, payload.MachineFingerprint, hdr.Name, hdr.DatasetType, payload.ExpiresAt, payload.MaxRuns)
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
	qs, err := loadPlainQuestions(*inPath, "Q")
	must(err)
	cats := map[string]map[string]int{}
	for _, q := range qs {
		if cats[q.Category] == nil {
			cats[q.Category] = map[string]int{}
		}
		cats[q.Category][q.SubCategory]++
	}
	fmt.Printf("Total: %d\n", len(qs))
	for ck, subs := range cats {
		sum := 0
		for _, n := range subs {
			sum += n
		}
		fmt.Printf("  [%s] total=%d, subcategories=%d\n", ck, sum, len(subs))
	}
}

func loadPlainQuestions(path, dsType string) ([]crypto.Question, error) {
	if strings.HasSuffix(strings.ToLower(path), ".xlsx") {
		return loadXlsxQuestions(path, dsType)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(raw))
	// Try JSON array or object with "questions"
	if strings.HasPrefix(trimmed, "[") {
		var qs []crypto.Question
		if err := json.Unmarshal(raw, &qs); err == nil {
			return qs, nil
		}
	}
	if strings.HasPrefix(trimmed, "{") {
		var wrap struct {
			Questions []crypto.Question `json:"questions"`
		}
		if err := json.Unmarshal(raw, &wrap); err == nil && len(wrap.Questions) > 0 {
			return wrap.Questions, nil
		}
	}
	// Fallback to JSONL
	var qs []crypto.Question
	sc := bufio.NewScanner(strings.NewReader(trimmed))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	idx := 0
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		idx++
		var q crypto.Question
		if err := json.Unmarshal([]byte(line), &q); err != nil {
			return nil, fmt.Errorf("JSONL 第 %d 行解析失败: %w", idx, err)
		}
		qs = append(qs, q)
	}
	return qs, sc.Err()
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
