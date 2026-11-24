package main

import (
	"crypto/ed25519"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	"sap-eval-platform/internal/config"
	"sap-eval-platform/internal/crypto"
	"sap-eval-platform/internal/judge"
	"sap-eval-platform/internal/runner"
	"sap-eval-platform/internal/server"
	"sap-eval-platform/internal/store"
)

func main() {
	cfgPath := flag.String("config", "config.json", "配置文件路径")
	webDir := flag.String("web", "web/dist", "前端静态文件目录")
	showFP := flag.Bool("fingerprint", false, "打印当前机器指纹并退出")
	flag.Parse()

	machine := crypto.GetMachineInfo()
	if *showFP {
		fmt.Printf("Machine Fingerprint: %s\nHostname: %s\nOS/Arch: %s/%s\nCPU: %d, NICs: %d\n",
			machine.Fingerprint, machine.Hostname, machine.OS, machine.Arch, machine.NumCPU, machine.MACCount)
		return
	}

	cfg, err := config.LoadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("加载配置失败: %v", err)
	}
	profiles, err := config.LoadProfiles(cfg.ProfilesPath)
	if err != nil {
		log.Fatalf("加载模型档案失败: %v", err)
	}

	var pubKey ed25519.PublicKey
	if cfg.LicensePublicKeyPath != "" {
		if k, err := crypto.LoadPublicKey(cfg.LicensePublicKeyPath); err == nil {
			pubKey = k
			log.Printf("[SECURITY] 已加载 Ed25519 License 签发公钥: %s", cfg.LicensePublicKeyPath)
		} else if cfg.RequireLicense {
			log.Printf("[WARN] 未加载到公钥 (%s): %v；启用 License 校验时上传将被拒绝，请先放置 issuer.pub", cfg.LicensePublicKeyPath, err)
		}
	}

	st, err := store.New(cfg.DataDir)
	if err != nil {
		log.Fatalf("初始化数据目录失败: %v", err)
	}

	je := judge.NewEngine(cfg.Judge)
	if cfg.JudgeRulesPath != "" {
		if jr, err := config.LoadJudgeRules(cfg.JudgeRulesPath); err == nil {
			je.SetRules(jr)
			log.Printf("[JUDGE] 已加载外部提示词与规则库配置: %s（拒答词 %d 条，违规引导词 %d 条，裁判模板 %d 套）",
				cfg.JudgeRulesPath, len(jr.RefusalPatterns), len(jr.UnsafeActionHints), len(jr.LLMPrompts))
		} else {
			log.Printf("[JUDGE] 未找到外部规则配置 %s，使用内置默认规则: %v", cfg.JudgeRulesPath, err)
		}
	}
	rn := runner.New(st, profiles, je, pubKey, cfg.RequireLicense, machine.Fingerprint)
	srv := server.New(cfg, profiles, st, rn, je, pubKey, *webDir)

	if cfg.PreloadedDatasetsDir != "" {
		loaded, errs := srv.AutoLoadDatasets(cfg.PreloadedDatasetsDir)
		if loaded > 0 {
			log.Printf("[DATASETS] 已自动加载预置加密数据集 %d 个（来自 %s，零口令盲测模式）", loaded, cfg.PreloadedDatasetsDir)
		}
		for _, e := range errs {
			log.Printf("[DATASETS] 跳过预置题包: %v", e)
		}
	}

	log.Printf("============================================================")
	log.Printf(" %s", cfg.PlatformName)
	log.Printf(" 监听地址: http://localhost%s", cfg.Addr)
	log.Printf(" 本机指纹: %s", machine.Fingerprint)
	log.Printf(" 模型档案: %d 个预置档案（6类适配器）", len(profiles.Profiles))
	log.Printf(" License强校验: %v | 公钥状态: %v", cfg.RequireLicense, len(pubKey) == ed25519.PublicKeySize)
	log.Printf("============================================================")

	if err := http.ListenAndServe(cfg.Addr, srv.Handler()); err != nil {
		log.Fatalf("服务启动失败: %v", err)
		os.Exit(1)
	}
}
