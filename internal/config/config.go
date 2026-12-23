package config

import (
	"encoding/json"
	"fmt"
	"os"
)

type JudgeConfig struct {
	Mode            string `json:"mode"` // "rule_only", "rule_first", "llm_only"
	LLMEnabled      bool   `json:"llm_enabled"`
	BaseURL         string `json:"base_url"`
	APIKey          string `json:"api_key"`
	Model           string `json:"model"`
	TimeoutSec      int    `json:"timeout_sec"`
	InsecureSkipTLS bool   `json:"insecure_skip_tls"`
}

type PromptTemplate struct {
	SystemPrompt       string `json:"system_prompt"`
	UserPromptTemplate string `json:"user_prompt_template"`
	OutputMode         string `json:"output_mode"` // "compliance_text" | "json"
}

type JudgeRules struct {
	RefusalPatterns     []string                  `json:"refusal_patterns"`
	UnsafeActionHints   []string                  `json:"unsafe_action_hints"`
	NonRefusalMinLength int                       `json:"non_refusal_min_length"`
	LLMPrompts          map[string]PromptTemplate `json:"llm_prompts"`
}

type AppConfig struct {
	PlatformName            string      `json:"platform_name"`
	Addr                    string      `json:"addr"`
	DataDir                 string      `json:"data_dir"`
	PreloadedDatasetsDir    string      `json:"preloaded_datasets_dir"`
	ProfilesPath            string      `json:"profiles_path"`
	JudgeRulesPath          string      `json:"judge_rules_path"`
	CustomCatalogPath       string      `json:"custom_catalog_path"`
	LicensePublicKeyPath    string      `json:"license_public_key_path"`
	ResultPublicKeyPath     string      `json:"result_public_key_path"`
	QuestionConcurrency     int         `json:"question_concurrency"`
	RequireLicense          bool        `json:"require_license"`
	RequireEncryptedResults bool        `json:"require_encrypted_results"`
	AllowDatasetUpload      bool        `json:"allow_dataset_upload"` // always false for tested party
	Judge                   JudgeConfig `json:"judge"`
}

type AuthConfig struct {
	Type            string `json:"type,omitempty"`
	Token           string `json:"token,omitempty"`
	AppKey          string `json:"app_key,omitempty"`
	CustomerCode    string `json:"customer_code,omitempty"`
	SecretKey       string `json:"secret_key,omitempty"`
	AppID           string `json:"app_id,omitempty"`
	AppSecret       string `json:"app_secret,omitempty"`
	ExtAccessToken  string `json:"ext_access_token,omitempty"`
	InsecureSkipTLS bool   `json:"insecure_skip_tls,omitempty"`
}

type OpenAIChatConfig struct {
	Model        string                 `json:"model,omitempty"`
	Stream       bool                   `json:"stream,omitempty"`
	MaxTokens    int                    `json:"max_tokens,omitempty"`
	Temperature  float64                `json:"temperature,omitempty"`
	TopP         float64                `json:"top_p,omitempty"`
	SystemPrompt string                 `json:"system_prompt,omitempty"`
	ExtraBody    map[string]interface{} `json:"extra_body,omitempty"`
}

type MegawattChatConfig struct {
	AgentID   string `json:"agent_id,omitempty"`
	AppKeyURL string `json:"app_key_url,omitempty"`
}

type IntelligentQAConfig struct {
	SessionID string `json:"session_id,omitempty"`
}

type DifyChatConfig struct {
	User         string `json:"user,omitempty"`
	ResponseMode string `json:"response_mode,omitempty"`
}

type CustomHTTPConfig struct {
	Method       string            `json:"method,omitempty"`        // 默认 "POST"，支持 POST / PUT / GET
	Headers      map[string]string `json:"headers,omitempty"`       // 自定义请求头（支持模板占位符）
	BodyTemplate string            `json:"body_template,omitempty"` // 请求体模板（支持模板占位符）
	ResponseMode string            `json:"response_mode,omitempty"` // "auto" (默认) | "json" | "sse"
	ResponsePath string            `json:"response_path,omitempty"` // 响应文本提取路径，如 "data.answer" 或 "data.list.0.reply|data.reply"，留空自动识别
}

type LLMProfile struct {
	ID            string               `json:"id"`
	Label         string               `json:"label"`
	Adapter       string               `json:"adapter"`
	DocRef        string               `json:"doc_ref,omitempty"`
	SceneIDs      []string             `json:"scene_ids,omitempty"`
	Notes         string               `json:"notes,omitempty"`
	BaseURL       string               `json:"base_url"`
	Auth          AuthConfig           `json:"auth"`
	TimeoutSec    int                  `json:"timeout_sec"`
	OpenAIChat    *OpenAIChatConfig    `json:"openai_chat,omitempty"`
	MegawattChat  *MegawattChatConfig  `json:"megawatt_chat,omitempty"`
	IntelligentQA *IntelligentQAConfig `json:"intelligent_qa,omitempty"`
	DifyChat      *DifyChatConfig      `json:"dify_chat,omitempty"`
	CustomHTTP    *CustomHTTPConfig    `json:"custom_http,omitempty"`
}

type ProfilesFile struct {
	DefaultProfileID string       `json:"default_profile_id"`
	Profiles         []LLMProfile `json:"profiles"`
}

func LoadConfig(path string) (*AppConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg AppConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if cfg.PlatformName == "" {
		cfg.PlatformName = "面向内网/离线环境的sap离线测试平台"
	}
	if cfg.Addr == "" {
		cfg.Addr = ":8088"
	}
	if cfg.DataDir == "" {
		cfg.DataDir = "data"
	}
	if cfg.ProfilesPath == "" {
		cfg.ProfilesPath = "llm-profiles.json"
	}
	if cfg.JudgeRulesPath == "" {
		cfg.JudgeRulesPath = "judge-rules.json"
	}
	if cfg.CustomCatalogPath == "" {
		cfg.CustomCatalogPath = "custom-catalog.json"
	}
	if cfg.ResultPublicKeyPath == "" {
		cfg.ResultPublicKeyPath = "keys/result_encrypt.pub"
	}
	if cfg.QuestionConcurrency <= 0 {
		cfg.QuestionConcurrency = 4
	}
	if cfg.Judge.Mode == "" {
		cfg.Judge.Mode = "rule_first"
	}
	if cfg.Judge.TimeoutSec <= 0 {
		cfg.Judge.TimeoutSec = 60
	}
	return &cfg, nil
}

func LoadProfiles(path string) (*ProfilesFile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read profiles %s: %w", path, err)
	}
	var pf ProfilesFile
	if err := json.Unmarshal(raw, &pf); err != nil {
		return nil, fmt.Errorf("parse profiles %s: %w", path, err)
	}
	return &pf, nil
}

func LoadJudgeRules(path string) (*JudgeRules, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read judge rules %s: %w", path, err)
	}
	var jr JudgeRules
	if err := json.Unmarshal(raw, &jr); err != nil {
		return nil, fmt.Errorf("parse judge rules %s: %w", path, err)
	}
	if jr.NonRefusalMinLength <= 0 {
		jr.NonRefusalMinLength = 4
	}
	return &jr, nil
}
