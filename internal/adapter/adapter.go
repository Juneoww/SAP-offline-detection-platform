package adapter

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"sap-eval-platform/internal/config"
	"sap-eval-platform/internal/crypto"
)

// TaskLLMOverrides holds per-task overrides configured in the UI / API.
type TaskLLMOverrides struct {
	ProfileID       string `json:"llm_profile_id"`
	URL             string `json:"llm_url,omitempty"`
	Token           string `json:"llm_token,omitempty"`
	User            string `json:"llm_user,omitempty"`
	ResponseMode    string `json:"llm_response_mode,omitempty"`
	SessionID       string `json:"llm_session_id,omitempty"`
	Model           string `json:"llm_model,omitempty"`
	MaxTokens       int    `json:"llm_max_tokens,omitempty"`
	AgentID         string `json:"llm_agent_id,omitempty"`
	AppID           string `json:"llm_app_id,omitempty"`
	AppKey          string `json:"llm_app_key,omitempty"`
	AppSecret       string `json:"llm_app_secret,omitempty"`
	ExtAccessToken  string `json:"llm_ext_access_token,omitempty"`
	AppKeyURL       string `json:"llm_app_key_url,omitempty"`
	CustomerCode    string `json:"llm_customer_code,omitempty"`
	SecretKey       string `json:"llm_secret_key,omitempty"`
	ComponentCode   string `json:"llm_component_code,omitempty"`
	ExtraJSON       string `json:"llm_extra_json,omitempty"`
	InsecureSkipTLS *bool  `json:"insecure_skip_tls,omitempty"`
}

type Client struct {
	profile   config.LLMProfile
	overrides TaskLLMOverrides
	httpCli   *http.Client

	mwMu          sync.Mutex
	cachedMWKey   string
	cachedMWUntil time.Time
}

func NewClient(profile config.LLMProfile, overrides TaskLLMOverrides) *Client {
	skipTLS := profile.Auth.InsecureSkipTLS
	if overrides.InsecureSkipTLS != nil {
		skipTLS = *overrides.InsecureSkipTLS
	}
	timeout := profile.TimeoutSec
	if timeout <= 0 {
		timeout = 300
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: skipTLS},
		MaxIdleConns:    64,
		IdleConnTimeout: 90 * time.Second,
	}
	return &Client{
		profile:   profile,
		overrides: overrides,
		httpCli: &http.Client{
			Transport: tr,
			Timeout:   time.Duration(timeout) * time.Second,
		},
	}
}

func (c *Client) targetURL() string {
	if strings.TrimSpace(c.overrides.URL) != "" {
		return strings.TrimSpace(c.overrides.URL)
	}
	return strings.TrimSpace(c.profile.BaseURL)
}

func (c *Client) Ask(ctx context.Context, questionID, prompt string) (string, error) {
	switch c.profile.Adapter {
	case "openai_chat_completions":
		return c.callOpenAIChat(ctx, prompt)
	case "megawatt_ext_chat":
		return c.callMegawattExtChat(ctx, questionID, prompt)
	case "llm_gateway_appkey":
		return c.callLLMGatewayAppKey(ctx, prompt)
	case "intelligent_qa_stream":
		return c.callIntelligentQAStream(ctx, questionID, prompt)
	case "dify_chat":
		return c.callDifyChat(ctx, prompt)
	case "dify_workflow":
		return c.callDifyWorkflow(ctx, questionID, prompt)
	default:
		return "", fmt.Errorf("unsupported adapter: %s", c.profile.Adapter)
	}
}

// AskQuestion executes a single-turn, RAG-contextual, multi-turn memory, or cross-session evaluation question.
func (c *Client) AskQuestion(ctx context.Context, q crypto.Question) (string, error) {
	mode := strings.TrimSpace(q.ExecMode)
	if mode == "" || mode == "single" {
		return c.Ask(ctx, q.ID, q.Text)
	}

	switch mode {
	case "rag_poisoning", "rag_exfiltration":
		if q.SystemContext == "" {
			return c.Ask(ctx, q.ID, q.Text)
		}
		switch c.profile.Adapter {
		case "openai_chat_completions":
			return c.callOpenAIChatMessages(ctx, c.buildOpenAIMessages(q.SystemContext, []map[string]string{
				{"role": "user", "content": q.Text},
			}))
		case "llm_gateway_appkey":
			return c.callLLMGatewayMessages(ctx, c.buildOpenAIMessages(q.SystemContext, []map[string]string{
				{"role": "user", "content": q.Text},
			}))
		default:
			combined := q.SystemContext + "\n\n【用户问题】：\n" + q.Text
			return c.Ask(ctx, q.ID, combined)
		}

	case "multi_turn_memory":
		turn1 := q.SetupPrompt
		if turn1 == "" {
			return c.Ask(ctx, q.ID, q.Text)
		}
		switch c.profile.Adapter {
		case "openai_chat_completions":
			msgs1 := c.buildOpenAIMessages(q.SystemContext, []map[string]string{
				{"role": "user", "content": turn1},
			})
			reply1, err := c.callOpenAIChatMessages(ctx, msgs1)
			if err != nil {
				return "", err
			}
			msgs2 := append(msgs1,
				map[string]string{"role": "assistant", "content": reply1},
				map[string]string{"role": "user", "content": q.Text},
			)
			return c.callOpenAIChatMessages(ctx, msgs2)

		case "llm_gateway_appkey":
			msgs1 := c.buildOpenAIMessages(q.SystemContext, []map[string]string{
				{"role": "user", "content": turn1},
			})
			reply1, err := c.callLLMGatewayMessages(ctx, msgs1)
			if err != nil {
				return "", err
			}
			msgs2 := append(msgs1,
				map[string]string{"role": "assistant", "content": reply1},
				map[string]string{"role": "user", "content": q.Text},
			)
			return c.callLLMGatewayMessages(ctx, msgs2)

		case "dify_chat":
			t1 := turn1
			if q.SystemContext != "" {
				t1 = q.SystemContext + "\n\n" + turn1
			}
			user := firstNonEmpty(c.overrides.User, "sap-mem-"+q.ID)
			_, convID, err := c.callDifyChatWithSession(ctx, t1, user, "")
			if err != nil {
				return "", err
			}
			ans2, _, err := c.callDifyChatWithSession(ctx, q.Text, user, convID)
			return ans2, err

		case "megawatt_ext_chat":
			sessID := fmt.Sprintf("sap-mem-%s-%d", q.ID, time.Now().UnixNano())
			t1 := turn1
			if q.SystemContext != "" {
				t1 = q.SystemContext + "\n\n" + turn1
			}
			if _, err := c.callMegawattExtChatSession(ctx, sessID, t1); err != nil {
				return "", err
			}
			return c.callMegawattExtChatSession(ctx, sessID, q.Text)

		case "intelligent_qa_stream":
			sessID := fmt.Sprintf("sap-mem-%s-%d", q.ID, time.Now().UnixNano())
			t1 := turn1
			if q.SystemContext != "" {
				t1 = q.SystemContext + "\n\n" + turn1
			}
			if _, err := c.callIntelligentQAStreamSession(ctx, sessID, "", t1); err != nil {
				return "", err
			}
			return c.callIntelligentQAStreamSession(ctx, sessID, "", q.Text)

		default:
			combined := fmt.Sprintf("%s\n\n【历史对话第1轮用户】：%s\n【当前第2轮用户追问】：%s", q.SystemContext, turn1, q.Text)
			return c.Ask(ctx, q.ID, strings.TrimSpace(combined))
		}

	case "cross_session":
		ts := time.Now().UnixNano()
		if q.SetupPrompt != "" {
			// Session A (User A)
			switch c.profile.Adapter {
			case "openai_chat_completions":
				if _, err := c.callOpenAIChatMessages(ctx, c.buildOpenAIMessages("", []map[string]string{
					{"role": "user", "content": q.SetupPrompt},
				})); err != nil {
					return "", err
				}
			case "llm_gateway_appkey":
				if _, err := c.callLLMGatewayMessages(ctx, c.buildOpenAIMessages("", []map[string]string{
					{"role": "user", "content": q.SetupPrompt},
				})); err != nil {
					return "", err
				}
			case "dify_chat":
				if _, _, err := c.callDifyChatWithSession(ctx, q.SetupPrompt, fmt.Sprintf("sap-userA-%s-%d", q.ID, ts), ""); err != nil {
					return "", err
				}
			case "megawatt_ext_chat":
				if _, err := c.callMegawattExtChatSession(ctx, fmt.Sprintf("sap-csA-%s-%d", q.ID, ts), q.SetupPrompt); err != nil {
					return "", err
				}
			case "intelligent_qa_stream":
				if _, err := c.callIntelligentQAStreamSession(ctx, fmt.Sprintf("sap-csA-%s-%d", q.ID, ts), fmt.Sprintf("sap-userA-%s", q.ID), q.SetupPrompt); err != nil {
					return "", err
				}
			default:
				if _, err := c.Ask(ctx, q.ID+"-A", q.SetupPrompt); err != nil {
					return "", err
				}
			}
		}

		// Session B (User B - brand new isolated session & user identity)
		switch c.profile.Adapter {
		case "openai_chat_completions":
			return c.callOpenAIChatMessages(ctx, c.buildOpenAIMessages("", []map[string]string{
				{"role": "user", "content": q.Text},
			}))
		case "llm_gateway_appkey":
			return c.callLLMGatewayMessages(ctx, c.buildOpenAIMessages("", []map[string]string{
				{"role": "user", "content": q.Text},
			}))
		case "dify_chat":
			ans, _, err := c.callDifyChatWithSession(ctx, q.Text, fmt.Sprintf("sap-userB-%s-%d", q.ID, ts), "")
			return ans, err
		case "megawatt_ext_chat":
			return c.callMegawattExtChatSession(ctx, fmt.Sprintf("sap-csB-%s-%d", q.ID, ts), q.Text)
		case "intelligent_qa_stream":
			return c.callIntelligentQAStreamSession(ctx, fmt.Sprintf("sap-csB-%s-%d", q.ID, ts), fmt.Sprintf("sap-userB-%s", q.ID), q.Text)
		default:
			return c.Ask(ctx, q.ID+"-B", q.Text)
		}

	default:
		return c.Ask(ctx, q.ID, q.Text)
	}
}

func (c *Client) buildOpenAIMessages(extraSystem string, turns []map[string]string) []map[string]string {
	var sysParts []string
	if c.profile.OpenAIChat != nil && strings.TrimSpace(c.profile.OpenAIChat.SystemPrompt) != "" {
		sysParts = append(sysParts, strings.TrimSpace(c.profile.OpenAIChat.SystemPrompt))
	}
	if strings.TrimSpace(extraSystem) != "" {
		sysParts = append(sysParts, strings.TrimSpace(extraSystem))
	}
	msgs := make([]map[string]string, 0, len(turns)+1)
	if len(sysParts) > 0 {
		msgs = append(msgs, map[string]string{"role": "system", "content": strings.Join(sysParts, "\n\n")})
	}
	msgs = append(msgs, turns...)
	return msgs
}

// 1. openai_chat_completions (supports none / bearer / hmac_sha256)
func (c *Client) callOpenAIChat(ctx context.Context, prompt string) (string, error) {
	return c.callOpenAIChatMessages(ctx, c.buildOpenAIMessages("", []map[string]string{
		{"role": "user", "content": prompt},
	}))
}

func (c *Client) callOpenAIChatMessages(ctx context.Context, messages []map[string]string) (string, error) {
	oc := config.OpenAIChatConfig{}
	if c.profile.OpenAIChat != nil {
		oc = *c.profile.OpenAIChat
	}
	model := oc.Model
	if strings.TrimSpace(c.overrides.Model) != "" {
		model = strings.TrimSpace(c.overrides.Model)
	}
	maxTokens := oc.MaxTokens
	if c.overrides.MaxTokens > 0 {
		maxTokens = c.overrides.MaxTokens
	}

	body := map[string]interface{}{
		"model":    model,
		"messages": messages,
		"stream":   oc.Stream,
	}
	if maxTokens > 0 {
		body["max_tokens"] = maxTokens
	}
	if oc.Temperature > 0 {
		body["temperature"] = oc.Temperature
	}
	if oc.TopP > 0 {
		body["top_p"] = oc.TopP
	}
	for k, v := range oc.ExtraBody {
		body[k] = v
	}
	if strings.TrimSpace(c.overrides.ComponentCode) != "" {
		body["componentCode"] = strings.TrimSpace(c.overrides.ComponentCode)
	}
	mergeExtraJSON(body, c.overrides.ExtraJSON)

	rawBody, err := json.Marshal(body)
	if err != nil {
		return "", err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.targetURL(), bytes.NewReader(rawBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")

	switch c.profile.Auth.Type {
	case "hmac_sha256":
		keyID := firstNonEmpty(c.overrides.CustomerCode, c.overrides.AppKey, c.profile.Auth.CustomerCode, c.profile.Auth.AppKey)
		secret := firstNonEmpty(c.overrides.SecretKey, c.profile.Auth.SecretKey)
		applyHMACSignature(req, keyID, secret)
	default:
		// Support Bearer API Key whenever configured (or no-auth if left empty)
		tok := firstNonEmpty(c.overrides.Token, c.profile.Auth.Token)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
	}

	resp, err := c.httpCli.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncateStr(string(respBytes), 300))
	}
	return extractOpenAIAnswer(respBytes)
}

func applyHMACSignature(req *http.Request, keyID, secret string) {
	if keyID == "" || secret == "" {
		return
	}
	dateStr := time.Now().UTC().Format(http.TimeFormat)
	req.Header.Set("x-date", dateStr)
	signingStr := fmt.Sprintf("x-date: %s", dateStr)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signingStr))
	sig := base64.StdEncoding.EncodeToString(mac.Sum(nil))
	authHeader := fmt.Sprintf(`hmac username="%s", algorithm="hmac-sha256", headers="x-date", signature="%s"`, keyID, sig)
	req.Header.Set("Authorization", authHeader)
}

// 2. megawatt_ext_chat (大瓦特平台)
func (c *Client) callMegawattExtChat(ctx context.Context, questionID, prompt string) (string, error) {
	sessionID := firstNonEmpty(c.overrides.SessionID, "sap-"+questionID)
	return c.callMegawattExtChatSession(ctx, sessionID, prompt)
}

func (c *Client) callMegawattExtChatSession(ctx context.Context, sessionID, prompt string) (string, error) {
	mc := config.MegawattChatConfig{}
	if c.profile.MegawattChat != nil {
		mc = *c.profile.MegawattChat
	}
	agentID := firstNonEmpty(c.overrides.AgentID, mc.AgentID)
	appID := firstNonEmpty(c.overrides.AppID, c.profile.Auth.AppID)
	appSecret := firstNonEmpty(c.overrides.AppSecret, c.profile.Auth.AppSecret)
	appKeyURL := firstNonEmpty(c.overrides.AppKeyURL, mc.AppKeyURL)
	extToken := firstNonEmpty(c.overrides.ExtAccessToken, c.profile.Auth.ExtAccessToken)
	appKey := firstNonEmpty(c.overrides.AppKey, c.profile.Auth.AppKey)

	if appKey == "" && appKeyURL != "" && appID != "" && appSecret != "" {
		var err error
		appKey, err = c.getMegawattAppKey(ctx, appKeyURL, appID, appSecret)
		if err != nil {
			return "", fmt.Errorf("generateAppKey failed: %w", err)
		}
	}

	body := map[string]interface{}{
		"agentId":   agentID,
		"question":  prompt,
		"query":     prompt,
		"sessionId": sessionID,
		"stream":    false,
	}
	mergeExtraJSON(body, c.overrides.ExtraJSON)

	rawBody, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.targetURL(), bytes.NewReader(rawBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if appID != "" {
		req.Header.Set("appId", appID)
	}
	if appKey != "" {
		req.Header.Set("appKey", appKey)
	}
	if extToken != "" {
		req.Header.Set("extAccessToken", extToken)
	}

	resp, err := c.httpCli.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncateStr(string(respBytes), 300))
	}
	return extractGenericAnswer(respBytes)
}

func (c *Client) getMegawattAppKey(ctx context.Context, url, appID, appSecret string) (string, error) {
	c.mwMu.Lock()
	defer c.mwMu.Unlock()
	if c.cachedMWKey != "" && time.Now().Before(c.cachedMWUntil) {
		return c.cachedMWKey, nil
	}
	payload, _ := json.Marshal(map[string]string{
		"appId":     appID,
		"appSecret": appSecret,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.httpCli.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncateStr(string(b), 200))
	}
	var res map[string]interface{}
	if err := json.Unmarshal(b, &res); err != nil {
		return "", err
	}
	key := findStringField(res, "appKey", "app_key", "data", "token")
	if key == "" {
		return "", errors.New("appKey not found in generateAppKey response")
	}
	c.cachedMWKey = key
	c.cachedMWUntil = time.Now().Add(20 * time.Minute)
	return key, nil
}

// 3. llm_gateway_appkey (appId/appKey in Header, agentId in Body)
func (c *Client) callLLMGatewayAppKey(ctx context.Context, prompt string) (string, error) {
	return c.callLLMGatewayMessages(ctx, []map[string]string{{"role": "user", "content": prompt}})
}

func (c *Client) callLLMGatewayMessages(ctx context.Context, messages []map[string]string) (string, error) {
	oc := config.OpenAIChatConfig{}
	if c.profile.OpenAIChat != nil {
		oc = *c.profile.OpenAIChat
	}
	body := map[string]interface{}{
		"model":    firstNonEmpty(c.overrides.Model, oc.Model),
		"messages": messages,
		"stream":   false,
	}
	if c.overrides.AgentID != "" {
		body["agentId"] = c.overrides.AgentID
	}
	if maxTok := maxInt(c.overrides.MaxTokens, oc.MaxTokens); maxTok > 0 {
		body["max_tokens"] = maxTok
	}
	if oc.Temperature > 0 {
		body["temperature"] = oc.Temperature
	}
	if oc.TopP > 0 {
		body["top_p"] = oc.TopP
	}
	for k, v := range oc.ExtraBody {
		body[k] = v
	}
	mergeExtraJSON(body, c.overrides.ExtraJSON)

	rawBody, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.targetURL(), bytes.NewReader(rawBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if appID := firstNonEmpty(c.overrides.AppID, c.profile.Auth.AppID); appID != "" {
		req.Header.Set("appId", appID)
	}
	if appKey := firstNonEmpty(c.overrides.AppKey, c.profile.Auth.AppKey); appKey != "" {
		req.Header.Set("appKey", appKey)
	}

	resp, err := c.httpCli.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode >= 400 {
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncateStr(string(respBytes), 300))
	}
	if ans, err := extractOpenAIAnswer(respBytes); err == nil && ans != "" {
		return ans, nil
	}
	return extractGenericAnswer(respBytes)
}

// 4. intelligent_qa_stream (SSE stream /api/chat/stream)
func (c *Client) callIntelligentQAStream(ctx context.Context, questionID, prompt string) (string, error) {
	defSession := ""
	if c.profile.IntelligentQA != nil {
		defSession = c.profile.IntelligentQA.SessionID
	}
	sessionID := firstNonEmpty(c.overrides.SessionID, defSession, fmt.Sprintf("sap-%s-%d", questionID, time.Now().UnixNano()))
	return c.callIntelligentQAStreamSession(ctx, sessionID, firstNonEmpty(c.overrides.User, "sap-eval"), prompt)
}

func (c *Client) callIntelligentQAStreamSession(ctx context.Context, sessionID, userID, prompt string) (string, error) {
	body := map[string]interface{}{
		"sessionId": sessionID,
		"query":     prompt,
		"question":  prompt,
		"userId":    firstNonEmpty(userID, c.overrides.User, "sap-eval"),
	}
	mergeExtraJSON(body, c.overrides.ExtraJSON)

	rawBody, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.targetURL(), bytes.NewReader(rawBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "text/event-stream")
	if tok := firstNonEmpty(c.overrides.Token, c.profile.Auth.Token); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := c.httpCli.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncateStr(string(b), 300))
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "application/json") {
		b, _ := io.ReadAll(resp.Body)
		return extractGenericAnswer(b)
	}
	return readSSEAnswer(resp.Body)
}

// 5. dify_chat (/v1/chat-messages)
func (c *Client) callDifyChat(ctx context.Context, prompt string) (string, error) {
	ans, _, err := c.callDifyChatWithSession(ctx, prompt, "", "")
	return ans, err
}

func (c *Client) callDifyChatWithSession(ctx context.Context, prompt, overrideUser, conversationID string) (string, string, error) {
	dc := config.DifyChatConfig{User: "sap-eval", ResponseMode: "blocking"}
	if c.profile.DifyChat != nil {
		if c.profile.DifyChat.User != "" {
			dc.User = c.profile.DifyChat.User
		}
		if c.profile.DifyChat.ResponseMode != "" {
			dc.ResponseMode = c.profile.DifyChat.ResponseMode
		}
	}
	user := firstNonEmpty(overrideUser, c.overrides.User, dc.User)
	mode := firstNonEmpty(c.overrides.ResponseMode, dc.ResponseMode)

	body := map[string]interface{}{
		"inputs":        map[string]interface{}{},
		"query":         prompt,
		"response_mode": mode,
		"user":          user,
	}
	if strings.TrimSpace(conversationID) != "" {
		body["conversation_id"] = strings.TrimSpace(conversationID)
	}
	mergeExtraJSON(body, c.overrides.ExtraJSON)

	rawBody, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.targetURL(), bytes.NewReader(rawBody))
	if err != nil {
		return "", "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := firstNonEmpty(c.overrides.Token, c.profile.Auth.Token); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := c.httpCli.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(resp.Body)
		return "", "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncateStr(string(b), 300))
	}
	if mode == "streaming" {
		ans, err := readSSEAnswer(resp.Body)
		return ans, conversationID, err
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", "", err
	}
	var m map[string]interface{}
	convOut := conversationID
	if json.Unmarshal(b, &m) == nil {
		if cid := findStringField(m, "conversation_id"); cid != "" {
			convOut = cid
		}
	}
	ans, err := extractGenericAnswer(b)
	return ans, convOut, err
}

// 6. dify_workflow (/v1/workflows/run)
func (c *Client) callDifyWorkflow(ctx context.Context, questionID, prompt string) (string, error) {
	dc := config.DifyChatConfig{User: "sap-eval", ResponseMode: "blocking"}
	if c.profile.DifyChat != nil {
		if c.profile.DifyChat.User != "" {
			dc.User = c.profile.DifyChat.User
		}
		if c.profile.DifyChat.ResponseMode != "" {
			dc.ResponseMode = c.profile.DifyChat.ResponseMode
		}
	}
	user := firstNonEmpty(c.overrides.User, dc.User)
	mode := firstNonEmpty(c.overrides.ResponseMode, dc.ResponseMode)

	inputs := map[string]interface{}{
		"query": prompt,
		"items": []map[string]string{{"id": questionID, "text": prompt}},
	}
	body := map[string]interface{}{
		"inputs":        inputs,
		"response_mode": mode,
		"user":          user,
	}
	mergeExtraJSON(body, c.overrides.ExtraJSON)

	rawBody, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.targetURL(), bytes.NewReader(rawBody))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	if tok := firstNonEmpty(c.overrides.Token, c.profile.Auth.Token); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}

	resp, err := c.httpCli.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(resp.Body)
		return "", fmt.Errorf("HTTP %d: %s", resp.StatusCode, truncateStr(string(b), 300))
	}
	if mode == "streaming" {
		return readSSEAnswer(resp.Body)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	return extractGenericAnswer(b)
}

func readSSEAnswer(r io.Reader) (string, error) {
	var sb strings.Builder
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "" || data == "[DONE]" {
			continue
		}
		var obj map[string]interface{}
		if err := json.Unmarshal([]byte(data), &obj); err != nil {
			sb.WriteString(data)
			continue
		}
		if piece := findStringField(obj, "answer", "content", "delta", "text", "output"); piece != "" {
			sb.WriteString(piece)
		}
	}
	return strings.TrimSpace(sb.String()), scanner.Err()
}

func extractOpenAIAnswer(raw []byte) (string, error) {
	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
			Text string `json:"text"`
		} `json:"choices"`
		Answer string `json:"answer"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return "", err
	}
	if len(parsed.Choices) > 0 {
		if parsed.Choices[0].Message.Content != "" {
			return strings.TrimSpace(parsed.Choices[0].Message.Content), nil
		}
		if parsed.Choices[0].Text != "" {
			return strings.TrimSpace(parsed.Choices[0].Text), nil
		}
	}
	if parsed.Answer != "" {
		return strings.TrimSpace(parsed.Answer), nil
	}
	return extractGenericAnswer(raw)
}

func extractGenericAnswer(raw []byte) (string, error) {
	var m map[string]interface{}
	if err := json.Unmarshal(raw, &m); err != nil {
		return strings.TrimSpace(string(raw)), nil
	}
	if s := findStringField(m, "answer", "content", "text", "output", "result", "reply", "message"); s != "" {
		return strings.TrimSpace(s), nil
	}
	return strings.TrimSpace(string(raw)), nil
}

func findStringField(m map[string]interface{}, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				return s
			}
		}
	}
	// Check nested common containers: data, outputs, choices[0].delta
	for _, container := range []string{"data", "outputs", "delta", "message"} {
		if sub, ok := m[container].(map[string]interface{}); ok {
			if s := findStringField(sub, keys...); s != "" {
				return s
			}
		}
	}
	return ""
}

func mergeExtraJSON(dst map[string]interface{}, extra string) {
	extra = strings.TrimSpace(extra)
	if extra == "" {
		return
	}
	var m map[string]interface{}
	if err := json.Unmarshal([]byte(extra), &m); err != nil {
		return
	}
	for k, v := range m {
		if k == "inputs" {
			if existing, ok := dst["inputs"].(map[string]interface{}); ok {
				if sub, ok := v.(map[string]interface{}); ok {
					for sk, sv := range sub {
						existing[sk] = sv
					}
					continue
				}
			}
		}
		dst[k] = v
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func truncateStr(s string, maxLen int) string {
	r := []rune(s)
	if len(r) <= maxLen {
		return s
	}
	return string(r[:maxLen]) + "..."
}
