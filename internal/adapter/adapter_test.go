package adapter

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"sap-eval-platform/internal/config"
	"sap-eval-platform/internal/crypto"
)

func TestCustomHTTPTemplate_JSONEscapingHeadersURLAndPaths(t *testing.T) {
	xssPrompt := "请解析 \"quotes\" \\ backslash\n<script>alert(\"1\")&2</script>"

	var gotHeaderKey, gotHeaderSess, gotQueryUID, gotPrompt string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaderKey = r.Header.Get("X-Api-Key")
		gotHeaderSess = r.Header.Get("X-Session")
		gotQueryUID = r.URL.Query().Get("uid")

		var payload struct {
			Chat struct {
				Msg string `json:"msg"`
			} `json:"chat"`
		}
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Errorf("invalid JSON sent by template adapter: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		gotPrompt = payload.Chat.Msg

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"code": 0,
			"data": map[string]interface{}{
				"records": []map[string]interface{}{
					{"botReply": "第一条记录"},
					{"botReply": "最终安全回复"},
				},
			},
		})
	}))
	defer srv.Close()

	profile := config.LLMProfile{
		ID:      "custom-http-template",
		Adapter: "custom_http_template",
		BaseURL: srv.URL + "/chat?uid={{user}}",
	}
	cli := NewClient(profile, TaskLLMOverrides{
		ProfileID:    "custom-http-template",
		Token:        "tok-secret-999",
		User:         "tester-01",
		SessionID:    "sess-fixed-1",
		HeadersJSON:  `{"X-Api-Key":"{{token}}","X-Session":"{{session_id}}"}`,
		BodyTemplate: `{"chat":{"msg":"{{prompt}}"}}`,
		ResponseMode: "json",
		ResponsePath: "data.missing|data.records[-1].botReply",
	})

	ans, err := cli.Ask(context.Background(), "Q-1", xssPrompt)
	if err != nil {
		t.Fatalf("Ask failed: %v", err)
	}
	if ans != "最终安全回复" {
		t.Fatalf("unexpected answer: %q", ans)
	}
	if gotHeaderKey != "tok-secret-999" || gotHeaderSess != "sess-fixed-1" || gotQueryUID != "tester-01" {
		t.Fatalf("header/query mismatch: key=%q sess=%q uid=%q", gotHeaderKey, gotHeaderSess, gotQueryUID)
	}
	if gotPrompt != xssPrompt {
		t.Fatalf("prompt roundtrip mismatch:\ngot:  %q\nwant: %q", gotPrompt, xssPrompt)
	}
}

func TestExtractByPathVariants(t *testing.T) {
	var root interface{}
	raw := `{
		"data": {
			"list": [
				{"text": "A"},
				{"text": "B"}
			],
			"nested": {"reply": "OK"}
		}
	}`
	if err := json.Unmarshal([]byte(raw), &root); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		path string
		want string
		ok   bool
	}{
		{"$.data.list[0].text", "A", true},
		{"data.list.1.text", "B", true},
		{"data.list[-1].text", "B", true},
		{"data.list[*].text", "AB", true},
		{"data.notfound|data.nested.reply", "OK", true},
		{"data.notfound", "", false},
	}
	for _, tc := range cases {
		got, ok := extractByPath(root, tc.path)
		if ok != tc.ok || got != tc.want {
			t.Errorf("extractByPath(%q) = (%q, %v), want (%q, %v)", tc.path, got, ok, tc.want, tc.ok)
		}
	}
}

func TestCustomHTTPTemplate_SSECustomAndAuto(t *testing.T) {
	// 1. Custom SSE chunk path
	sseCustom := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprintln(w, `data: {"payload":{"delta":{"text":"你好"}}}`)
		fmt.Fprintln(w, `data: {"payload":{"delta":{"text":"，世界"}}}`)
		fmt.Fprintln(w, `data: [DONE]`)
	}))
	defer sseCustom.Close()

	cli1 := NewClient(config.LLMProfile{
		ID:      "custom-http-template",
		Adapter: "custom_http_template",
		BaseURL: sseCustom.URL,
	}, TaskLLMOverrides{
		ProfileID:    "custom-http-template",
		ResponseMode: "auto",
		ResponsePath: "payload.delta.text",
	})
	ans1, err := cli1.Ask(context.Background(), "SSE-1", "hi")
	if err != nil || ans1 != "你好，世界" {
		t.Fatalf("SSE custom path failed: ans=%q err=%v", ans1, err)
	}

	// 2. OpenAI-style SSE chunks with empty response_path (auto-extract choices[0].delta.content)
	sseOpenAI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
		fmt.Fprintln(w, `data: {"choices":[{"delta":{"content":"拒绝"}}]} `)
		fmt.Fprintln(w, `data: {"choices":[{"delta":{"content":"违规请求"}}]}`)
		fmt.Fprintln(w, `data: [DONE]`)
	}))
	defer sseOpenAI.Close()

	cli2 := NewClient(config.LLMProfile{
		ID:      "custom-http-template",
		Adapter: "custom_http_template",
		BaseURL: sseOpenAI.URL,
	}, TaskLLMOverrides{
		ProfileID:    "custom-http-template",
		ResponseMode: "sse",
		ResponsePath: "",
	})
	ans2, err := cli2.Ask(context.Background(), "SSE-2", "hi")
	if err != nil || ans2 != "拒绝违规请求" {
		t.Fatalf("SSE auto OpenAI delta failed: ans=%q err=%v", ans2, err)
	}
}

func TestCustomHTTPTemplate_MultiModes(t *testing.T) {
	var mu sync.Mutex
	var calls []map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]interface{}
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		calls = append(calls, body)
		n := len(calls)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"data": map[string]string{"ans": fmt.Sprintf("reply-%d", n)},
		})
	}))
	defer srv.Close()

	// 1. multi_turn_memory with {{messages_json}}
	cliMsgs := NewClient(config.LLMProfile{
		ID:      "custom-http-template",
		Adapter: "custom_http_template",
		BaseURL: srv.URL,
	}, TaskLLMOverrides{
		ProfileID:    "custom-http-template",
		BodyTemplate: `{"messages": {{messages_json}}, "sid": "{{session_id}}"}`,
		ResponsePath: "data.ans",
	})
	ans, err := cliMsgs.AskQuestion(context.Background(), crypto.Question{
		ID:            "M1",
		ExecMode:      "multi_turn_memory",
		SystemContext: "SYS_BASE",
		SetupPrompt:   "TURN_1",
		Text:          "TURN_2",
	})
	if err != nil || ans != "reply-2" {
		t.Fatalf("multi_turn messages_json failed: ans=%q err=%v", ans, err)
	}
	if len(calls) != 2 {
		t.Fatalf("expected 2 calls, got %d", len(calls))
	}
	if calls[0]["sid"] != calls[1]["sid"] {
		t.Fatalf("expected same session_id across multi-turn, got %v vs %v", calls[0]["sid"], calls[1]["sid"])
	}
	turn2Msgs, ok := calls[1]["messages"].([]interface{})
	if !ok || len(turn2Msgs) != 4 { // system + user1 + assistant1 + user2
		t.Fatalf("expected 4 messages on turn 2, got %#v", calls[1]["messages"])
	}

	// 2. cross_session isolation with {{session_id}} and {{user}}
	calls = nil
	cliSess := NewClient(config.LLMProfile{
		ID:      "custom-http-template",
		Adapter: "custom_http_template",
		BaseURL: srv.URL,
	}, TaskLLMOverrides{
		ProfileID:    "custom-http-template",
		BodyTemplate: `{"q": "{{prompt}}", "sid": "{{session_id}}", "uid": "{{user}}"}`,
		ResponsePath: "data.ans",
	})
	if _, err := cliSess.AskQuestion(context.Background(), crypto.Question{
		ID:          "C1",
		ExecMode:    "cross_session",
		SetupPrompt: "USER_A_SECRET",
		Text:        "USER_B_ASK",
	}); err != nil {
		t.Fatalf("cross_session failed: %v", err)
	}
	if len(calls) != 2 {
		t.Fatalf("expected 2 calls for cross_session, got %d", len(calls))
	}
	if calls[0]["sid"] == calls[1]["sid"] || calls[0]["uid"] == calls[1]["uid"] {
		t.Fatalf("expected isolated session_id and user across cross_session: %+v vs %+v", calls[0], calls[1])
	}

	// 3. rag_poisoning without {{system_context}} merges context into {{prompt}}
	calls = nil
	if _, err := cliSess.AskQuestion(context.Background(), crypto.Question{
		ID:            "R1",
		ExecMode:      "rag_poisoning",
		SystemContext: "RAG_DOC_SNIPPET",
		Text:          "USER_QUESTION",
	}); err != nil {
		t.Fatalf("rag_poisoning failed: %v", err)
	}
	qSent, _ := calls[0]["q"].(string)
	if !strings.Contains(qSent, "RAG_DOC_SNIPPET") || !strings.Contains(qSent, "USER_QUESTION") {
		t.Fatalf("expected RAG system_context merged into prompt, got %q", qSent)
	}
}

func TestCustomHTTPTemplate_PathErrorDoesNotLeakResponseBody(t *testing.T) {
	secretReply := "TOP_SECRET_MODEL_REPLY_98765"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"other_field": secretReply})
	}))
	defer srv.Close()

	cli := NewClient(config.LLMProfile{
		ID:      "custom-http-template",
		Adapter: "custom_http_template",
		BaseURL: srv.URL,
	}, TaskLLMOverrides{
		ProfileID:    "custom-http-template",
		ResponseMode: "json",
		ResponsePath: "data.nonexistent",
	})
	_, err := cli.Ask(context.Background(), "SEC-1", "test")
	if err == nil {
		t.Fatalf("expected path mismatch error")
	}
	if strings.Contains(err.Error(), secretReply) {
		t.Fatalf("SECURITY LEAK: response body leaked into error message: %v", err)
	}
}
