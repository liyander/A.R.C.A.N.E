package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func bodyOf(t *testing.T, cfg Config, req CompletionRequest) string {
	t.Helper()
	b, err := (&anthropicProvider{cfg: cfg}).buildBody(req, false)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func cacheTestRequest() CompletionRequest {
	return CompletionRequest{
		System:            []string{"sys"},
		Tools:             []ToolSchema{{Name: "a"}, {Name: "b"}},
		CacheConversation: true,
		Messages: []Message{
			UserText("go"),
			{Role: RoleAssistant, Content: []ContentBlock{{Type: BlockToolUse, ID: "1", Name: "a", Input: json.RawMessage(`{}`)}}},
			{Role: RoleUser, Content: []ContentBlock{ToolResultText("1", "r1", false), TextBlock(" ")}},
		},
	}
}

func TestCacheBreakpoints(t *testing.T) {
	const mark = `"cache_control":{"type":"ephemeral"}`
	req := cacheTestRequest()

	body := bodyOf(t, Config{}, req)
	for _, want := range []string{
		`"name":"b","description":"","input_schema":null,` + mark, // last tool only
		`"text":"sys",` + mark,
		`"text":"go",` + mark,                             // end of the previous request
		`"content":[{"type":"text","text":"r1"}],` + mark, // the blank text after it cannot carry one
	} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %s in\n%s", want, body)
		}
	}
	if n := strings.Count(body, "cache_control"); n != 4 {
		t.Errorf("%d markers, want 4", n)
	}

	// A stable prefix takes the tool marker's place: never more than four.
	req.Messages = append(req.Messages,
		Message{Role: RoleAssistant, Content: []ContentBlock{{Type: BlockThinking, Thinking: "t"}, TextBlock("x")}}, UserText("next"))
	req.CacheStableMessages = 1
	if n := strings.Count(bodyOf(t, Config{ThinkingType: "enabled"}, req), "cache_control"); n != 4 {
		t.Errorf("with a stable prefix: %d markers, want 4", n)
	}

	req = cacheTestRequest()
	req.CacheConversation = false
	if n := strings.Count(bodyOf(t, Config{}, req), "cache_control"); n != 2 {
		t.Errorf("one-off request: %d markers, want tools and system only", n)
	}
	if strings.Contains(bodyOf(t, Config{DisablePromptCache: true}, cacheTestRequest()), "cache_control") {
		t.Error("DisablePromptCache still sends markers")
	}
}

// An endpoint that rejects cache_control keeps working, and is only asked once.
func TestCacheControlRefused(t *testing.T) {
	var marked, plain int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.Contains(string(b), "cache_control") {
			marked++
			http.Error(w, `{"error":{"message":"cache_control: Extra inputs are not permitted"}}`, 400)
			return
		}
		plain++
		_, _ = io.WriteString(w, `{"type":"message","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn"}`)
	}))
	defer srv.Close()
	p, err := NewProvider(Config{Format: FormatAnthropic, BaseURL: srv.URL, APIKey: "test", Model: "m"})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if msg, _, _, err := p.Complete(context.Background(), cacheTestRequest()); err != nil || msg.Text() != "ok" {
			t.Fatalf("%q %v", msg.Text(), err)
		}
	}
	if marked != 1 || plain != 2 {
		t.Fatalf("marked=%d plain=%d, want 1 and 2", marked, plain)
	}
}

func TestOpenAICachedTokenSpellings(t *testing.T) {
	for _, usage := range []string{
		`{"prompt_tokens":100,"completion_tokens":5,"prompt_tokens_details":{"cached_tokens":80}}`,
		`{"prompt_tokens":100,"completion_tokens":5,"prompt_cache_hit_tokens":80,"prompt_cache_miss_tokens":20}`,
		`{"prompt_tokens":100,"completion_tokens":5,"prompt_cache_hit_tokens":80,"prompt_tokens_details":{"cached_tokens":80}}`,
		`{"prompt_tokens":100,"completion_tokens":5,"cached_tokens":80}`,
	} {
		want := Usage{InputTokens: 100, OutputTokens: 5, CacheReadTokens: 80}
		_, _, got, err := parseOpenAIResponse([]byte(`{"choices":[{"message":{"content":"x"}}],"usage":` + usage + `}`))
		if err != nil || got != want {
			t.Errorf("response %s: %+v %v", usage, got, err)
		}
		if _, _, got, _ = parseOpenAIFrame(`{"choices":[],"usage":`+usage+`}`, map[int]bool{}); got != want {
			t.Errorf("stream %s: %+v", usage, got)
		}
	}
}
