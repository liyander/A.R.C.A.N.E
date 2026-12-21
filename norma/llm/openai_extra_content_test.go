package llm

import (
	"encoding/json"
	"strings"
	"testing"
)

// Gemini's OpenAI-compatible API returns a thought signature in
// tool_calls[].extra_content and rejects the next request with a 400 when the
// replayed tool call does not carry it back.
const geminiSig = `{"google":{"thought_signature":"c2lnLTEyMw=="}}`

func TestOpenAIExtraContentRoundTripNonStreaming(t *testing.T) {
	raw := `{"choices":[{"message":{"content":"","tool_calls":[
		{"id":"call_1","type":"function","function":{"name":"http","arguments":"{\"url\":\"/\"}"},"extra_content":` + geminiSig + `},
		{"id":"call_2","type":"function","function":{"name":"http","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}`
	msg, _, _, err := parseOpenAIResponse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(msg.Content[0].Extra); got != geminiSig {
		t.Fatalf("first tool call extra = %q", got)
	}
	if msg.Content[1].Extra != nil {
		t.Fatalf("second tool call should have no extra, got %q", msg.Content[1].Extra)
	}
	out := toOpenAIMessages("", []Message{msg})
	b, _ := json.Marshal(out)
	if !strings.Contains(string(b), `"extra_content":`+geminiSig) {
		t.Fatalf("replayed request lost extra_content: %s", b)
	}
	if strings.Count(string(b), "extra_content") != 1 {
		t.Fatalf("extra_content should appear once: %s", b)
	}
}

func TestOpenAIExtraContentRoundTripStreaming(t *testing.T) {
	frames := []string{
		`{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"http","arguments":""},"extra_content":` + geminiSig + `}]}}]}`,
		`{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\"url\":\"/\"}"}}]}}]}`,
		`{"choices":[{"delta":{},"finish_reason":"tool_calls"}]}`,
	}
	acc := NewAccumulator()
	started := map[int]bool{}
	for _, f := range frames {
		evs, sr, _, _ := parseOpenAIFrame(f, started)
		for _, ev := range evs {
			acc.Add(ev)
		}
		if sr != "" {
			acc.Add(StreamEvent{Type: SEMessageDelta, StopReason: sr})
		}
	}
	msg := acc.Message()
	if len(msg.Content) != 1 || string(msg.Content[0].Extra) != geminiSig {
		t.Fatalf("streamed tool call lost extra: %+v", msg.Content)
	}
	if string(msg.Content[0].Input) != `{"url":"/"}` {
		t.Fatalf("input = %s", msg.Content[0].Input)
	}

	// Extra arriving on a later chunk, after the start chunk.
	acc = NewAccumulator()
	started = map[int]bool{}
	for _, f := range []string{
		`{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_9","function":{"name":"http","arguments":"{}"}}]}}]}`,
		`{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":""},"extra_content":` + geminiSig + `}]}}]}`,
	} {
		evs, _, _, _ := parseOpenAIFrame(f, started)
		for _, ev := range evs {
			acc.Add(ev)
		}
	}
	if got := string(acc.Message().Content[0].Extra); got != geminiSig {
		t.Fatalf("late extra lost: %q", got)
	}
}

func TestOpenAIExtraContentNullIgnored(t *testing.T) {
	raw := `{"choices":[{"message":{"tool_calls":[{"id":"c","type":"function","function":{"name":"x","arguments":"{}"},"extra_content":null}]},"finish_reason":"tool_calls"}]}`
	msg, _, _, err := parseOpenAIResponse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if msg.Content[0].Extra != nil {
		t.Fatalf("null extra should be dropped, got %q", msg.Content[0].Extra)
	}
}

func TestAnthropicStripsExtra(t *testing.T) {
	in := []Message{{Role: RoleAssistant, Content: []ContentBlock{
		TextBlock("hi"),
		{Type: BlockToolUse, ID: "t1", Name: "x", Input: json.RawMessage(`{}`), Extra: json.RawMessage(geminiSig)},
	}}}
	out := filterThinkingBlocks(in, false)
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), "thought_signature") || strings.Contains(string(b), `"extra"`) {
		t.Fatalf("anthropic request still carries extra: %s", b)
	}
	if in[0].Content[1].Extra == nil {
		t.Fatal("caller's history was mutated")
	}
}
