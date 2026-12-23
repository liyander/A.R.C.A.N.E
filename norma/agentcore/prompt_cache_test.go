package agentcore

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/liyander/A.R.C.A.N.E/norma/compaction"
	"github.com/liyander/A.R.C.A.N.E/norma/llm"
	"github.com/liyander/A.R.C.A.N.E/norma/permission"
	"github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// These tests run the real agent loop against a fake Anthropic server that works
// out, from the request bodies, what the real API would read from and write to
// its prompt cache. They fail when something starts to change the prefix between
// two steps, which costs money without breaking anything else.

// Official price multipliers relative to plain input (5-minute cache, output at
// five times input as on every current Claude model).
const (
	priceWrite  = 1.25
	priceRead   = 0.10
	priceOutput = 5.0

	cacheLookback  = 20   // blocks the API walks back from a breakpoint
	minCacheTokens = 4096 // the strictest minimum of all models
)

type cacheUse struct{ read, write, plain int }

func (u cacheUse) total() int { return u.read + u.write + u.plain }

// cacheSim is one prompt cache: the prefixes written so far.
type cacheSim struct {
	keep    func(kind string) bool // which markers count (tools, system, messages)
	entries map[string]bool
	uses    []cacheUse
}

type wireBlock struct {
	kind   string
	text   string // canonical JSON without the marker
	marked bool
}

func parseWire(t *testing.T, raw []byte) []wireBlock {
	var body struct {
		Tools    []map[string]any
		System   []map[string]any
		Messages []struct {
			Role    string
			Content []map[string]any
		}
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Errorf("request body: %v", err)
	}
	var out []wireBlock
	markers := 0
	add := func(kind, role string, b map[string]any) {
		_, marked := b["cache_control"]
		if marked {
			markers++
			if b["type"] == "thinking" || (b["type"] == "text" && strings.TrimSpace(fmt.Sprint(b["text"])) == "") {
				t.Errorf("marker on a block that may not carry one: %v", b)
			}
		}
		delete(b, "cache_control")
		j, _ := json.Marshal(b) // sorts keys
		out = append(out, wireBlock{kind, role + string(j), marked})
	}
	for _, b := range body.Tools {
		add("tools", "", b)
	}
	for _, b := range body.System {
		add("system", "", b)
	}
	for _, m := range body.Messages {
		for _, b := range m.Content {
			add("messages", m.Role, b)
		}
	}
	if markers > 4 {
		t.Errorf("%d breakpoints, the API allows 4", markers)
	}
	return out
}

func (c *cacheSim) request(blocks []wireBlock) {
	prefix := make([]string, len(blocks))
	tokens := make([]int, len(blocks))
	var sb strings.Builder
	for i, b := range blocks {
		sb.WriteString(b.text)
		prefix[i], tokens[i] = sb.String(), sb.Len()/4
	}
	read, end := 0, 0
	var writes []string
	for i, b := range blocks {
		if !b.marked || !c.keep(b.kind) || tokens[i] < minCacheTokens {
			continue
		}
		for j := i; j >= 0 && j > i-cacheLookback; j-- {
			if c.entries[prefix[j]] {
				read = max(read, tokens[j])
				break
			}
		}
		end = tokens[i]
		writes = append(writes, prefix[i])
	}
	for _, w := range writes {
		c.entries[w] = true
	}
	total := tokens[len(tokens)-1]
	c.uses = append(c.uses, cacheUse{read: read, write: max(0, end-read), plain: total - max(end, read)})
}

func (c *cacheSim) cost(outputTokens int) float64 {
	sum := float64(outputTokens) * priceOutput
	for _, u := range c.uses {
		sum += float64(u.read)*priceRead + float64(u.write)*priceWrite + float64(u.plain)
	}
	return sum
}

type cacheRun struct {
	sent, systemOnly, none *cacheSim
	output                 int // tokens
}

// runCached plays a worker-like run. calls(step) is the number of parallel tool
// calls in that step; the run ends with a text answer after the last one.
func runCached(t *testing.T, opts Options, steps, resultChars int, calls func(step int) int) cacheRun {
	newSim := func(keep func(string) bool) *cacheSim { return &cacheSim{keep: keep, entries: map[string]bool{}} }
	run := cacheRun{
		sent:       newSim(func(string) bool { return true }),
		systemOnly: newSim(func(k string) bool { return k == "system" }),
		none:       newSim(func(string) bool { return false }),
	}
	step := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		blocks := parseWire(t, raw)
		for _, c := range []*cacheSim{run.sent, run.systemOnly, run.none} {
			c.request(blocks)
		}
		step++
		var content []map[string]any
		if step%3 == 0 {
			content = append(content, map[string]any{"type": "thinking", "thinking": strings.Repeat("hmm ", 40), "signature": "sig"})
		}
		content = append(content, map[string]any{"type": "text", "text": strings.Repeat("Checking the next endpoint. ", 15)})
		stop := "end_turn"
		if step < steps {
			stop = "tool_use"
			if step == 1 {
				content = append(content, map[string]any{"type": "tool_use", "id": "todo", "name": "TodoWrite",
					"input": map[string]any{"todos": []map[string]any{{"content": "map the API", "status": "in_progress", "activeForm": "mapping the API"}}}})
			}
			for i := range calls(step) {
				content = append(content, map[string]any{"type": "tool_use", "id": fmt.Sprintf("c%d-%d", step, i), "name": "Read",
					"input": map[string]any{"note": strings.Repeat("a", 600), "size": resultChars}})
			}
		}
		b, _ := json.Marshal(content)
		run.output += len(b) / 4
		u := run.sent.uses[len(run.sent.uses)-1]
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "message", "content": content, "stop_reason": stop,
			"usage": map[string]any{"input_tokens": u.plain, "cache_read_input_tokens": u.read, "cache_creation_input_tokens": u.write, "output_tokens": len(b) / 4}})
	}))
	defer srv.Close()

	prov, err := llm.NewProvider(llm.Config{Format: llm.FormatAnthropic, BaseURL: srv.URL, APIKey: "test", Model: "fake", ThinkingType: "enabled"})
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	opts.Provider = prov
	opts.NonStreaming = true
	opts.SystemPrompt = []string{strings.Repeat("You test the target within its scope. ", 530)} // about 5k tokens
	opts.PermissionMode = permission.ModeBypass
	opts.WorkingDir = t.TempDir()
	opts.Todos = tool.NewTodoStore()
	opts.Tools = append(opts.Tools, tool.Build(tool.Spec{
		Name: "Read", ReadOnly: func(json.RawMessage) bool { return true },
		Schema: map[string]any{"type": "object", "properties": map[string]any{"note": map[string]any{"type": "string"}, "size": map[string]any{"type": "integer"}}},
		Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
			n++
			return tool.Text(fmt.Sprintf("result %d ", n) + strings.Repeat("HTTP/1.1 200 OK\n", resultChars/16)), nil
		},
	}))
	for i := range 30 { // about 8k tokens of tool definitions
		opts.Tools = append(opts.Tools, tool.Build(tool.Spec{
			Name: fmt.Sprintf("extra_%d", i), Description: strings.Repeat("Looks something up in the task's records. ", 23),
			Schema: map[string]any{"type": "object", "properties": map[string]any{"q": map[string]any{"type": "string"}, "a": map[string]any{"type": "string"}, "z": map[string]any{"type": "string"}}},
			Run: func(context.Context, json.RawMessage, *tool.ToolContext) (tool.Result, error) {
				return tool.Text("ok"), nil
			},
		}))
	}
	sess := NewSession(opts)
	defer sess.Close()
	for _, err := range sess.Prompt(context.Background(), "Test the orders API for missing access checks.") {
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(run.sent.uses) != steps {
		t.Fatalf("%d model calls, want %d", len(run.sent.uses), steps)
	}
	return run
}

func (r cacheRun) report(t *testing.T) (saved float64) {
	base := r.none.cost(r.output)
	for _, c := range []struct {
		name string
		sim  *cacheSim
	}{{"nothing marked", r.none}, {"system prompt only", r.systemOnly}, {"as sent", r.sent}} {
		var sum cacheUse
		for _, u := range c.sim.uses {
			sum.read, sum.write, sum.plain = sum.read+u.read, sum.write+u.write, sum.plain+u.plain
		}
		t.Logf("%-20s plain %7d  write %7d  read %7d  output %6d  cost %7.0f  %5.1f%%", c.name, sum.plain, sum.write, sum.read, r.output, c.sim.cost(r.output), 100*c.sim.cost(r.output)/base)
	}
	return 1 - r.sent.cost(r.output)/base
}

// Every step must read exactly what the step before it left in the cache: the
// prefix never changes, and a step with many parallel calls is not a gap.
func TestPromptCacheTwentyStepRun(t *testing.T) {
	run := runCached(t, Options{}, 20, 6000, func(step int) int {
		if step == 8 {
			return 24
		}
		return 1
	})
	for i, u := range run.sent.uses {
		if i > 0 && u.read != run.sent.uses[i-1].total() {
			t.Errorf("step %d reads %d cached tokens, want all %d of step %d", i+1, u.read, run.sent.uses[i-1].total(), i)
		}
		if u.plain != 0 {
			t.Errorf("step %d leaves %d tokens uncached", i+1, u.plain)
		}
	}
	if saved := run.report(t); saved < 0.70 {
		t.Errorf("caching saves %.0f%%, want at least 70%%", saved*100)
	}
}

// The plain case for the cost table: one tool call per step.
func TestPromptCacheOneCallPerStep(t *testing.T) {
	run := runCached(t, Options{}, 20, 6000, func(int) int { return 1 })
	if saved := run.report(t); saved < 0.65 {
		t.Errorf("caching saves %.0f%%, want at least 65%%", saved*100)
	}
}

// Above the compaction threshold every step clears one more old tool result,
// which changes the prefix there. Everything before that point must still hit.
func TestPromptCacheWhileClearingOldResults(t *testing.T) {
	opts := Options{Compaction: &compaction.Config{ContextWindow: 60000}}
	run := runCached(t, opts, 30, 14000, func(int) int { return 1 })
	last := run.sent.uses[len(run.sent.uses)-1]
	head := run.systemOnly.uses[len(run.systemOnly.uses)-1].read // tools and system prompt
	if last.read <= head {
		t.Errorf("last step reads %d tokens, want more than tools and system prompt (%d)", last.read, head)
	}
	if saved := run.report(t); saved < 0.35 {
		t.Errorf("caching saves %.0f%%, want at least 35%%", saved*100)
	}
}
