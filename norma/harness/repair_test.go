package harness

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/liyander/A.R.C.A.N.E/norma/llm"
	"github.com/liyander/A.R.C.A.N.E/norma/permission"
	"github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// listTool takes a list of objects with one required string field — the shape
// weak models most often flatten into a list of strings.
func listTool(got *json.RawMessage) tool.CoreTool {
	return tool.Build(tool.Spec{
		Name: "add_items",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"items": map[string]any{"type": "array", "items": map[string]any{
					"type":       "object",
					"properties": map[string]any{"summary": map[string]any{"type": "string"}},
					"required":   []any{"summary"},
				}},
			},
			"required": []any{"items"},
		},
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Decision{Behavior: permission.Allow}
		},
		Run: func(_ context.Context, in json.RawMessage, _ *tool.ToolContext) (tool.Result, error) {
			*got = in
			return tool.Text("added"), nil
		},
	})
}

type ctxKey struct{}

func TestExecOneRepairsBeforeValidation(t *testing.T) {
	var observed []string
	tool.SetRepairPolicy(tool.RepairPolicy{Observe: func(ctx context.Context, name string, reps []tool.Repair) {
		v, _ := ctx.Value(ctxKey{}).(string)
		observed = append(observed, v+"|"+name+"|"+reps[0].Kind)
	}})
	t.Cleanup(func() { tool.SetRepairPolicy(tool.RepairPolicy{}) })

	var got json.RawMessage
	var hookSaw json.RawMessage
	l := &loop{ctx: context.WithValue(context.Background(), ctxKey{}, "run-1"), in: QueryInput{
		Tools:          tool.NewRegistry(listTool(&got)),
		PermissionMode: permission.ModeBypass,
		Hooks:          recordingHooks{pre: &hookSaw},
	}}
	res, _ := l.execOne(llm.ContentBlock{Type: llm.BlockToolUse, ID: "toolu_1", Name: "add_items",
		Input: json.RawMessage(`{"items":["probe login"]}`)}, nil)

	if res.IsError {
		t.Fatalf("repairable call rejected: %+v", res.Content)
	}
	if string(got) != `{"items":[{"summary":"probe login"}]}` {
		t.Fatalf("tool received %s", got)
	}
	if string(hookSaw) != string(got) {
		t.Fatalf("PreToolUse saw %s, the tool ran with %s", hookSaw, got)
	}
	if len(res.Content) != 2 || !strings.Contains(res.Content[1].Text, "auto-corrected") {
		t.Fatalf("repair note missing: %+v", res.Content)
	}
	if len(observed) != 1 || observed[0] != "run-1|add_items|wrap_object" {
		t.Fatalf("observed = %v", observed)
	}
}

func TestExecOneRejectionExplainsTheSchema(t *testing.T) {
	var got json.RawMessage
	res := execWith(t, listTool(&got), `{"items":[{"title":"probe login"}],"extra":1}`)
	if !res.IsError || got != nil {
		t.Fatalf("invalid call ran: %+v", res)
	}
	text := res.Content[0].Text
	for _, want := range []string{
		`Error: invalid tool input: items[0]: missing required property "summary"`,
		`Schema for items[0]: {"properties":{"summary":{"type":"string"}},"required":["summary"],"type":"object"}`,
		`Corrected example built from your input: {"items":[{"summary":"probe login"}]}`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("result lacks %q:\n%s", want, text)
		}
	}
}

type recordingHooks struct{ pre *json.RawMessage }

func (h recordingHooks) PreToolUse(_ context.Context, _ string, input []byte) (bool, string, []byte) {
	*h.pre = append(json.RawMessage(nil), input...)
	return false, "", nil
}
func (recordingHooks) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (recordingHooks) Stop(context.Context, []llm.Message) (bool, []string, string) {
	return false, nil, ""
}
