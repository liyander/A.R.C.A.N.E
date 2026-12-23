package tool

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"
)

// intentSchema mirrors add_intent: a batch array of objects with one required
// string field, plus typed top-level fields.
func intentSchema() map[string]any {
	item := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"summary":   map[string]any{"type": "string", "description": "what to explore"},
			"asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"priority":  map[string]any{"type": "integer"},
		},
		"required": []any{"summary"},
	}
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"intents":   map[string]any{"type": "array", "items": item},
			"summary":   map[string]any{"type": "string"},
			"asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"priority":  map[string]any{"type": "integer"},
			"ratio":     map[string]any{"type": "number"},
			"verbose":   map[string]any{"type": "boolean"},
			"note":      map[string]any{"type": "string"},
			"tags":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
		},
	}
}

func commandSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"command": map[string]any{"type": "string"},
			"timeout": map[string]any{"type": "integer"},
		},
		"required": []string{"command"}, // Go-built schemas carry []string
	}
}

func jsonEqual(t *testing.T, got json.RawMessage, want string) {
	t.Helper()
	var g, w any
	if err := json.Unmarshal(got, &g); err != nil {
		t.Fatalf("repaired input is not JSON: %q (%v)", got, err)
	}
	if err := json.Unmarshal([]byte(want), &w); err != nil {
		t.Fatalf("bad want %q: %v", want, err)
	}
	if !reflect.DeepEqual(g, w) {
		t.Fatalf("repaired input = %s, want %s", got, want)
	}
}

func kinds(reps []Repair) []string {
	out := make([]string, 0, len(reps))
	for _, r := range reps {
		out = append(out, r.Path+":"+r.Kind)
	}
	return out
}

func TestRepairInputCoercions(t *testing.T) {
	cases := []struct {
		name   string
		schema map[string]any
		in     string
		want   string
		kinds  []string
	}{
		{"string to sole required string property", commandSchema(),
			`"ls -la"`, `{"command":"ls -la"}`, []string{"input:wrap_object"}},
		{"string items to objects", intentSchema(),
			`{"intents":["test login","test search"]}`,
			`{"intents":[{"summary":"test login"},{"summary":"test search"}]}`,
			[]string{"intents[0]:wrap_object", "intents[1]:wrap_object"}},
		{"JSON-encoded array", intentSchema(),
			`{"intents":"[{\"summary\":\"a\"}]"}`, `{"intents":[{"summary":"a"}]}`,
			[]string{"intents:parse_json"}},
		{"JSON-encoded object input", commandSchema(),
			`"{\"command\":\"id\"}"`, `{"command":"id"}`, []string{"input:parse_json"}},
		{"JSON-encoded object property", map[string]any{"type": "object", "properties": map[string]any{
			"params": map[string]any{"type": "object"}}},
			`{"params":"{\"a\":1}"}`, `{"params":{"a":1}}`, []string{"params:parse_json"}},
		{"scalar string to one-element array", intentSchema(),
			`{"tags":"sqli"}`, `{"tags":["sqli"]}`, []string{"tags:wrap_array"}},
		{"scalar number to one-element array", intentSchema(),
			`{"asset_ids":12}`, `{"asset_ids":[12]}`, []string{"asset_ids:wrap_array"}},
		{"numeric string to one-element integer array", intentSchema(),
			`{"asset_ids":"12"}`, `{"asset_ids":[12]}`, []string{"asset_ids:wrap_array", "asset_ids[0]:to_integer"}},
		{"comma list to integer array", intentSchema(),
			`{"asset_ids":"12, 13"}`, `{"asset_ids":[12,13]}`, []string{"asset_ids:split_integers"}},
		{"single object to array of objects", intentSchema(),
			`{"intents":{"summary":"a"}}`, `{"intents":[{"summary":"a"}]}`, []string{"intents:wrap_array"}},
		{"bare string to array of objects", intentSchema(),
			`{"intents":"probe the admin panel"}`, `{"intents":[{"summary":"probe the admin panel"}]}`,
			[]string{"intents:wrap_array", "intents[0]:wrap_object"}},
		{"numeric strings", intentSchema(),
			`{"priority":"7","ratio":"0.5","asset_ids":["3"," 4 "]}`, `{"priority":7,"ratio":0.5,"asset_ids":[3,4]}`,
			[]string{"asset_ids[0]:to_integer", "asset_ids[1]:to_integer", "priority:to_integer", "ratio:to_number"}},
		{"integral decimal string to integer", intentSchema(),
			`{"priority":"7.0"}`, `{"priority":7}`, []string{"priority:to_integer"}},
		{"boolean strings", intentSchema(),
			`{"verbose":"TRUE"}`, `{"verbose":true}`, []string{"verbose:to_boolean"}},
		{"false string", intentSchema(),
			`{"verbose":"false"}`, `{"verbose":false}`, []string{"verbose:to_boolean"}},
		{"number to string", intentSchema(),
			`{"note":42}`, `{"note":"42"}`, []string{"note:to_string"}},
		{"null optional property dropped", intentSchema(),
			`{"summary":"x","priority":null}`, `{"summary":"x"}`, []string{"priority:drop_null"}},
		{"null input", map[string]any{"type": "object", "properties": map[string]any{"q": map[string]any{"type": "string"}}},
			`null`, `{}`, []string{"input:null_to_object"}},
		{"arguments wrapper", commandSchema(),
			`{"arguments":{"command":"id"}}`, `{"command":"id"}`, []string{"input:unwrap"}},
		{"input wrapper on otherwise valid input", intentSchema(),
			`{"input":{"summary":"a"}}`, `{"summary":"a"}`, []string{"input:unwrap"}},
		{"wrapper holding a JSON string", commandSchema(),
			`{"params":"{\"command\":\"id\"}"}`, `{"command":"id"}`, []string{"input:unwrap"}},
		{"wrapper plus coercion", commandSchema(),
			`{"arguments":{"command":"id","timeout":"30"}}`, `{"command":"id","timeout":30}`,
			[]string{"input:unwrap", "timeout:to_integer"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, reps := RepairInput(tc.schema, json.RawMessage(tc.in))
			if len(reps) == 0 {
				t.Fatalf("no repair for %s", tc.in)
			}
			jsonEqual(t, got, tc.want)
			if k := kinds(reps); !reflect.DeepEqual(k, tc.kinds) {
				t.Fatalf("repairs = %v, want %v", k, tc.kinds)
			}
			if err := ValidateInput(tc.schema, got); err != nil {
				t.Fatalf("repaired input does not validate: %v", err)
			}
		})
	}
}

func TestRepairInputLeavesInputAlone(t *testing.T) {
	cases := []struct {
		name   string
		schema map[string]any
		in     string
	}{
		{"already valid", intentSchema(), `{"intents":[{"summary":"a","asset_ids":[1]}],"priority":3}`},
		{"valid with spacing and key order kept", intentSchema(), `{ "priority": 3, "summary": "a" }`},
		{"wrapper key is a declared property", map[string]any{"type": "object", "properties": map[string]any{
			"input": map[string]any{"type": "object"}, "mode": map[string]any{"type": "string"}}}, `{"input":{"mode":"x"}}`},
		{"wrapper inner keys unknown", commandSchema(), `{"arguments":{"cmd":"id"}}`},
		{"wrapper next to other keys", commandSchema(), `{"arguments":{"command":"id"},"timeout":3}`},
		{"string with two required properties", map[string]any{"type": "object", "properties": map[string]any{
			"a": map[string]any{"type": "string"}, "b": map[string]any{"type": "string"}}, "required": []any{"a", "b"}}, `"x"`},
		{"string where the sole required property is not a string", map[string]any{"type": "object", "properties": map[string]any{
			"id": map[string]any{"type": "integer"}}, "required": []any{"id"}}, `"x"`},
		{"broken JSON in a string", intentSchema(), `{"intents":"[{\"summary\":\"a\""}`},
		{"non-numeric string for integer", intentSchema(), `{"priority":"high"}`},
		{"comma list with a word", intentSchema(), `{"asset_ids":"12, thirteen"}`},
		{"hex is not a number", intentSchema(), `{"priority":"0x10"}`},
		{"yes is not a boolean", intentSchema(), `{"verbose":"yes"}`},
		{"null required property kept", commandSchema(), `{"command":null}`},
		{"object where items are integers", intentSchema(), `{"asset_ids":{"id":1}}`},
		{"one bad field blocks the whole repair", intentSchema(), `{"intents":"a","priority":"high"}`},
		{"not JSON", commandSchema(), `{"command":"id"`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, reps := RepairInput(tc.schema, json.RawMessage(tc.in))
			if len(reps) != 0 || string(got) != tc.in {
				t.Fatalf("input changed: %s → %s (%v)", tc.in, got, kinds(reps))
			}
		})
	}
}

func TestRepairKeepsLargeIntegersExact(t *testing.T) {
	got, reps := RepairInput(intentSchema(), json.RawMessage(`{"asset_ids":9007199254740993,"note":"<a&b>"}`))
	if len(reps) != 1 {
		t.Fatalf("repairs = %v", kinds(reps))
	}
	if string(got) != `{"asset_ids":[9007199254740993],"note":"<a&b>"}` {
		t.Fatalf("got %s", got)
	}
}

// withPolicy installs p for one test and restores the default afterwards.
func withPolicy(t *testing.T, p RepairPolicy) {
	t.Helper()
	prev := repairPolicy.Load()
	SetRepairPolicy(p)
	t.Cleanup(func() { repairPolicy.Store(prev) })
}

func TestPrepareInputObservesRepairs(t *testing.T) {
	var mu sync.Mutex
	var seen []string
	type ctxKey struct{}
	withPolicy(t, RepairPolicy{Observe: func(ctx context.Context, tool string, reps []Repair) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, ctx.Value(ctxKey{}).(string)+"|"+tool+"|"+strings.Join(kinds(reps), ","))
	}})
	ctx := context.WithValue(context.Background(), ctxKey{}, "run-7")

	got, reps, err := PrepareInput(ctx, "add_intent", intentSchema(), json.RawMessage(`{"intents":["a"]}`))
	if err != nil || len(reps) != 1 {
		t.Fatalf("err=%v reps=%v", err, reps)
	}
	jsonEqual(t, got, `{"intents":[{"summary":"a"}]}`)

	// valid input: no repair, nobody told
	if _, reps, err := PrepareInput(ctx, "add_intent", intentSchema(), json.RawMessage(`{"summary":"a"}`)); err != nil || reps != nil {
		t.Fatalf("valid input: err=%v reps=%v", err, reps)
	}
	if len(seen) != 1 || seen[0] != "run-7|add_intent|intents[0]:wrap_object" {
		t.Fatalf("observed = %v", seen)
	}
}

func TestPrepareInputRepairCanBeDisabled(t *testing.T) {
	observed := false
	withPolicy(t, RepairPolicy{
		Enabled: func() bool { return false },
		Observe: func(context.Context, string, []Repair) { observed = true },
	})
	raw := json.RawMessage(`{"intents":["a"]}`)
	got, reps, err := PrepareInput(context.Background(), "add_intent", intentSchema(), raw)
	if err == nil || reps != nil || string(got) != string(raw) {
		t.Fatalf("disabled repair still changed the call: got=%s reps=%v err=%v", got, reps, err)
	}
	if observed {
		t.Fatal("Observe called with repairs disabled")
	}
	// the wrapper is not removed either
	wrapped := json.RawMessage(`{"input":{"summary":"a"}}`)
	if got, _, err := PrepareInput(context.Background(), "add_intent", intentSchema(), wrapped); err != nil || string(got) != string(wrapped) {
		t.Fatalf("disabled repair unwrapped: %s %v", got, err)
	}
}

func TestPrepareInputErrorCarriesSchemaAndExample(t *testing.T) {
	withPolicy(t, RepairPolicy{})
	_, _, err := PrepareInput(context.Background(), "add_intent", intentSchema(),
		json.RawMessage(`{"intents":[{"title":"probe login","asset_ids":["5"]},{"asset_ids":[1]}],"priority":"high"}`))
	if err == nil {
		t.Fatal("expected a rejection")
	}
	var ie *InputError
	if !errors.As(err, &ie) {
		t.Fatalf("error is %T, want *InputError", err)
	}
	var ve *ValidationError
	if !errors.As(err, &ve) || ve.Path != "intents[0]" {
		t.Fatalf("underlying error = %#v", ie.Err)
	}
	msg := err.Error()
	for _, want := range []string{
		`intents[0]: missing required property "summary"`,                                        // the first problem, unchanged wording
		"Also: intents[0].asset_ids[0]: expected integer; intents[1]: missing required property", // the others
		`Schema for intents[0]: {`, `"required":["summary"]`, // the fragment that applies
		`Corrected example built from your input`,
		`{"asset_ids":[5],"summary":"probe login"}`,              // misnamed key renamed, "5" coerced
		`{"asset_ids":[1],"summary":"<FILL: summary (string)>"}`, // missing value marked
		`"priority":"<FILL: priority (integer)>"`,
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("error lacks %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "what to explore") {
		t.Errorf("schema fragment should drop descriptions:\n%s", msg)
	}
}

func TestPrepareInputErrorForInvalidJSON(t *testing.T) {
	withPolicy(t, RepairPolicy{})
	_, _, err := PrepareInput(context.Background(), "Bash", commandSchema(), json.RawMessage(`{"command":"id"`))
	if err == nil || !strings.Contains(err.Error(), "input is not valid JSON") ||
		!strings.Contains(err.Error(), `Example input (replace every <FILL: …>): {"command":"<FILL: command (string)>"}`) {
		t.Fatalf("err = %v", err)
	}
}

func TestPrepareInputRejectsCopiedPlaceholders(t *testing.T) {
	withPolicy(t, RepairPolicy{})
	_, _, err := PrepareInput(context.Background(), "add_intent", intentSchema(),
		json.RawMessage(`{"intents":[{"summary":"<FILL: summary (string)>"}]}`))
	if err == nil || !strings.Contains(err.Error(), "placeholder") {
		t.Fatalf("placeholder accepted: %v", err)
	}
	// also when the placeholder arrives through a repair
	_, _, err = PrepareInput(context.Background(), "add_intent", intentSchema(),
		json.RawMessage(`{"intents":["<FILL: summary (string)>"]}`))
	if err == nil || !strings.Contains(err.Error(), "placeholder") {
		t.Fatalf("repaired placeholder accepted: %v", err)
	}
}

func TestExampleShrinksToTheFailingFragment(t *testing.T) {
	withPolicy(t, RepairPolicy{})
	long := strings.Repeat("x", 150)
	items := make([]string, 0, 12)
	for i := 0; i < 12; i++ {
		items = append(items, `{"summary":"`+long+`"}`)
	}
	raw := `{"note":"` + strings.Repeat("y", 150) + `","tags":["` + long + `","` + long + `","` + long + `"],"intents":[` +
		strings.Join(items, ",") + `,{"priority":2}]}`
	_, _, err := PrepareInput(context.Background(), "add_intent", intentSchema(), json.RawMessage(raw))
	if err == nil {
		t.Fatal("expected a rejection")
	}
	msg := err.Error()
	if !strings.Contains(msg, `Corrected example for intents[12], built from your input`) ||
		!strings.Contains(msg, `{"priority":2,"summary":"<FILL: summary (string)>"}`) {
		t.Fatalf("expected a fragment example:\n%s", msg)
	}
}

func TestExampleMarksLongStrings(t *testing.T) {
	long := strings.Repeat("z", 400)
	ex := marshalHelp(exampleFor(commandSchema(), map[string]any{"command": long, "timeout": "x"}, "", 0))
	if !strings.Contains(ex, `"command":"<FILL: same command text you sent (400 chars)>"`) ||
		!strings.Contains(ex, `"timeout":"<FILL: timeout (integer)>"`) {
		t.Fatalf("example = %s", ex)
	}
}

func TestValidationErrorsAreOrderedAndComplete(t *testing.T) {
	var v any
	_ = json.Unmarshal([]byte(`{"priority":"a","asset_ids":"b","verbose":"c"}`), &v)
	errs := validationErrors(intentSchema(), v, 5)
	var got []string
	for _, e := range errs {
		got = append(got, e.Error())
	}
	want := []string{"asset_ids: expected array", "priority: expected integer", "verbose: expected boolean"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("errors = %v, want %v", got, want)
	}
	// ValidateInput reports the first one, deterministically
	for i := 0; i < 20; i++ {
		if err := ValidateInput(intentSchema(), json.RawMessage(`{"priority":"a","asset_ids":"b","verbose":"c"}`)); err == nil || err.Error() != want[0] {
			t.Fatalf("ValidateInput = %v", err)
		}
	}
}

func TestValidateInputHonoursGoRequiredLists(t *testing.T) {
	if err := ValidateInput(commandSchema(), json.RawMessage(`{"timeout":3}`)); err == nil ||
		err.Error() != `input: missing required property "command"` {
		t.Fatalf("[]string required list ignored: %v", err)
	}
}

func TestExecuteExtraToolRepairsParams(t *testing.T) {
	withPolicy(t, RepairPolicy{})
	reg := NewRegistry(echoTool())
	exec := NewExecuteExtraTool(reg, nil)
	r, _ := exec.Call(context.Background(), json.RawMessage(`{"tool_name":"echo","params":"hi"}`), nil)
	if r.IsError || r.Content[0].Text != "echo:hi" {
		t.Fatalf("got %+v", r)
	}
	if len(r.Content) != 2 || !strings.Contains(r.Content[1].Text, "auto-corrected") {
		t.Fatalf("repair note missing: %+v", r.Content)
	}
	r, _ = exec.Call(context.Background(), json.RawMessage(`{"tool_name":"echo","params":{"text":"hi"}}`), nil)
	if !r.IsError || !strings.Contains(r.Content[0].Text, "invalid params for echo") ||
		!strings.Contains(r.Content[0].Text, `Corrected example built from your input: {"msg":"hi"}`) {
		t.Fatalf("got %+v", r)
	}
}

func TestRepairNote(t *testing.T) {
	note := RepairNote([]Repair{
		{Path: "input", Kind: RepairUnwrap, Key: "arguments"},
		{Path: "intents[0]", Kind: RepairWrapObject, From: "string", To: "object", Key: "summary"},
		{Path: "priority", Kind: RepairToInteger, From: "string", To: "integer"},
		{Path: "a", Kind: RepairDropNull, From: "null"},
		{Path: "b", Kind: RepairToBoolean, From: "string", To: "boolean"},
		{Path: "c", Kind: RepairToBoolean, From: "string", To: "boolean"},
	})
	for _, want := range []string{`removed the "arguments" wrapper`, `intents[0]: string → {"summary": …}`,
		"priority: string → integer", "a: null dropped", "+2 more"} {
		if !strings.Contains(note, want) {
			t.Errorf("note lacks %q: %s", want, note)
		}
	}
}
