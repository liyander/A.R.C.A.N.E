package tool

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"
)

// Tool-call repair: weak models often send an argument in a shape that is
// clearly meant but not what the schema says — a bare string where a list of
// objects belongs, a JSON document inside a string, "5" for 5, or the whole
// input wrapped in {"arguments": …}. Rejecting those costs a round trip and,
// for a weak model, often a derailed run. PrepareInput is the single gate every
// schema-checked call passes (the harness loop and ExecuteExtraTool): it applies
// only coercions with exactly one sensible reading, and only when the input
// would otherwise fail validation (the wrapper unwrap is the one exception: a
// lone undeclared wrapper key is ignored by every tool, so the call would run
// with no arguments at all). Anything else is rejected as before, with the
// relevant schema fragment and an example corrected from the model's own input.

// Repair is one coercion applied to a tool call's input.
type Repair struct {
	Path string `json:"path"`           // where, e.g. "input", "intents", "intents[0]"
	Kind string `json:"kind"`           // what — see the repair* constants
	From string `json:"from,omitempty"` // JSON type that was sent
	To   string `json:"to,omitempty"`   // JSON type it became
	Key  string `json:"key,omitempty"`  // wrapper key removed / property filled
}

// Repair kinds.
const (
	RepairUnwrap        = "unwrap"         // {"arguments": {...}} → {...}
	RepairParseJSON     = "parse_json"     // "{\"a\":1}" → {"a":1}, "[1,2]" → [1,2]
	RepairWrapObject    = "wrap_object"    // "text" → {"<sole required string prop>": "text"}
	RepairWrapArray     = "wrap_array"     // x → [x]
	RepairSplitIntegers = "split_integers" // "12, 13" → [12, 13] (integer lists only)
	RepairToInteger     = "to_integer"     // "5" → 5
	RepairToNumber      = "to_number"      // "2.5" → 2.5
	RepairToBoolean     = "to_boolean"     // "true" → true
	RepairToString      = "to_string"      // 5 → "5"
	RepairDropNull      = "drop_null"      // {"limit": null} → {} (optional property only)
	RepairNullToObject  = "null_to_object" // null → {} (whole input only)
)

// RepairPolicy configures the process-wide repair layer. The zero value (and no
// policy at all) means: repairs on, nobody told.
type RepairPolicy struct {
	// Enabled reports whether coercions are applied; nil means enabled. The
	// enriched error message is given either way.
	Enabled func() bool
	// Observe, when set, is called once per repaired call with the run's
	// context, after the repaired input passed validation.
	Observe func(ctx context.Context, tool string, repairs []Repair)
}

var repairPolicy atomic.Pointer[RepairPolicy]

// SetRepairPolicy installs the process-wide repair policy.
func SetRepairPolicy(p RepairPolicy) { repairPolicy.Store(&p) }

func repairsEnabled(p *RepairPolicy) bool {
	return p == nil || p.Enabled == nil || p.Enabled()
}

// InputError is PrepareInput's rejection: the validation failure plus help for
// the model (the other problems found, the schema fragment that applies and an
// example corrected from its own input).
type InputError struct {
	Err  error
	Help string
}

func (e *InputError) Error() string {
	if e.Help == "" {
		return e.Err.Error()
	}
	return e.Err.Error() + "\n" + e.Help
}

func (e *InputError) Unwrap() error { return e.Err }

// PrepareInput repairs (unless the policy disables it) and validates a tool
// call's raw input against schema. It returns the input the tool should
// receive and the repairs applied; a non-nil error means the call must not run.
func PrepareInput(ctx context.Context, toolName string, schema map[string]any, raw json.RawMessage) (json.RawMessage, []Repair, error) {
	if schema == nil {
		return raw, nil, nil
	}
	p := repairPolicy.Load()
	enabled := repairsEnabled(p)
	verr := ValidateInput(schema, raw)
	// Valid input is only ever touched to remove a lone wrapper key, and that
	// key must come first; the prefix check keeps the common path to one parse.
	if enabled && (verr != nil || startsWithWrapperKey(raw)) {
		if fixed, reps := RepairInput(schema, raw); len(reps) > 0 {
			if err := checkPlaceholders(fixed); err != nil {
				return raw, nil, err
			}
			if p != nil && p.Observe != nil {
				p.Observe(ctx, toolName, reps)
			}
			return fixed, reps, nil
		}
	}
	if verr != nil {
		return raw, nil, &InputError{Err: verr, Help: inputHelp(schema, raw, enabled)}
	}
	if err := checkPlaceholders(raw); err != nil {
		return raw, nil, err
	}
	return raw, nil, nil
}

// startsWithWrapperKey reports whether raw is an object whose first key is one
// of the wrapper names.
func startsWithWrapperKey(raw json.RawMessage) bool {
	t := bytes.TrimLeft(raw, " \t\r\n")
	if len(t) == 0 || t[0] != '{' {
		return false
	}
	t = bytes.TrimLeft(t[1:], " \t\r\n")
	if len(t) == 0 || t[0] != '"' {
		return false
	}
	end := bytes.IndexByte(t[1:], '"')
	if end < 0 {
		return false
	}
	return wrapperKeys[strings.ToLower(string(t[1:1+end]))]
}

// RepairInput applies the safe coercions to raw. It returns the repaired input
// and the repairs made only when the result passes validation; otherwise raw is
// returned unchanged with no repairs. Input that is already valid is never
// changed, except for unwrapping a lone undeclared wrapper key.
func RepairInput(schema map[string]any, raw json.RawMessage) (json.RawMessage, []Repair) {
	if schema == nil {
		return raw, nil
	}
	v, reps, ok := repairTree(schema, raw)
	if !ok || len(reps) == 0 {
		return raw, nil
	}
	out, err := marshalCompact(v)
	if err != nil {
		return raw, nil
	}
	return out, reps
}

// repairTree returns the best-effort repaired value, the repairs made and
// whether the result validates. v is nil when raw is not JSON at all.
func repairTree(schema map[string]any, raw json.RawMessage) (any, []Repair, bool) {
	v, err := decodeKeepNumbers(raw)
	if err != nil {
		return nil, nil, false
	}
	r := &repairer{}
	if schemaType(schema) == "object" {
		switch x := v.(type) {
		case nil:
			r.add("", RepairNullToObject, "null", "object", "")
			v = map[string]any{}
		case string:
			if obj, ok := parseJSONObject(x); ok {
				r.add("", RepairParseJSON, "string", "object", "")
				v = obj
			}
		}
	}
	if inner, key, ok := unwrapCandidate(schema, v); ok {
		r.add("", RepairUnwrap, "", "", key)
		v = inner
	}
	if treeValid(schema, v) {
		return v, r.reps, true
	}
	v = r.coerce(schema, v, "", 0)
	return v, r.reps, treeValid(schema, v)
}

type repairer struct{ reps []Repair }

func (r *repairer) add(path, kind, from, to, key string) {
	r.reps = append(r.reps, Repair{Path: at(path), Kind: kind, From: from, To: to, Key: key})
}

// coerce walks v alongside schema and rewrites only values whose JSON type
// does not match what the schema asks for. Values that already match are left
// exactly as they are.
func (r *repairer) coerce(schema map[string]any, v any, path string, depth int) any {
	if schema == nil || depth > 32 {
		return v
	}
	typ := schemaType(schema)
	switch typ {
	case "object", "":
		switch x := v.(type) {
		case map[string]any:
			props, _ := schema["properties"].(map[string]any)
			required := stringSet(toStrings(schema["required"]))
			for _, key := range sortedKeys(x) {
				ps, ok := props[key].(map[string]any)
				if !ok {
					continue
				}
				val := x[key]
				if val == nil {
					if schemaType(ps) != "" && !required[key] {
						delete(x, key)
						r.add(join(path, key), RepairDropNull, "null", "", "")
					}
					continue
				}
				x[key] = r.coerce(ps, val, join(path, key), depth+1)
			}
			return x
		case string:
			if typ == "" {
				return v
			}
			if obj, ok := parseJSONObject(x); ok {
				r.add(path, RepairParseJSON, "string", "object", "")
				return r.coerce(schema, obj, path, depth+1)
			}
			if prop, ok := soleRequiredStringProp(schema); ok && !looksLikeJSON(x) {
				r.add(path, RepairWrapObject, "string", "object", prop)
				return map[string]any{prop: x}
			}
		}
	case "array":
		items, _ := schema["items"].(map[string]any)
		switch x := v.(type) {
		case []any:
			for i := range x {
				if x[i] != nil {
					x[i] = r.coerce(items, x[i], fmt.Sprintf("%s[%d]", path, i), depth+1)
				}
			}
			return x
		case string:
			if arr, ok := parseJSONArray(x); ok {
				r.add(path, RepairParseJSON, "string", "array", "")
				return r.coerce(schema, arr, path, depth+1)
			}
			if looksLikeJSON(x) {
				return v // a broken JSON document: guessing would be wrong
			}
			// "12, 13" for a list of ids has no other reading.
			if schemaType(items) == "integer" {
				if nums, ok := splitIntegers(x); ok && len(nums) > 1 {
					r.add(path, RepairSplitIntegers, "string", "array", "")
					return nums
				}
			}
			r.add(path, RepairWrapArray, "string", "array", "")
			return r.coerce(schema, []any{x}, path, depth+1)
		case json.Number, bool:
			r.add(path, RepairWrapArray, jsonType(x), "array", "")
			return r.coerce(schema, []any{x}, path, depth+1)
		case map[string]any:
			// One object where a list of objects belongs.
			if schemaType(items) == "object" {
				r.add(path, RepairWrapArray, "object", "array", "")
				return r.coerce(schema, []any{x}, path, depth+1)
			}
		}
	case "integer":
		if s, ok := v.(string); ok {
			if n, ok := parseIntegerString(s); ok {
				r.add(path, RepairToInteger, "string", "integer", "")
				return n
			}
		}
	case "number":
		if s, ok := v.(string); ok {
			if n, ok := parseNumberString(s); ok {
				r.add(path, RepairToNumber, "string", "number", "")
				return n
			}
		}
	case "boolean":
		if s, ok := v.(string); ok {
			switch strings.ToLower(strings.TrimSpace(s)) {
			case "true":
				r.add(path, RepairToBoolean, "string", "boolean", "")
				return true
			case "false":
				r.add(path, RepairToBoolean, "string", "boolean", "")
				return false
			}
		}
	case "string":
		switch x := v.(type) {
		case json.Number:
			r.add(path, RepairToString, "number", "string", "")
			return x.String()
		case bool:
			r.add(path, RepairToString, "boolean", "string", "")
			return strconv.FormatBool(x)
		}
	}
	return v
}

// wrapperKeys are the names models use when they nest the real arguments.
var wrapperKeys = map[string]bool{"input": true, "arguments": true, "args": true, "parameters": true, "params": true}

// unwrapCandidate reports whether v is {"<wrapper>": {...}} where the wrapper
// key is not a declared property and the inner object uses at least one
// declared property — the only reading is that the inner object is the input.
func unwrapCandidate(schema map[string]any, v any) (map[string]any, string, bool) {
	m, ok := v.(map[string]any)
	if !ok || len(m) != 1 {
		return nil, "", false
	}
	props, _ := schema["properties"].(map[string]any)
	if len(props) == 0 {
		return nil, "", false
	}
	for key, val := range m {
		if !wrapperKeys[strings.ToLower(key)] {
			return nil, "", false
		}
		if _, declared := props[key]; declared {
			return nil, "", false
		}
		var inner map[string]any
		switch x := val.(type) {
		case map[string]any:
			inner = x
		case string:
			inner, _ = parseJSONObject(x)
		}
		for ik := range inner {
			if _, declared := props[ik]; declared {
				return inner, key, true
			}
		}
	}
	return nil, "", false
}

func soleRequiredStringProp(schema map[string]any) (string, bool) {
	req := toStrings(schema["required"])
	if len(req) != 1 {
		return "", false
	}
	props, _ := schema["properties"].(map[string]any)
	ps, _ := props[req[0]].(map[string]any)
	if schemaType(ps) != "string" {
		return "", false
	}
	return req[0], true
}

var (
	integerString = regexp.MustCompile(`^[+-]?\d+(\.0+)?$`)
	numberString  = regexp.MustCompile(`^[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$`)
)

func parseIntegerString(s string) (json.Number, bool) {
	s = strings.TrimSpace(s)
	if !integerString.MatchString(s) {
		return "", false
	}
	if i := strings.IndexByte(s, '.'); i >= 0 {
		s = s[:i]
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		return "", false
	}
	return json.Number(strconv.FormatInt(n, 10)), true
}

// splitIntegers reads "12, 13" or "12 13" as a list of integers; every part
// must be an integer.
func splitIntegers(s string) ([]any, bool) {
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || unicode.IsSpace(r) })
	if len(parts) == 0 {
		return nil, false
	}
	out := make([]any, 0, len(parts))
	for _, p := range parts {
		n, ok := parseIntegerString(p)
		if !ok {
			return nil, false
		}
		out = append(out, n)
	}
	return out, true
}

func parseNumberString(s string) (json.Number, bool) {
	s = strings.TrimSpace(s)
	if !numberString.MatchString(s) {
		return "", false
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || math.IsInf(f, 0) || math.IsNaN(f) {
		return "", false
	}
	return json.Number(strconv.FormatFloat(f, 'g', -1, 64)), true
}

func parseJSONObject(s string) (map[string]any, bool) {
	t := strings.TrimSpace(s)
	if !strings.HasPrefix(t, "{") {
		return nil, false
	}
	v, err := decodeKeepNumbers(json.RawMessage(t))
	m, ok := v.(map[string]any)
	return m, err == nil && ok
}

func parseJSONArray(s string) ([]any, bool) {
	t := strings.TrimSpace(s)
	if !strings.HasPrefix(t, "[") {
		return nil, false
	}
	v, err := decodeKeepNumbers(json.RawMessage(t))
	a, ok := v.([]any)
	return a, err == nil && ok
}

func looksLikeJSON(s string) bool {
	t := strings.TrimSpace(s)
	return strings.HasPrefix(t, "{") || strings.HasPrefix(t, "[")
}

// decodeKeepNumbers decodes JSON keeping numbers as json.Number, so a repaired
// input re-encodes every number the model sent exactly (no float rounding of
// large ids). Empty input is the empty object, as in ValidateInput.
func decodeKeepNumbers(raw json.RawMessage) (any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return map[string]any{}, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if dec.More() {
		return nil, errors.New("trailing data after JSON value")
	}
	return v, nil
}

func marshalCompact(v any) (json.RawMessage, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return json.RawMessage(bytes.TrimRight(buf.Bytes(), "\n")), nil
}

func treeValid(schema map[string]any, v any) bool {
	b, err := marshalCompact(v)
	return err == nil && ValidateInput(schema, b) == nil
}

func schemaType(schema map[string]any) string {
	t, _ := schema["type"].(string)
	return t
}

func stringSet(ss []string) map[string]bool {
	m := make(map[string]bool, len(ss))
	for _, s := range ss {
		m[s] = true
	}
	return m
}

func jsonType(v any) string {
	switch v.(type) {
	case nil:
		return "null"
	case string:
		return "string"
	case json.Number, float64:
		return "number"
	case bool:
		return "boolean"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "value"
}

// RepairNote is the one line appended to a repaired call's result, so the
// model sees which shape worked and can send it directly next time.
func RepairNote(reps []Repair) string {
	parts := make([]string, 0, len(reps))
	for i, rp := range reps {
		if i == 4 {
			parts = append(parts, fmt.Sprintf("+%d more", len(reps)-i))
			break
		}
		parts = append(parts, rp.String())
	}
	return "[harness: your tool input was auto-corrected (" + strings.Join(parts, "; ") +
		"). Send arguments in the schema's shape next time.]"
}

func (rp Repair) String() string {
	switch rp.Kind {
	case RepairUnwrap:
		return fmt.Sprintf("removed the %q wrapper", rp.Key)
	case RepairWrapObject:
		return fmt.Sprintf("%s: string → {%q: …}", rp.Path, rp.Key)
	case RepairDropNull:
		return fmt.Sprintf("%s: null dropped", rp.Path)
	case RepairParseJSON:
		return fmt.Sprintf("%s: JSON string → %s", rp.Path, rp.To)
	}
	return fmt.Sprintf("%s: %s → %s", rp.Path, rp.From, rp.To)
}

// ── placeholders ─────────────────────────────────────────────────────────────

const placeholderPrefix = "<FILL:"

// checkPlaceholders refuses input that still carries a placeholder copied
// from a corrected example: running the tool with it would store the
// placeholder as data.
func checkPlaceholders(raw json.RawMessage) error {
	if !bytes.Contains(raw, []byte(placeholderPrefix)) {
		return nil
	}
	v, err := decodeKeepNumbers(raw)
	if err != nil {
		return nil
	}
	if p := findPlaceholder(v, 0); p != "" {
		return fmt.Errorf("input still contains the placeholder %q from the corrected example; replace every <FILL: …> with a real value", p)
	}
	return nil
}

func findPlaceholder(v any, depth int) string {
	if depth > 32 {
		return ""
	}
	switch x := v.(type) {
	case string:
		if strings.HasPrefix(strings.TrimSpace(x), placeholderPrefix) {
			return x
		}
	case []any:
		for _, e := range x {
			if p := findPlaceholder(e, depth+1); p != "" {
				return p
			}
		}
	case map[string]any:
		for _, k := range sortedKeys(x) {
			if p := findPlaceholder(x[k], depth+1); p != "" {
				return p
			}
		}
	}
	return ""
}

// ── help for a rejected call ─────────────────────────────────────────────────

const (
	helpSchemaMax  = 700
	helpExampleMax = 1200
	helpLongString = 160
)

// inputHelp explains a rejected input: the other problems found, the schema
// fragment for the first one, and an example built from the model's own values
// (after any safe repairs) with placeholders for what is missing.
func inputHelp(schema map[string]any, raw json.RawMessage, repairs bool) string {
	var b strings.Builder
	orig, err := decodeKeepNumbers(raw)
	if err != nil {
		fmt.Fprintf(&b, "Expected schema: %s", schemaSnippet(schema))
		if ex := marshalHelp(exampleFor(schema, nil, "", 0)); ex != "" && len(ex) <= helpExampleMax {
			fmt.Fprintf(&b, "\nExample input (replace every <FILL: …>): %s", ex)
		}
		return b.String()
	}
	plain, _ := marshalCompact(orig)
	var asSent any
	_ = json.Unmarshal(plain, &asSent)
	errs := validationErrors(schema, asSent, 3)
	if len(errs) == 0 {
		return ""
	}
	if len(errs) > 1 {
		more := make([]string, 0, len(errs)-1)
		for _, e := range errs[1:] {
			more = append(more, e.Error())
		}
		fmt.Fprintf(&b, "Also: %s\n", strings.Join(more, "; "))
	}
	first := errs[0]
	fmt.Fprintf(&b, "Schema for %s: %s", at(first.Path), schemaSnippet(first.Schema))

	base := orig
	if repairs {
		if fixed, _, _ := repairTree(schema, raw); fixed != nil {
			base = fixed
		}
	}
	label := "Corrected example built from your input"
	ex := marshalHelp(exampleFor(schema, base, "", 0))
	if len(ex) > helpExampleMax && first.Path != "" {
		if sub, ok := valueAt(base, first.Path); ok {
			label = "Corrected example for " + at(first.Path) + ", built from your input"
			ex = marshalHelp(exampleFor(first.Schema, sub, lastSegment(first.Path), 0))
		}
	}
	if ex != "" && len(ex) <= helpExampleMax {
		fmt.Fprintf(&b, "\n%s", label)
		if strings.Contains(ex, placeholderPrefix) {
			b.WriteString(" (replace every <FILL: …> with a real value)")
		}
		fmt.Fprintf(&b, ": %s", ex)
	}
	return b.String()
}

func marshalHelp(v any) string {
	b, err := marshalCompact(v)
	if err != nil {
		return ""
	}
	return string(b)
}

// schemaSnippet renders a schema without descriptions, shrinking depth until it
// fits the help budget.
func schemaSnippet(schema map[string]any) string {
	var s string
	for depth := 4; depth >= 1; depth-- {
		s = marshalHelp(compactSchema(schema, depth))
		if len(s) <= helpSchemaMax {
			return s
		}
	}
	return truncateRunes(s, helpSchemaMax) + "…"
}

// truncateRunes cuts s to at most n bytes without splitting a UTF-8 sequence.
func truncateRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func compactSchema(schema map[string]any, depth int) map[string]any {
	out := map[string]any{}
	if t, ok := schema["type"]; ok {
		out["type"] = t
	}
	if e, ok := schema["enum"]; ok {
		out["enum"] = e
	}
	if depth <= 0 {
		return out
	}
	if req := toStrings(schema["required"]); len(req) > 0 {
		out["required"] = req
	}
	if props, ok := schema["properties"].(map[string]any); ok && len(props) > 0 {
		cp := make(map[string]any, len(props))
		for k, p := range props {
			if ps, ok := p.(map[string]any); ok {
				cp[k] = compactSchema(ps, depth-1)
			}
		}
		out["properties"] = cp
	}
	if items, ok := schema["items"].(map[string]any); ok {
		out["items"] = compactSchema(items, depth-1)
	}
	return out
}

// exampleFor builds a value for schema from v, reusing whatever the model sent
// that fits and putting a <FILL: …> placeholder where a required value is
// missing or unusable. It is lenient by design: it is shown, never executed.
func exampleFor(schema map[string]any, v any, name string, depth int) any {
	if depth > 8 {
		return v
	}
	switch schemaType(schema) {
	case "object":
		props, _ := schema["properties"].(map[string]any)
		req := toStrings(schema["required"])
		in := map[string]any{}
		switch x := v.(type) {
		case map[string]any:
			for k, val := range x {
				in[k] = val
			}
		case string:
			// A bare string most likely belongs in the first required string field.
			for _, k := range req {
				if ps, _ := props[k].(map[string]any); schemaType(ps) == "string" {
					in[k] = x
					break
				}
			}
		}
		// One misnamed key and one missing required property: the key was meant.
		var missing, undeclared []string
		for _, k := range req {
			if _, ok := in[k]; !ok {
				missing = append(missing, k)
			}
		}
		for k := range in {
			if _, ok := props[k]; !ok {
				undeclared = append(undeclared, k)
			}
		}
		if len(props) > 0 && len(missing) == 1 && len(undeclared) == 1 {
			in[missing[0]] = in[undeclared[0]]
			delete(in, undeclared[0])
		}
		out := map[string]any{}
		for k, val := range in {
			ps, ok := props[k].(map[string]any)
			if !ok {
				if len(props) == 0 {
					out[k] = val // free-form object: keep what was sent
				}
				continue
			}
			if val == nil {
				continue
			}
			out[k] = exampleFor(ps, val, k, depth+1)
		}
		for _, k := range req {
			if _, ok := out[k]; !ok {
				ps, _ := props[k].(map[string]any)
				out[k] = exampleFor(ps, nil, k, depth+1)
			}
		}
		return out
	case "array":
		items, _ := schema["items"].(map[string]any)
		var arr []any
		switch x := v.(type) {
		case []any:
			arr = x
		case nil:
			return []any{exampleFor(items, nil, name, depth+1)}
		default:
			arr = []any{x}
		}
		out := make([]any, 0, len(arr))
		for _, el := range arr {
			out = append(out, exampleFor(items, el, name, depth+1))
		}
		return out
	case "string":
		switch x := v.(type) {
		case string:
			if len(x) > helpLongString {
				return fmt.Sprintf("%s same %s text you sent (%d chars)>", placeholderPrefix, orValue(name), len(x))
			}
			return x
		case json.Number:
			return x.String()
		case bool:
			return strconv.FormatBool(x)
		}
	case "integer":
		switch x := v.(type) {
		case json.Number:
			if _, err := strconv.ParseInt(x.String(), 10, 64); err == nil {
				return x
			}
		case string:
			if n, ok := parseIntegerString(x); ok {
				return n
			}
		}
	case "number":
		switch x := v.(type) {
		case json.Number:
			return x
		case string:
			if n, ok := parseNumberString(x); ok {
				return n
			}
		}
	case "boolean":
		switch x := v.(type) {
		case bool:
			return x
		case string:
			switch strings.ToLower(strings.TrimSpace(x)) {
			case "true":
				return true
			case "false":
				return false
			}
		}
	default:
		if v != nil {
			return v
		}
	}
	return placeholder(name, schema)
}

func placeholder(name string, schema map[string]any) string {
	typ := schemaType(schema)
	if typ == "" {
		typ = "value"
	}
	if enum, ok := schema["enum"].([]any); ok && len(enum) > 0 {
		opts := make([]string, 0, len(enum))
		for _, e := range enum {
			opts = append(opts, fmt.Sprint(e))
		}
		return fmt.Sprintf("%s %s, one of %s>", placeholderPrefix, orValue(name), strings.Join(opts, "|"))
	}
	if enum, ok := schema["enum"].([]string); ok && len(enum) > 0 {
		return fmt.Sprintf("%s %s, one of %s>", placeholderPrefix, orValue(name), strings.Join(enum, "|"))
	}
	return fmt.Sprintf("%s %s (%s)>", placeholderPrefix, orValue(name), typ)
}

func orValue(name string) string {
	if name == "" {
		return "value"
	}
	return name
}

// valueAt follows a validation path ("intents[0].summary") into v.
func valueAt(v any, path string) (any, bool) {
	cur := v
	for _, seg := range strings.Split(path, ".") {
		key := seg
		var idx []int
		if i := strings.IndexByte(seg, '['); i >= 0 {
			key = seg[:i]
			for _, part := range strings.Split(seg[i:], "[")[1:] {
				n, err := strconv.Atoi(strings.TrimSuffix(part, "]"))
				if err != nil {
					return nil, false
				}
				idx = append(idx, n)
			}
		}
		if key != "" {
			m, ok := cur.(map[string]any)
			if !ok {
				return nil, false
			}
			if cur, ok = m[key]; !ok {
				return nil, false
			}
		}
		for _, n := range idx {
			arr, ok := cur.([]any)
			if !ok || n < 0 || n >= len(arr) {
				return nil, false
			}
			cur = arr[n]
		}
	}
	return cur, true
}

func lastSegment(path string) string {
	seg := path
	if i := strings.LastIndexByte(seg, '.'); i >= 0 {
		seg = seg[i+1:]
	}
	if i := strings.IndexByte(seg, '['); i >= 0 {
		seg = seg[:i]
	}
	return seg
}
