package tool

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// ValidateInput checks a raw JSON input against a minimal subset of JSON Schema
// sufficient for tool inputs: object type, required properties, and per-property
// primitive type checks (string/number/integer/boolean/array/object). It never
// panics; a non-nil error means the input is invalid (FR-04.5, NFR-07). An input
// that parses but does not match fails with a *ValidationError.
func ValidateInput(schema map[string]any, raw json.RawMessage) error {
	if schema == nil {
		return nil
	}
	var v any
	if len(raw) == 0 {
		v = map[string]any{}
	} else if err := json.Unmarshal(raw, &v); err != nil {
		return fmt.Errorf("input is not valid JSON: %w", err)
	}
	if errs := validationErrors(schema, v, 1); len(errs) > 0 {
		return errs[0]
	}
	return nil
}

// ValidationError is one way a parsed input fails its schema. Path locates the
// offending value ("" is the whole input, otherwise e.g. "intents[0].summary")
// and Schema is the sub-schema the value was checked against, so a caller can
// show the model exactly the part it got wrong.
type ValidationError struct {
	Path   string
	Schema map[string]any
	msg    string
}

func (e *ValidationError) Error() string { return e.msg }

// validationErrors returns up to max problems with v, in a stable order:
// required properties in schema order, then present properties by name, then
// array elements by index.
func validationErrors(schema map[string]any, v any, max int) []*ValidationError {
	c := &errCollector{max: max}
	validateValue(schema, v, "", c)
	return c.errs
}

type errCollector struct {
	max  int
	errs []*ValidationError
}

func (c *errCollector) full() bool { return len(c.errs) >= c.max }

func (c *errCollector) add(path string, schema map[string]any, format string, args ...any) {
	if !c.full() {
		c.errs = append(c.errs, &ValidationError{Path: path, Schema: schema, msg: fmt.Sprintf(format, args...)})
	}
}

func validateValue(schema map[string]any, v any, path string, c *errCollector) {
	if c.full() {
		return
	}
	typ, _ := schema["type"].(string)
	switch typ {
	case "object", "":
		m, ok := v.(map[string]any)
		if !ok {
			if typ == "" {
				return
			}
			c.add(path, schema, "%s: expected object", at(path))
			return
		}
		missing := false
		for _, req := range toStrings(schema["required"]) {
			if _, present := m[req]; !present {
				c.add(path, schema, "%s: missing required property %q", at(path), req)
				missing = true
			}
		}
		if missing && c.full() {
			return
		}
		props, _ := schema["properties"].(map[string]any)
		for _, key := range sortedKeys(m) {
			ps, ok := props[key].(map[string]any)
			if !ok {
				continue // unknown property — tolerate
			}
			validateValue(ps, m[key], join(path, key), c)
			if c.full() {
				return
			}
		}
	case "string":
		if _, ok := v.(string); !ok {
			c.add(path, schema, "%s: expected string", at(path))
		}
	case "integer":
		if f, ok := v.(float64); !ok || f != float64(int64(f)) {
			c.add(path, schema, "%s: expected integer", at(path))
		}
	case "number":
		if _, ok := v.(float64); !ok {
			c.add(path, schema, "%s: expected number", at(path))
		}
	case "boolean":
		if _, ok := v.(bool); !ok {
			c.add(path, schema, "%s: expected boolean", at(path))
		}
	case "array":
		arr, ok := v.([]any)
		if !ok {
			c.add(path, schema, "%s: expected array", at(path))
			return
		}
		if items, ok := schema["items"].(map[string]any); ok {
			for i, el := range arr {
				validateValue(items, el, fmt.Sprintf("%s[%d]", path, i), c)
				if c.full() {
					return
				}
			}
		}
	}
}

// toStrings reads a schema's "required" list. Schemas decoded from JSON carry
// []any; schemas built in Go code often carry []string.
func toStrings(v any) []string {
	switch arr := v.(type) {
	case []string:
		return arr
	case []any:
		out := make([]string, 0, len(arr))
		for _, e := range arr {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

func sortedKeys(m map[string]any) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func join(path, key string) string {
	if path == "" {
		return key
	}
	return path + "." + key
}

func at(path string) string {
	if path == "" {
		return "input"
	}
	return strings.TrimPrefix(path, ".")
}
