package server

import (
	"context"
	"encoding/json"

	"github.com/liyander/A.R.C.A.N.E/agent"
	"github.com/liyander/A.R.C.A.N.E/db"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// Tool-call repair (norma/tool.PrepareInput) runs for every schema-checked
// tool call of every agent. The server decides whether it is on (the harness
// setting tool_repair) and keeps the record: one harness_events row of kind
// tool_repair per repaired call, attributed to the run's task and intent.

const harnessEventToolRepair = "tool_repair"

// maxRepairsInDetail bounds the detail JSON of one tool_repair event.
const maxRepairsInDetail = 8

func installToolRepairPolicy(pg *db.DB) {
	actool.SetRepairPolicy(actool.RepairPolicy{
		Enabled: func() bool { return harnessConfig(pg).ToolRepair },
		Observe: func(ctx context.Context, tool string, reps []actool.Repair) {
			if pg == nil || len(reps) == 0 {
				return
			}
			ri := agent.RunInfoFrom(ctx)
			pg.AddHarnessEvent(ri.TaskID, ri.IntentID, harnessEventToolRepair, tool, repairDetail(reps))
		},
	})
}

// repairDetail is the short JSON stored with a tool_repair event:
// {"repairs":[{"path":"intents[0]","kind":"wrap_object","from":"string","to":"object","key":"summary"}],"more":2}
func repairDetail(reps []actool.Repair) string {
	shown := reps
	if len(shown) > maxRepairsInDetail {
		shown = shown[:maxRepairsInDetail]
	}
	d := map[string]any{"repairs": shown}
	if n := len(reps) - len(shown); n > 0 {
		d["more"] = n
	}
	b, _ := json.Marshal(d)
	return string(b)
}

// mergeSchemaStructure returns the stored (operator-editable) schema with the
// structure it lacks filled in from the code schema: an item schema's
// properties, an object's required list, a missing items schema. Stored
// descriptions and defaults are kept and nothing is removed or retyped, so an
// edit made in the UI survives. Rows seeded before an item schema gained its
// fields would otherwise hide those fields from the model, and the repair
// layer could not tell which property a bare string belongs in.
// The result never shares maps with code.
func mergeSchemaStructure(stored, code map[string]any) map[string]any {
	if len(stored) == 0 || len(code) == 0 {
		return stored
	}
	out := deepCopySchema(stored)
	mergeStructureInto(out, code, 0)
	return out
}

func mergeStructureInto(dst, code map[string]any, depth int) {
	if depth > 16 {
		return
	}
	dt, _ := dst["type"].(string)
	ct, _ := code["type"].(string)
	if dt != "" && ct != "" && dt != ct {
		return // retyped by the operator: leave it alone
	}
	if cp, ok := code["properties"].(map[string]any); ok && len(cp) > 0 {
		dp, ok := dst["properties"].(map[string]any)
		if !ok || len(dp) == 0 {
			dst["properties"] = deepCopySchema(cp)
		} else {
			for k, v := range dp {
				ds, ok1 := v.(map[string]any)
				cs, ok2 := cp[k].(map[string]any)
				if ok1 && ok2 {
					mergeStructureInto(ds, cs, depth+1)
				}
			}
		}
	}
	if _, has := dst["required"]; !has {
		props, _ := dst["properties"].(map[string]any)
		var req []any
		for _, r := range schemaRequired(code) {
			if _, ok := props[r]; ok {
				req = append(req, r)
			}
		}
		if len(req) > 0 {
			dst["required"] = req
		}
	}
	if ci, ok := code["items"].(map[string]any); ok {
		if di, ok := dst["items"].(map[string]any); ok {
			mergeStructureInto(di, ci, depth+1)
		} else if _, has := dst["items"]; !has {
			dst["items"] = deepCopySchema(ci)
		}
	}
}

func schemaRequired(s map[string]any) []string {
	switch r := s["required"].(type) {
	case []string:
		return r
	case []any:
		out := make([]string, 0, len(r))
		for _, v := range r {
			if str, ok := v.(string); ok {
				out = append(out, str)
			}
		}
		return out
	}
	return nil
}

// deepCopySchema copies a JSON-shaped schema; []string lists become []any,
// the shape a schema decoded from the tools table has.
func deepCopySchema(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = deepCopyValue(v)
	}
	return out
}

func deepCopyValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		return deepCopySchema(x)
	case []any:
		cp := make([]any, len(x))
		for i, e := range x {
			cp[i] = deepCopyValue(e)
		}
		return cp
	case []string:
		cp := make([]any, len(x))
		for i, e := range x {
			cp[i] = e
		}
		return cp
	}
	return v
}
