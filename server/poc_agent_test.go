package server

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// The PoC writer is wired in: its job kind maps to the agent, and the agent
// holds the tools it needs to write, run and close the job.
func TestPoCAgentBindings(t *testing.T) {
	if jobAgents["poc"] != pocAgentKey {
		t.Fatalf("jobAgents[poc] = %q, want %q", jobAgents["poc"], pocAgentKey)
	}
	for _, tool := range []string{"record_poc_result", "get_job_context", "save_poc", "run_poc", "list_pocs", "generate_poc"} {
		if !slices.Contains(automationBindings[tool], pocAgentKey) {
			t.Errorf("%s is not bound to %s: %v", tool, pocAgentKey, automationBindings[tool])
		}
	}
	if !slices.Contains(automationBindings["write_poc"], "mainagent") {
		t.Errorf("write_poc should be offered to the main agent: %v", automationBindings["write_poc"])
	}
}

// An unknown outcome is refused before anything is looked up.
func TestRecordPoCResultRejectsUnknownOutcome(t *testing.T) {
	s := &Server{}
	in, _ := json.Marshal(map[string]any{"outcome": "probably", "summary": "x", "poc_id": 1})
	res, err := s.toolRecordPoCResult().Call(context.Background(), in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError || !strings.Contains(res.Flatten(), "reproduced, not_reproduced or blocked") {
		t.Fatalf("want an outcome error, got %+v", res)
	}
}
