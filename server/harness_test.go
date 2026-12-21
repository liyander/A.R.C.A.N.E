package server

import (
	"context"
	"strings"
	"testing"

	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/liyander/A.R.C.A.N.E/norma/llm"
)

func TestHarnessLoopGuard(t *testing.T) {
	g := newHarnessGuard(nil, 1, 2, nil, nil, nil)
	ctx := context.Background()
	call := []byte(`{"command": "curl -s http://x/a"}`)
	respaced := []byte(`{"command":"curl -s  http://x/a"}`)
	for i := 0; i < 3; i++ {
		in := call
		if i == 1 {
			in = respaced // same call, different spacing
		}
		if blocked, msg, _ := g.PreToolUse(ctx, "Bash", in); blocked {
			t.Fatalf("call %d blocked early: %s", i+1, msg)
		}
	}
	blocked, msg, _ := g.PreToolUse(ctx, "Bash", call)
	if !blocked || !strings.Contains(msg, "Loop guard") {
		t.Fatalf("4th identical call not blocked: %v %q", blocked, msg)
	}
	if blocked, _, _ := g.PreToolUse(ctx, "Bash", []byte(`{"command":"curl -s http://x/b"}`)); blocked {
		t.Fatal("a different call was blocked")
	}
	// Exempt tools are never loop-blocked.
	for i := 0; i < 6; i++ {
		if blocked, _, _ := g.PreToolUse(ctx, "oob_check", []byte(`{}`)); blocked {
			t.Fatal("exempt tool blocked")
		}
	}
	// After enough loop blocks, every call is refused.
	for i := 0; i < loopHaltAfter; i++ {
		g.PreToolUse(ctx, "Bash", call)
	}
	if blocked, msg, _ := g.PreToolUse(ctx, "Read", []byte(`{"file_path":"x"}`)); !blocked || !strings.Contains(msg, "stopped") {
		t.Fatalf("halt not enforced: %v %q", blocked, msg)
	}
}

func TestHarnessStuckNudge(t *testing.T) {
	g := newHarnessGuard(nil, 1, 2, nil, nil, nil)
	ctx := context.Background()
	n := harnessConfig(nil).StuckErrors
	for i := 0; i < n; i++ {
		in := []byte(`{"command":"x` + strings.Repeat("y", i) + `"}`)
		g.PreToolUse(ctx, "Bash", in)
		g.PostToolUse(ctx, "Bash", in, []byte("error"), true)
	}
	blocked, msg, _ := g.PreToolUse(ctx, "Bash", []byte(`{"command":"next"}`))
	if !blocked || !strings.Contains(msg, "Stuck guard") {
		t.Fatalf("no stuck nudge after %d failures: %v %q", n, blocked, msg)
	}
	if blocked, _, _ := g.PreToolUse(ctx, "Bash", []byte(`{"command":"next"}`)); blocked {
		t.Fatal("nudge repeated")
	}
}

func assistant(text string) llm.Message {
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(text)}}
}

func TestHarnessStopGate(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		text  string
		block bool
	}{
		{"The login form is vulnerable to SQL injection; I confirmed a SQL injection with a time delay.", true},
		{"Successfully exploited the SSRF to read metadata.", true},
		{"The endpoint is not vulnerable: the parameter is escaped.", false},
		{"Could not confirm the XSS; it is unconfirmed.", false},
		{"Enumerated 14 endpoints and saved them as assets.", false},
	}
	for _, c := range cases {
		g := newHarnessGuard(nil, 1, 2, nil, nil, nil)
		_, blocking, _ := g.Stop(ctx, []llm.Message{assistant(c.text)})
		if got := len(blocking) > 0; got != c.block {
			t.Errorf("%q: blocked=%v, want %v", c.text, got, c.block)
		}
	}
	// A recorded finding lets the claim through.
	g := newHarnessGuard(nil, 1, 2, nil, nil, nil)
	g.PostToolUse(ctx, "report_finding", nil, []byte("ok"), false)
	if _, blocking, _ := g.Stop(ctx, []llm.Message{assistant("Successfully exploited it.")}); len(blocking) > 0 {
		t.Error("blocked although a finding was recorded")
	}
	// The gate gives up after two attempts.
	g = newHarnessGuard(nil, 1, 2, nil, nil, nil)
	msgs := []llm.Message{assistant("Successfully exploited it.")}
	g.Stop(ctx, msgs)
	g.Stop(ctx, msgs)
	if _, blocking, _ := g.Stop(ctx, msgs); len(blocking) > 0 {
		t.Error("gate blocked a third time")
	}
	// Helpers are never gated.
	child := (&harnessGuard{}).ChildHooks()
	if _, blocking, _ := child.Stop(ctx, msgs); len(blocking) > 0 {
		t.Error("helper was gated")
	}
}

func TestMatchToolPattern(t *testing.T) {
	for _, c := range []struct {
		pat, name string
		want      bool
	}{
		{"*", "Bash", true}, {"bash", "Bash", true}, {"traffic_*", "traffic_get", true},
		{"traffic_*", "Bash", false}, {"Read, Bash", "Bash", true}, {"re_*", "report_finding", false},
	} {
		if got := matchToolPattern(c.pat, c.name); got != c.want {
			t.Errorf("%q vs %q = %v", c.pat, c.name, got)
		}
	}
}

func TestEvalMatches(t *testing.T) {
	e := db.EvalExpectation{Label: "SQLi", Keywords: []string{"sql injection", "sqli"}}
	if !evalMatches(e, db.EvalFinding{Class: "SQLi", Name: "Login"}) {
		t.Error("class match missed")
	}
	if evalMatches(e, db.EvalFinding{Class: "XSS", Name: "Search reflects input"}) {
		t.Error("false match")
	}
}
