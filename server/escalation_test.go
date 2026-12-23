package server

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/liyander/A.R.C.A.N.E/agent"
	"github.com/liyander/A.R.C.A.N.E/llmrec"
	"github.com/liyander/A.R.C.A.N.E/norma/llm"
)

type taskIDProvider struct {
	*scriptedLLMProvider
	taskID string
}

func (p *taskIDProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.taskID = llmrec.TaskIDFrom(ctx)
	return p.scriptedLLMProvider.Complete(ctx, req)
}

// A run on the cheap model moves to the escalation profile once it is marked,
// is billed to the task there, and falls back when that profile fails.
func TestEscalationProfile(t *testing.T) {
	const strongID = 990001
	cfg := agent.DefaultHarnessConfig()
	cfg.EscalateProfile = strongID
	harnessCfgCache.Lock()
	oldCfg, oldLoaded := harnessCfgCache.cfg, harnessCfgCache.loaded
	harnessCfgCache.cfg, harnessCfgCache.loaded = cfg, time.Now().Add(time.Hour)
	harnessCfgCache.Unlock()
	defer func() {
		harnessCfgCache.Lock()
		harnessCfgCache.cfg, harnessCfgCache.loaded = oldCfg, oldLoaded
		harnessCfgCache.Unlock()
		escalationDown.Lock()
		delete(escalationDown.until, strongID)
		escalationDown.Unlock()
	}()

	text := func(s string) *scriptedLLMProvider {
		return &scriptedLLMProvider{events: []llm.StreamEvent{{Type: llm.SETextDelta, Text: s}, {Type: llm.SEMessageStop}}}
	}
	cheap, strong := text("cheap"), &taskIDProvider{scriptedLLMProvider: text("strong")}
	s := &Server{m: &Manager{}, provByProfile: map[int64]*provEntry{strongID: {prov: strong}}}
	p := escalatingProvider{base: cheap, s: s, taskID: "42"}
	esc := &agent.Escalation{}
	ctx := agent.WithEscalation(context.Background(), esc)
	ask := func() string {
		t.Helper()
		msg, _, _, err := p.Complete(ctx, llm.CompletionRequest{})
		if err != nil {
			t.Fatal(err)
		}
		return msg.Text()
	}
	if got := ask(); got != "cheap" {
		t.Fatalf("before escalation: %q", got)
	}
	esc.Trigger("stuck")
	if got := ask(); got != "strong" || strong.taskID != "42" {
		t.Fatalf("after escalation: %q, task %q", got, strong.taskID)
	}
	for _, stream := range []bool{false, true} {
		escalationDown.Lock()
		delete(escalationDown.until, strongID)
		escalationDown.Unlock()
		strong.events, strong.err = nil, errors.New("anthropic: status 401: invalid x-api-key")
		if stream {
			events, err := collectTaskLLMStream(p.Stream(ctx, llm.CompletionRequest{}))
			if err != nil || len(events) == 0 || events[0].Text != "cheap" {
				t.Fatalf("stream fallback: %v %v", events, err)
			}
		} else if got := ask(); got != "cheap" {
			t.Fatalf("fallback: %q", got)
		}
		if escalationUsable(strongID) {
			t.Fatal("a failing profile must be left alone for a while")
		}
	}
}
