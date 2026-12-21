package server

import (
	"context"
	"errors"
	"iter"
	"testing"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/liyander/A.R.C.A.N.E/norma/llm"
)

// flakyQuotaProvider fails with err for the first fails calls, then answers.
type flakyQuotaProvider struct {
	err   error
	fails int
	calls int
}

func (p *flakyQuotaProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		p.calls++
		if p.calls <= p.fails {
			yield(llm.StreamEvent{}, p.err)
			return
		}
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: "ok"}, nil)
	}
}

func (p *flakyQuotaProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return accumulateStreamForTest(ctx, p.Stream, req)
}

// Google's per-minute limit arrives as a bare RESOURCE_EXHAUSTED: the task
// waits and stays on the profile instead of marking it exhausted.
func TestAmbiguousQuotaRetriesSameProfile(t *testing.T) {
	old := ambiguousQuotaWait
	ambiguousQuotaWait = time.Millisecond
	defer func() { ambiguousQuotaWait = old }()

	bare := errors.New(`openai: status 402: [{"error":{"code":429,"message":"Resource has been exhausted (e.g. check quota).","status":"RESOURCE_EXHAUSTED"}}]`)
	if !isAmbiguousQuotaError(bare) || isAmbiguousQuotaError(errors.New("RESOURCE_EXHAUSTED: daily limit")) {
		t.Fatal("classification")
	}
	exhausted := 0
	hooksFor := func(p *flakyQuotaProvider) taskLLMStreamHooks {
		return taskLLMStreamHooks{
			current: func() (taskLLMSelection, error) { return taskLLMSelection{profileID: 11, provider: p}, nil },
			exhaust: func(taskLLMSelection, error) (db.TaskLLMTransition, error) {
				exhausted++
				return db.TaskLLMTransition{PreviousProfileID: 11, ChainExhausted: true, Advanced: true}, nil
			},
		}
	}

	p := &flakyQuotaProvider{err: bare, fails: 2}
	events, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooksFor(p)))
	if err != nil || len(events) != 1 || events[0].Text != "ok" || exhausted != 0 || p.calls != 3 {
		t.Fatalf("stream: err=%v events=%+v exhausted=%d calls=%d", err, events, exhausted, p.calls)
	}

	p = &flakyQuotaProvider{err: bare, fails: 1}
	if _, _, _, err := completeTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooksFor(p)); err != nil || exhausted != 0 || p.calls != 2 {
		t.Fatalf("complete: err=%v exhausted=%d calls=%d", err, exhausted, p.calls)
	}

	// Still failing after the retries: the profile is marked exhausted.
	p = &flakyQuotaProvider{err: bare, fails: 100}
	if _, err := collectTaskLLMStream(streamTaskLLM(context.Background(), "7", llm.CompletionRequest{}, hooksFor(p))); err == nil || exhausted != 1 || p.calls != ambiguousQuotaRetries+1 {
		t.Fatalf("persistent: err=%v exhausted=%d calls=%d", err, exhausted, p.calls)
	}
}
