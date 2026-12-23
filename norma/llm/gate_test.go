package llm

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetryInMessage(t *testing.T) {
	cases := map[string]time.Duration{
		"Please retry in 3.5s.":                         3500 * time.Millisecond,
		"Rate limit reached. Please try again in 1m30s": 90 * time.Second,
		"please try again in 20ms":                      20 * time.Millisecond,
		"Retry in 20 seconds":                           20 * time.Second,
		"try again in 2 minutes":                        2 * time.Minute,
		"retry after 5 secs":                            5 * time.Second,
		"no hint here":                                  0,
		"retry in a moment":                             0,
	}
	for msg, want := range cases {
		if got := retryInMessage(msg); got != want {
			t.Errorf("retryInMessage(%q) = %v, want %v", msg, got, want)
		}
	}
}

func TestServerRetryHintIsUncappedAndReadsMessages(t *testing.T) {
	if d := serverRetryHint(http.Header{}, []byte(`{"retryDelay":"3600s"}`)); d != time.Hour {
		t.Fatalf("raw hint capped: %v", d)
	}
	if d := serverRetryHint(http.Header{}, []byte(`{"error":{"message":"Please retry in 7s."}}`)); d != 7*time.Second {
		t.Fatalf("message hint: %v", d)
	}
	h := http.Header{}
	h.Set("Retry-After", "2")
	if d := serverRetryHint(h, []byte(`Please retry in 7s.`)); d != 2*time.Second {
		t.Fatalf("header must win over the message: %v", d)
	}
	if d := serverRetryDelay(http.Header{}, []byte(`Please retry in 7s.`)); d < 7*time.Second || d > 8*time.Second {
		t.Fatalf("capped delay: %v", d)
	}
}

// recordingGate admits every attempt and records what doStream reports.
type recordingGate struct {
	mu      sync.Mutex
	admits  []GateAttempt
	results []GateResult
	paced   bool
	refuse  error // returned from Admit for attempts > 0
}

func (g *recordingGate) Admit(_ context.Context, a GateAttempt) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.admits = append(g.admits, a)
	if a.Attempt > 0 && g.refuse != nil {
		return g.refuse
	}
	return nil
}

func (g *recordingGate) Done(_ context.Context, r GateResult) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.results = append(g.results, r)
	return g.paced
}

// With a gate, every attempt is admitted and reported, the provider's own
// limiter is not consulted, and a paced result skips the backoff sleep.
func TestDoStreamGateAdmitsAndReportsEveryAttempt(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"message":"slow down, retry in 30s"}}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	// A limiter that would block for a minute: the gate must bypass it.
	cfg := Config{HTTPClient: srv.Client(), APIKey: "k-gate-test", limiter: newRateLimiter(RateLimit{PerMinute: 1})}
	_ = cfg.limiter.Wait(context.Background()) // spend the only token
	g := &recordingGate{paced: true}
	ctx := WithGate(context.Background(), g)
	start := time.Now()
	resp, err := doStream(ctx, cfg, srv.URL, []byte(`{}`), func(*http.Request) {}, "test")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if el := time.Since(start); el > 5*time.Second {
		t.Fatalf("gated request waited %v: limiter or backoff was not bypassed", el)
	}
	if len(g.admits) != 2 || g.admits[0].Attempt != 0 || g.admits[1].Attempt != 1 {
		t.Fatalf("admits = %+v", g.admits)
	}
	if g.admits[1].EndpointCooldown < 25*time.Second {
		t.Fatalf("second admit should see the endpoint cooldown, got %v", g.admits[1].EndpointCooldown)
	}
	if len(g.results) != 2 || g.results[0].Status != 429 || g.results[1].Status != 200 {
		t.Fatalf("results = %+v", g.results)
	}
	if g.results[0].RetryAfter != 30*time.Second || !strings.Contains(string(g.results[0].Body), "retry in 30s") {
		t.Fatalf("429 result lost its hint or body: %+v", g.results[0])
	}
	cooldownMu.Lock()
	delete(cooldowns, cooldownKey(srv.URL, "k-gate-test"))
	cooldownMu.Unlock()
}

// A gate refusal ends the request and carries the last attempt's error.
func TestDoStreamGateRefusalCarriesLastError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte(`busy`))
	}))
	defer srv.Close()
	refusal := errors.New("gateway: wait budget exhausted")
	g := &recordingGate{paced: true, refuse: refusal}
	ctx := WithGate(context.Background(), g)
	_, err := doStream(ctx, Config{HTTPClient: srv.Client(), APIKey: "k-refuse"}, srv.URL, []byte(`{}`), func(*http.Request) {}, "test")
	if !errors.Is(err, refusal) {
		t.Fatalf("err = %v, want the gate's refusal", err)
	}
	if !strings.Contains(err.Error(), "status 429") {
		t.Fatalf("refusal should carry the last attempt: %v", err)
	}
}

// Without paced, the retry loop still sleeps its own backoff.
func TestDoStreamGateUnpacedKeepsBackoff(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	g := &recordingGate{}
	cfg := Config{HTTPClient: srv.Client(), APIKey: "k-unpaced", RetryInterval: 300 * time.Millisecond}
	start := time.Now()
	resp, err := doStream(WithGate(context.Background(), g), cfg, srv.URL, []byte(`{}`), func(*http.Request) {}, "test")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if el := time.Since(start); el < 250*time.Millisecond {
		t.Fatalf("unpaced retry skipped the backoff (%v)", el)
	}
	if len(g.results) != 2 || g.results[0].Status != http.StatusBadGateway {
		t.Fatalf("results = %+v", g.results)
	}
}

func TestClearCooldown(t *testing.T) {
	base := "https://example.invalid/clear"
	setCooldown(cooldownKey(base+"/chat/completions", "k-clear"), time.Minute)
	if CooldownRemaining(FormatOpenAI, base, "k-clear") <= 0 {
		t.Fatal("cooldown not set")
	}
	ClearCooldown(FormatOpenAI, base, "k-clear")
	if d := CooldownRemaining(FormatOpenAI, base, "k-clear"); d != 0 {
		t.Fatalf("cooldown survived ClearCooldown: %v", d)
	}
}
