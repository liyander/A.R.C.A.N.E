package llm

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestServerRetryDelay(t *testing.T) {
	h := http.Header{}
	if d := serverRetryDelay(h, nil); d != 0 {
		t.Fatalf("no hint: %v", d)
	}
	h.Set("Retry-After", "3")
	if d := serverRetryDelay(h, nil); d < 3*time.Second || d > 4*time.Second {
		t.Fatalf("Retry-After seconds: %v", d)
	}
	google := []byte(`{"error":{"code":429,"details":[{"@type":"type.googleapis.com/google.rpc.RetryInfo","retryDelay": "17s"}]}}`)
	if d := serverRetryDelay(http.Header{}, google); d < 17*time.Second || d > 18*time.Second {
		t.Fatalf("google retryDelay: %v", d)
	}
	if d := serverRetryDelay(http.Header{}, []byte(`{"retryDelay":"3600s"}`)); d > maxServerRetryDelay+time.Second {
		t.Fatalf("not capped: %v", d)
	}
}

// A 429 with a retry hint is retried after the hinted wait (not the 0.5s ladder),
// and the cooldown also holds back a second, independent request.
func TestDoStreamHonorsRetryHint(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":{"details":[{"retryDelay":"1s"}]}}`))
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	cfg := Config{HTTPClient: srv.Client(), APIKey: "k-hint-test"}
	start := time.Now()
	resp, err := doStream(context.Background(), cfg, srv.URL, []byte(`{}`), func(*http.Request) {}, "test")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if el := time.Since(start); el < time.Second {
		t.Fatalf("retried after %v, before the hinted 1s", el)
	}

	// Another request to the same endpoint and key waits out the cooldown.
	setCooldown(cooldownKey(srv.URL, "k-hint-test"), 600*time.Millisecond)
	start = time.Now()
	resp, err = doStream(context.Background(), cfg, srv.URL, []byte(`{}`), func(*http.Request) {}, "test")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if el := time.Since(start); el < 500*time.Millisecond {
		t.Fatalf("cooldown ignored: %v", el)
	}
	// A different key is not held back.
	start = time.Now()
	setCooldown(cooldownKey(srv.URL, "k-hint-test"), 2*time.Second)
	resp, err = doStream(context.Background(), Config{HTTPClient: srv.Client(), APIKey: "other"}, srv.URL, []byte(`{}`), func(*http.Request) {}, "test")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if el := time.Since(start); el > time.Second {
		t.Fatalf("other key waited %v", el)
	}
}

func TestCooldownRemaining(t *testing.T) {
	base := "https://example.invalid/v1"
	if d := CooldownRemaining(FormatOpenAI, base, "k-remaining"); d != 0 {
		t.Fatalf("no cooldown expected, got %v", d)
	}
	setCooldown(cooldownKey(base+"/chat/completions", "k-remaining"), 3*time.Second)
	if d := CooldownRemaining(FormatOpenAI, base, "k-remaining"); d < 2*time.Second {
		t.Fatalf("cooldown not reported: %v", d)
	}
	if d := CooldownRemaining(FormatAnthropic, base, "k-remaining"); d != 0 {
		t.Fatalf("anthropic endpoint should be separate: %v", d)
	}
	if d := CooldownRemaining(FormatOpenAI, base, "other"); d != 0 {
		t.Fatalf("other key should be separate: %v", d)
	}
}
