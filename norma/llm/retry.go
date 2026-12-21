package llm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// doStream sends the streaming request with retries on transient failures and
// returns a 200 response (caller reads + closes the body). Only the request
// establishment phase is retried — connection reset / timeout / 429 / 5xx before
// any stream data is consumed — so retrying is safe (it can't duplicate
// partially-streamed assistant output). A mid-stream drop is the caller's to
// surface. Context cancellation is never retried and interrupts the backoff.
// Count comes from cfg.retries(), the wait between attempts from
// cfg.retryDelay() (exponential by default, fixed when Config.RetryInterval is set).
func doStream(ctx context.Context, cfg Config, url string, body []byte, setHeaders func(*http.Request), errPrefix string) (*http.Response, error) {
	// Rate limit once per logical request (outside the retry loop, so retries do
	// not consume additional tokens). Shared across all callers of this provider.
	if err := cfg.limiter.Wait(ctx); err != nil {
		return nil, err
	}
	coolKey := cooldownKey(url, cfg.APIKey)
	if !waitCooldown(ctx, coolKey) {
		return nil, ctx.Err()
	}
	retries := cfg.retries()
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		setHeaders(req)

		resp, err := cfg.HTTPClient.Do(req)
		if err == nil && resp.StatusCode == http.StatusOK {
			return resp, nil
		}

		retryable := false
		switch {
		case err != nil:
			retryable = ctx.Err() == nil // transient network error (not cancellation)
		case isRetryableStatus(resp.StatusCode):
			retryable = true
		}
		var data []byte
		var hinted time.Duration
		if resp != nil {
			data, _ = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			resp.Body.Close()
			if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusServiceUnavailable {
				// The server said how long to back off (Retry-After, or Google's
				// RetryInfo.retryDelay). Retrying sooner only burns the retry budget
				// on more 429s, so wait that long — and make every other caller of
				// the same endpoint and key wait too.
				if hinted = serverRetryDelay(resp.Header, data); hinted > 0 {
					setCooldown(coolKey, hinted)
					log.Printf("[llm] %s: status %d, server asked to wait %s", url, resp.StatusCode, hinted.Round(time.Second))
				}
			}
		}
		if attempt >= retries || !retryable {
			if err != nil {
				return nil, err
			}
			return nil, fmt.Errorf("%s: status %d: %s", errPrefix, resp.StatusCode, strings.TrimSpace(string(data)))
		}
		wait := cfg.retryDelay(attempt)
		if hinted > wait {
			wait = hinted
		}
		if !backoffSleep(ctx, wait) {
			return nil, ctx.Err() // context cancelled during backoff
		}
	}
}

func isRetryableStatus(code int) bool {
	switch code {
	case http.StatusRequestTimeout, // 408
		http.StatusTooManyRequests,     // 429
		http.StatusInternalServerError, // 500
		http.StatusBadGateway,          // 502
		http.StatusServiceUnavailable,  // 503
		http.StatusGatewayTimeout:      // 504
		return true
	}
	return false
}

// expBackoff is the default retry ladder: 0.5s, 1s, 2s, … capped at 8s. Used
// whenever the caller did not pin a fixed interval on the Config.
func expBackoff(attempt int) time.Duration {
	d := 500 * time.Millisecond * (1 << attempt)
	if d > 8*time.Second {
		d = 8 * time.Second
	}
	return d
}

// backoffSleep waits d, interruptible by ctx. Returns false if the context was
// cancelled (or d is non-positive, which never happens for a real wait).
func backoffSleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// maxServerRetryDelay caps a server-suggested wait so a bad header cannot park
// a worker for an hour; a longer quota window surfaces as an error instead.
const maxServerRetryDelay = 90 * time.Second

var retryDelayRe = regexp.MustCompile(`"retryDelay"\s*:\s*"([0-9.]+)s"`)

// serverRetryDelay reads how long the server asked us to wait: the Retry-After
// header (seconds or an HTTP date) or, for Google's APIs, RetryInfo.retryDelay
// in the error body. 0 when there is no usable hint.
func serverRetryDelay(h http.Header, body []byte) time.Duration {
	var d time.Duration
	if v := strings.TrimSpace(h.Get("Retry-After")); v != "" {
		if secs, err := strconv.ParseFloat(v, 64); err == nil {
			d = time.Duration(secs * float64(time.Second))
		} else if t, err := http.ParseTime(v); err == nil {
			d = time.Until(t)
		}
	}
	if d <= 0 {
		if m := retryDelayRe.FindSubmatch(body); m != nil {
			if secs, err := strconv.ParseFloat(string(m[1]), 64); err == nil {
				d = time.Duration(secs * float64(time.Second))
			}
		}
	}
	if d <= 0 {
		return 0
	}
	if d > maxServerRetryDelay {
		d = maxServerRetryDelay
	}
	return d + 250*time.Millisecond // land just after the window reopens
}

// Cooldowns are shared by every request to the same endpoint with the same key,
// across providers and tasks: one 429 with a retry hint pauses them all rather
// than letting parallel workers each spend their retries on the same limit.
var (
	cooldownMu sync.Mutex
	cooldowns  = map[string]time.Time{}
)

func cooldownKey(url, apiKey string) string {
	sum := sha256.Sum256([]byte(apiKey))
	return url + "#" + hex.EncodeToString(sum[:8])
}

func setCooldown(key string, d time.Duration) {
	until := time.Now().Add(d)
	cooldownMu.Lock()
	if until.After(cooldowns[key]) {
		cooldowns[key] = until
	}
	cooldownMu.Unlock()
}

// waitCooldown blocks until the key's cooldown has passed. False if ctx ended.
func waitCooldown(ctx context.Context, key string) bool {
	cooldownMu.Lock()
	until := cooldowns[key]
	cooldownMu.Unlock()
	return backoffSleep(ctx, time.Until(until))
}

// CooldownRemaining reports how much longer requests to this endpoint and key
// will be held back after a rate-limit response that carried a retry hint (0 when
// they are not). Callers with another model available can use it to route around
// a rate-limited provider instead of waiting.
func CooldownRemaining(format Format, baseURL, apiKey string) time.Duration {
	path := "/chat/completions"
	switch format {
	case FormatAnthropic:
		path = "/v1/messages"
	case FormatOpenAIResponses:
		path = "/responses"
	}
	cooldownMu.Lock()
	until := cooldowns[cooldownKey(baseURL+path, apiKey)]
	cooldownMu.Unlock()
	if d := time.Until(until); d > 0 {
		return d
	}
	return 0
}
