package llm

import (
	"context"
	"time"
)

// Gate is an admission controller for the HTTP attempts of one logical request,
// supplied by the caller on the context (WithGate). An LLM gateway uses it to
// pace attempts against a shared, learned rate limit and to see every response
// status, including the 429s that the retry loop would otherwise absorb.
//
// When a Gate is present, doStream hands it the pacing: the provider's own
// RateLimit and the per-endpoint cooldown wait are skipped (the gate owns both),
// Admit is called before every attempt and Done after it. Without a Gate the
// request path is exactly what it was before gates existed.
type Gate interface {
	// Admit blocks until the next attempt may be sent, or returns an error that
	// ends the request (the wait budget ran out, the profile is out of quota, or
	// ctx ended). The caller admitted the logical request before handing over
	// the gate, so the first Admit normally returns at once.
	Admit(ctx context.Context, a GateAttempt) error
	// Done reports how one attempt ended. paced=true means the gate will make
	// the next Admit wait as long as needed, so the retry loop skips its own
	// backoff sleep instead of waiting twice.
	Done(ctx context.Context, r GateResult) (paced bool)
}

// GateAttempt describes the attempt about to be sent.
type GateAttempt struct {
	Attempt int // 0 for the first attempt of the request
	// EndpointCooldown is how long the shared per-endpoint cooldown (a retry
	// hint another request to the same URL and key received) still runs.
	EndpointCooldown time.Duration
}

// GateResult describes how one attempt ended.
type GateResult struct {
	Attempt int
	Status  int   // HTTP status; 0 when the request failed in transport
	Err     error // transport error, if any
	// RetryAfter is the server's own hint (Retry-After, Google's retryDelay or
	// a "retry in 3.2s" message), uncapped; 0 when there was none.
	RetryAfter time.Duration
	Body       []byte        // error body (at most 1 MiB); nil on success
	Latency    time.Duration // time until the response headers arrived
}

type gateKey struct{}

// WithGate attaches g to ctx for the provider calls made under it.
func WithGate(ctx context.Context, g Gate) context.Context {
	return context.WithValue(ctx, gateKey{}, g)
}

// GateFrom returns the Gate attached to ctx, or nil.
func GateFrom(ctx context.Context) Gate {
	g, _ := ctx.Value(gateKey{}).(Gate)
	return g
}
