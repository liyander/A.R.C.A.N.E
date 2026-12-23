package llmpool

import (
	"context"
	"sync"
	"time"
)

// Priorities order the callers queued at a gateway: when a slot opens, the
// highest priority waiting goes first, and callers of equal priority go in
// arrival order. Deadline-bound work (the planner and the task wrap-up) comes
// first, then a human waiting on an answer, then task workers, then background
// agents that nobody is watching.
const (
	PriorityBackground  = 10 // automation jobs, triggers (verifier, curator)
	PriorityWorker      = 20 // task workers
	PriorityInteractive = 30 // main agent, chat, copilot — the default
	PriorityPlanner     = 40 // the task planner
	PriorityWrapup      = 45 // a task's timeout wrap-up
)

type priorityKey struct{}

// WithPriority sets the priority of the LLM calls made under ctx.
func WithPriority(ctx context.Context, p int) context.Context {
	return context.WithValue(ctx, priorityKey{}, p)
}

// PriorityFrom returns the priority set on ctx, if any.
func PriorityFrom(ctx context.Context) (int, bool) {
	p, ok := ctx.Value(priorityKey{}).(int)
	return p, ok
}

// PriorityName is a short label for logs and the UI.
func PriorityName(p int) string {
	switch {
	case p >= PriorityWrapup:
		return "wrapup"
	case p >= PriorityPlanner:
		return "planner"
	case p >= PriorityInteractive:
		return "interactive"
	case p >= PriorityWorker:
		return "worker"
	}
	return "background"
}

// callBudget is how long one logical call may spend waiting at gateways in
// total. It is shared by everything the call does — the same-provider retries
// of the task router, the members a pool fails over to, the SDK's own retries —
// so a call never waits the maximum once per attempt. The clock starts at the
// first wait, so a call that never queues never runs it down.
type callBudget struct {
	mu       sync.Mutex
	max      time.Duration // 0 = the gateway setting at the first wait
	deadline time.Time     // zero until the first wait
}

type budgetKey struct{}

// WithCallBudget marks ctx as one logical call that may wait at most max in
// total (0 = the gateways' configured maximum). Idempotent: an inner layer
// never resets the budget an outer layer already started.
func WithCallBudget(ctx context.Context, max time.Duration) context.Context {
	if _, ok := ctx.Value(budgetKey{}).(*callBudget); ok {
		return ctx
	}
	return context.WithValue(ctx, budgetKey{}, &callBudget{max: max})
}

func budgetFrom(ctx context.Context) *callBudget {
	b, _ := ctx.Value(budgetKey{}).(*callBudget)
	return b
}

// start returns when the budget runs out, starting its clock on first use.
func (b *callBudget) start(now time.Time, fallback time.Duration) time.Time {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.deadline.IsZero() {
		d := b.max
		if d <= 0 {
			d = fallback
		}
		b.deadline = now.Add(d)
	}
	return b.deadline
}

// waitLimit is the latest moment a wait that starts now may end: the call's
// budget, the gateway maximum when the call carries no budget, and the
// context's own deadline, whichever comes first.
func waitLimit(ctx context.Context, maxWait time.Duration, now time.Time) time.Time {
	var at time.Time
	if b := budgetFrom(ctx); b != nil {
		at = b.start(now, maxWait)
	} else {
		at = now.Add(maxWait)
	}
	if dl, ok := ctx.Deadline(); ok && dl.Before(at) {
		at = dl
	}
	return at
}
