package device

import (
	"context"
	"sync"
	"time"

	"github.com/liyander/A.R.C.A.N.E/mobile"
)

const defaultOperatorWait = 30 * time.Minute

// control decides who drives the device. The agent asks for help with
// RequestOperator; from that moment its own input is refused, so two hands
// never touch the screen during a sign-in.
type control struct {
	mu      sync.Mutex
	cur     mobile.Control
	pending chan struct{} // closed when the operator hands back
	waiters int           // agents blocked on pending
	came    bool          // the operator acted since the request
	changed func()
}

func (c *control) init(changed func()) {
	c.cur = mobile.Control{Holder: mobile.ActorAgent, Since: time.Now()}
	c.changed = changed
}

func (c *control) get() mobile.Control {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cur
}

// check admits an input event. The operator always gets through, and the first
// operator event takes control from the agent.
func (c *control) check(who mobile.Actor) error {
	c.mu.Lock()
	if who != mobile.ActorOperator {
		defer c.mu.Unlock()
		if c.cur.Holder == mobile.ActorOperator {
			return mobile.ErrOperatorControl
		}
		return nil
	}
	c.came = true
	took := c.cur.Holder != mobile.ActorOperator
	if took {
		c.cur.Holder, c.cur.Since = mobile.ActorOperator, time.Now()
	}
	c.mu.Unlock()
	if took {
		c.changed()
	}
	return nil
}

func (c *control) set(who mobile.Actor, reason string) {
	c.mu.Lock()
	if who != mobile.ActorOperator {
		who = mobile.ActorAgent
	}
	if who == mobile.ActorAgent {
		if c.pending != nil {
			close(c.pending)
			c.pending, c.waiters = nil, 0
		}
		c.cur = mobile.Control{Holder: who, Reason: reason, Since: time.Now()}
	} else {
		if reason == "" {
			reason = c.cur.Reason // keep telling the operator what is wanted
		}
		since := c.cur.Since
		if c.cur.Holder != who {
			since = time.Now()
		}
		c.cur = mobile.Control{Holder: who, Reason: reason, Requested: c.cur.Requested, Since: since}
	}
	c.mu.Unlock()
	c.changed()
}

func (c *control) request(ctx context.Context, reason string, wait time.Duration) (bool, error) {
	if wait <= 0 {
		wait = defaultOperatorWait
	}
	c.mu.Lock()
	if c.pending == nil {
		c.pending = make(chan struct{})
	}
	if c.waiters++; c.waiters == 1 {
		c.came = false
	}
	done := c.pending
	c.cur = mobile.Control{Holder: mobile.ActorOperator, Reason: reason, Requested: true, Since: time.Now()}
	c.mu.Unlock()
	c.changed()

	t := time.NewTimer(wait)
	defer t.Stop()
	var err error
	select {
	case <-done:
		return true, nil
	case <-ctx.Done():
		err = ctx.Err()
	case <-t.C:
	}
	c.mu.Lock()
	select {
	case <-done: // handed back in the same moment
		c.mu.Unlock()
		return true, nil
	default:
	}
	if c.waiters--; c.waiters > 0 { // another agent still waits
		c.mu.Unlock()
		return false, err
	}
	c.pending = nil
	c.cur.Requested = false
	if !c.came { // nobody came: the agent goes on
		c.cur = mobile.Control{Holder: mobile.ActorAgent, Since: time.Now()}
	}
	c.mu.Unlock()
	c.changed()
	return false, err
}

func (m *Manager) SetControl(who mobile.Actor, reason string) {
	m.touch()
	m.ctl.set(who, reason)
}

func (m *Manager) RequestOperator(ctx context.Context, reason string, wait time.Duration) (bool, error) {
	m.touch()
	defer m.touch()
	return m.ctl.request(ctx, reason, wait)
}
