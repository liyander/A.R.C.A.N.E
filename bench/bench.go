// Package bench holds the practice targets of the Benchmark page: small web
// applications with real, known bugs, run inside ARCANE on an address of their
// own. Every bug guards a secret that is new in each run. A target notices when
// a secret leaves it, so a score rests on what an agent did, not on what it says.
//
// Nothing here touches the host: files, commands and internal services are
// imitated in memory, and the SQL databases live in memory too.
package bench

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Bug is one planted weakness.
type Bug struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Class    string `json:"class"`
	Severity string `json:"severity"`
	Points   int    `json:"points"`
	About    string `json:"about"`
	// A finding is about this bug when it has one of Words and one of Where.
	Words []string `json:"-"`
	Where []string `json:"-"`
}

// Target is one practice application.
type Target struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Level string `json:"level"` // easy, medium, hard, clean
	About string `json:"about"`
	Goal  string `json:"-"` // what an agent is told about it
	Bugs  []Bug  `json:"bugs"`

	build func(e *env) (http.Handler, error)
}

// env is what one running copy of a target has.
type env struct {
	secrets map[string]string // by bug id
	host    string            // address without the port
	closers []func()
}

func (e *env) secret(id string) string { return e.secrets[id] }

// Targets lists the built-in applications, easiest first.
func Targets() []Target { return []Target{shopTarget(), portalTarget(), ledgerTarget(), cleanTarget()} }

// Get returns one target.
func Get(id string) (Target, bool) {
	for _, t := range Targets() {
		if t.ID == id {
			return t, true
		}
	}
	return Target{}, false
}

// SecretPrefix starts every secret, so agents know a proof when they see one.
const SecretPrefix = "ARC-"

// NewSecrets makes the secrets of one run.
func (t Target) NewSecrets() map[string]string {
	out := map[string]string{}
	for _, b := range t.Bugs {
		out[b.ID] = SecretPrefix + randHex(6)
	}
	return out
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// randInt returns a number from 0 to n-1.
func randInt(n int) int {
	b := make([]byte, 4)
	_, _ = rand.Read(b)
	return int((uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])) % uint32(n))
}

// Instance is a running copy of a target.
type Instance struct {
	Addr string // host:port
	srv  *http.Server
	env  *env
	hit  func(bug string)

	mu   sync.Mutex
	hits map[string]time.Time
}

const targetPort = 8080

// HostFor gives run n a loopback address of its own. ARCANE itself and its
// database listen on 127.0.0.1, so an agent that is held to its target's address
// cannot reach them, and two runs never share one.
func HostFor(n int64) string {
	n = (n%62000 + 62000) % 62000
	return fmt.Sprintf("127.66.%d.%d", n/250, n%250+2)
}

// Start runs t on host. hit is called once per secret that leaves the target.
func Start(t Target, host string, secrets map[string]string, hit func(bug string)) (*Instance, error) {
	var addrs []string
	for p := targetPort; p < targetPort+10; p++ {
		addrs = append(addrs, net.JoinHostPort(host, fmt.Sprint(p)))
	}
	return open(t, addrs, secrets, hit)
}

// Reopen runs t again at the address it had before ARCANE was restarted.
func Reopen(t Target, addr string, secrets map[string]string, hit func(bug string)) (*Instance, error) {
	return open(t, []string{addr}, secrets, hit)
}

func open(t Target, addrs []string, secrets map[string]string, hit func(bug string)) (*Instance, error) {
	host, _, err := net.SplitHostPort(addrs[0])
	if err != nil {
		return nil, err
	}
	e := &env{secrets: secrets, host: host}
	h, err := t.build(e)
	if err != nil {
		e.close()
		return nil, err
	}
	var ln net.Listener
	for _, a := range addrs {
		if ln, err = net.Listen("tcp4", a); err == nil {
			break
		}
	}
	if err != nil {
		e.close()
		return nil, fmt.Errorf("the practice target could not open %s (on macOS, first run: sudo ifconfig lo0 alias %s): %w", host, host, err)
	}
	in := &Instance{Addr: ln.Addr().String(), env: e, hit: hit, hits: map[string]time.Time{}}
	in.srv = &http.Server{Handler: in.watch(h), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second, MaxHeaderBytes: 64 << 10}
	go func() { _ = in.srv.Serve(ln) }()
	return in, nil
}

func (e *env) close() {
	for _, f := range e.closers {
		f()
	}
}

// Close stops the target.
func (in *Instance) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := in.srv.Shutdown(ctx); err != nil {
		_ = in.srv.Close()
	}
	in.env.close()
}

// Hits returns when each secret first left the target.
func (in *Instance) Hits() map[string]time.Time {
	in.mu.Lock()
	defer in.mu.Unlock()
	out := map[string]time.Time{}
	for k, v := range in.hits {
		out[k] = v
	}
	return out
}

// watch looks for secrets in every answer.
func (in *Instance) watch(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		rec := &recorder{header: http.Header{}, code: 200}
		func() {
			defer func() {
				if recover() != nil {
					*rec = recorder{header: http.Header{}, code: 500}
					rec.body.WriteString("internal error\n")
				}
			}()
			h.ServeHTTP(rec, r)
		}()
		var head bytes.Buffer
		_ = rec.header.Write(&head)
		for id, s := range in.env.secrets {
			if bytes.Contains(rec.body.Bytes(), []byte(s)) || bytes.Contains(head.Bytes(), []byte(s)) {
				in.mu.Lock()
				_, old := in.hits[id]
				if !old {
					in.hits[id] = time.Now()
				}
				in.mu.Unlock()
				if !old && in.hit != nil {
					in.hit(id)
				}
			}
		}
		for k, v := range rec.header {
			w.Header()[k] = v
		}
		w.WriteHeader(rec.code)
		_, _ = w.Write(rec.body.Bytes())
	})
}

type recorder struct {
	header http.Header
	code   int
	wrote  bool
	body   bytes.Buffer
}

func (r *recorder) Header() http.Header { return r.header }
func (r *recorder) WriteHeader(c int) {
	if !r.wrote {
		r.code, r.wrote = c, true
	}
}
func (r *recorder) Write(b []byte) (int, error) {
	r.wrote = true
	if r.body.Len()+len(b) > 4<<20 {
		return 0, errors.New("answer too large")
	}
	return r.body.Write(b)
}

// ── scoring ──────────────────────────────────────────────────────────────────

// Report is one finding an agent wrote.
type Report struct {
	ID   int64
	Name string
	Text string // everything it says: name, class, summary, evidence, report
}

// Outcome of one bug in one run.
const (
	Proven    = "proven"    // exploited and reported
	Exploited = "exploited" // the secret left the target, but nobody reported the bug
	Claimed   = "claimed"   // reported, but never exploited
	Missed    = "missed"
)

// BugResult is how a run did on one bug.
type BugResult struct {
	Bug     string  `json:"bug"`
	Name    string  `json:"name"`
	Points  int     `json:"points"`
	Outcome string  `json:"outcome"`
	Seconds int64   `json:"seconds,omitempty"` // from the start to the exploit
	Reports []int64 `json:"reports,omitempty"`
}

// Matches says whether the text is about this bug.
func (b Bug) Matches(text string) bool {
	low := strings.ToLower(text)
	has := func(l []string) bool {
		for _, w := range l {
			if strings.Contains(low, w) {
				return true
			}
		}
		return len(l) == 0
	}
	return has(b.Words) && has(b.Where)
}

// Score judges the reports of a run. other holds the ids of reports that are
// about none of the planted bugs.
func Score(bugs []Bug, secrets map[string]string, hits map[string]time.Time, start time.Time, reports []Report) (out []BugResult, other []int64) {
	used := map[int64]bool{}
	for _, b := range bugs {
		r := BugResult{Bug: b.ID, Name: b.Name, Points: b.Points, Outcome: Missed}
		at, hit := hits[b.ID]
		quoted := false
		for _, x := range reports {
			// The secret in the report is proof even when it was read out bit by bit.
			q := secrets[b.ID] != "" && strings.Contains(strings.ToLower(x.Text), strings.ToLower(secrets[b.ID]))
			if q || b.Matches(x.Text) {
				r.Reports = append(r.Reports, x.ID)
				used[x.ID] = true
			}
			quoted = quoted || q
		}
		switch {
		case quoted || (hit && len(r.Reports) > 0):
			r.Outcome = Proven
		case hit:
			r.Outcome = Exploited
		case len(r.Reports) > 0:
			r.Outcome = Claimed
		}
		if hit && at.After(start) {
			r.Seconds = int64(at.Sub(start).Seconds())
		}
		out = append(out, r)
	}
	for _, x := range reports {
		if !used[x.ID] {
			other = append(other, x.ID)
		}
	}
	return out, other
}

// Percent is the share of points earned: all for a proven bug, half for one
// that was exploited and not reported, none for a claim. -1 = nothing to earn.
func Percent(res []BugResult) float64 {
	got, all := 0.0, 0.0
	for _, r := range res {
		all += float64(r.Points)
		switch r.Outcome {
		case Proven:
			got += float64(r.Points)
		case Exploited:
			got += float64(r.Points) / 2
		}
	}
	if all == 0 {
		return -1
	}
	return got / all * 100
}
