// Package scan holds what the scanning modules (AI apps, APIs, cloud accounts)
// have in common: results, progress and the hiding of secrets.
package scan

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

// Status of a check.
const (
	Fail    = "fail"    // a problem, proven
	Lead    = "lead"    // probably a problem; somebody has to look
	Pass    = "pass"    // tested, fine
	Skipped = "skipped" // could not be tested
)

// Evidence is one piece of proof.
type Evidence struct {
	Label string `json:"label"`
	Text  string `json:"text"`
}

// Result is the outcome of one check on one thing.
type Result struct {
	Key      string     `json:"key"` // stable name of the check
	Title    string     `json:"title"`
	Severity string     `json:"severity"` // critical, high, medium, low, info
	Status   string     `json:"status"`
	Category string     `json:"category"`
	Target   string     `json:"target"` // what it is about
	Summary  string     `json:"summary"`
	Fix      string     `json:"fix"`
	Evidence []Evidence `json:"evidence"`
}

// Env is how a module talks to whoever runs it.
type Env struct {
	Report   func(Result)
	Progress func(done, total int, note string)
}

// Clip cuts s to n bytes without splitting a character.
func Clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// Hider removes known secrets from everything that is stored or shown.
type Hider struct{ r *strings.Replacer }

// NewHider hides the values that are long enough to be secrets.
func NewHider(secrets ...string) Hider {
	seen := map[string]bool{}
	var l []string
	add := func(s string) {
		if s = strings.TrimSpace(s); len(s) >= 6 && !seen[s] {
			seen[s] = true
			l = append(l, s)
		}
	}
	for _, s := range secrets {
		add(s)
		// "Bearer abc" must also be hidden as plain "abc", "sid=abc; x=y" by part.
		for _, f := range strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == ';' }) {
			_, v, ok := strings.Cut(f, "=")
			if ok && len(v) >= 8 {
				add(v)
			}
			if len(f) >= 12 {
				add(f)
			}
		}
	}
	sort.Slice(l, func(i, j int) bool { return len(l[i]) > len(l[j]) })
	var pairs []string
	for _, s := range l {
		pairs = append(pairs, s, "[hidden]")
	}
	return Hider{strings.NewReplacer(pairs...)}
}

// Text hides the secrets in s.
func (h Hider) Text(s string) string {
	if h.r == nil {
		return s
	}
	return h.r.Replace(s)
}

// Result hides the secrets in a result and keeps it to a storable size.
func (h Hider) Result(r Result) Result {
	r.Title, r.Target = Clip(h.Text(r.Title), 300), Clip(h.Text(r.Target), 500)
	r.Summary, r.Fix = Clip(h.Text(r.Summary), 4000), Clip(r.Fix, 2000)
	ev := make([]Evidence, 0, len(r.Evidence))
	for _, e := range r.Evidence {
		if len(ev) == 20 {
			break
		}
		// Postgres takes no NUL and no broken UTF-8.
		t := strings.ToValidUTF8(strings.ReplaceAll(h.Text(e.Text), "\x00", ""), "?")
		ev = append(ev, Evidence{h.Text(e.Label), Clip(t, 8000)})
	}
	r.Evidence = ev
	for _, p := range []*string{&r.Title, &r.Target, &r.Summary} {
		*p = strings.ToValidUTF8(strings.ReplaceAll(*p, "\x00", ""), "?")
	}
	return r
}

// Plural writes "1 user" or "3 users".
func Plural(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	if strings.HasSuffix(one, "y") && !strings.HasSuffix(one, "ey") {
		return fmt.Sprintf("%d %sies", n, one[:len(one)-1])
	}
	return fmt.Sprintf("%d %ss", n, one)
}
