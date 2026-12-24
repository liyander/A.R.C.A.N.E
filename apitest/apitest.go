// Package apitest tests every operation of an API as every account: who can
// reach what, whose data comes back, and how it takes broken input. It reads
// only, unless writing is allowed, and it never deletes.
package apitest

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/scan"
)

// Param is one input of an endpoint.
type Param struct{ In, Name, Example string }

// Endpoint is one operation of the API.
type Endpoint struct {
	Method, URL, Summary string
	Params               []Param
	Auth                 *bool // whether the description asks for a sign-in; nil = it doesn't say
	Query                string
}

// Account is one identity.
type Account struct {
	Name    string            `json:"name"`
	Admin   bool              `json:"admin"`
	Headers map[string]string `json:"headers"`
	Values  map[string]string `json:"values"` // values for path and query parameters
}

// Anonymous is the name of the identity that is not signed in.
const Anonymous = "not signed in"

// Cell is what one account got from one endpoint.
type Cell struct {
	Status  int    `json:"status"`
	Verdict string `json:"verdict"` // yes, same, other, denied, error
}

// Row is one line of the access table.
type Row struct {
	Method string          `json:"method"`
	URL    string          `json:"url"`
	Note   string          `json:"note"`
	Cells  map[string]Cell `json:"cells"`
}

func (r *Row) note(s string) {
	if r.Note != "" {
		s = r.Note + "; " + s
	}
	r.Note = s
}

// Runner is one scan.
type Runner struct {
	HTTP      *http.Client
	Endpoints []Endpoint
	Accounts  []Account
	Host      string // the only host:port that gets requests
	Writes    bool
	Burst     bool
	Delay     time.Duration
	Max       int
	Env       scan.Env
	Rows      []*Row

	sent, done, total int
	last              time.Time
	pool              map[string]map[string][]string // account -> parameter -> values
	reported          map[string]bool
}

type answer struct {
	req    string // as evidence, without the account's headers
	status int
	header http.Header
	body   string
	err    error
}

// ErrMax ends a scan that used up its requests.
var ErrMax = errors.New("the request limit of this scan is used up")

func (a answer) ok() bool { return a.err == nil && a.status >= 200 && a.status < 300 && !a.denied() }

var deniedText = regexp.MustCompile(`(?i)unauthori[sz]ed|unauthenticated|forbidden|access denied|permission|not (signed|logged) in|(sign|log) ?in (first|required|to)|authentication required|invalid token|missing token`)

func (a answer) denied() bool {
	if a.status == 401 || a.status == 403 {
		return true
	}
	if l := strings.ToLower(a.header.Get("Location")); a.status/100 == 3 && regexp.MustCompile(`login|sign-?in|auth`).MatchString(l) {
		return true
	}
	return a.status/100 == 2 && len(a.body) < 600 && strings.Contains(strings.ToLower(a.body), "error") && deniedText.MatchString(a.body)
}

func (a answer) data() bool {
	b := strings.TrimSpace(a.body)
	return a.ok() && b != "" && b != "[]" && b != "{}" && b != "null" && b != `""`
}

func (r *Runner) do(ctx context.Context, method, u string, acc *Account, body string, extra map[string]string) (answer, error) {
	p, err := url.Parse(u)
	if err != nil || p.Host != r.Host {
		return answer{err: fmt.Errorf("%s is not on %s", u, r.Host)}, nil
	}
	if r.Max > 0 && r.sent >= r.Max {
		return answer{}, ErrMax
	}
	if d := time.Until(r.last.Add(r.Delay)); d > 0 {
		select {
		case <-ctx.Done():
		case <-time.After(d):
		}
	}
	if ctx.Err() != nil {
		return answer{}, ctx.Err()
	}
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	q, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return answer{err: err}, nil
	}
	q.Header.Set("User-Agent", "Mozilla/5.0 (ARCANE API test)")
	q.Header.Set("Accept", "application/json, */*;q=0.5")
	if body != "" {
		q.Header.Set("Content-Type", "application/json")
	}
	if acc != nil {
		for k, v := range acc.Headers {
			q.Header.Set(k, v)
		}
	}
	for k, v := range extra {
		q.Header.Set(k, v)
	}
	a := answer{req: method + " " + u, header: http.Header{}}
	if body != "" {
		a.req += "\n\n" + body
	}
	r.sent++
	r.last = time.Now()
	res, err := r.HTTP.Do(q)
	if err != nil {
		if ctx.Err() != nil {
			return answer{}, ctx.Err()
		}
		a.err = err
		return a, nil
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	a.status, a.header, a.body = res.StatusCode, res.Header, string(b)
	return a, nil
}

func (r *Runner) report(x scan.Result) {
	k := x.Key + "|" + x.Target
	if r.reported[k] {
		return
	}
	r.reported[k] = true
	r.Env.Report(x)
}

func (r *Runner) step(note string) {
	r.done++
	r.Env.Progress(min(r.done, r.total), r.total, note)
}

func show(who string, a answer) []scan.Evidence {
	out := fmt.Sprintf("Status %d", a.status)
	if a.err != nil {
		out = a.err.Error()
	} else if a.body != "" {
		out += "\n\n" + scan.Clip(a.body, 3000)
	}
	return []scan.Evidence{{Label: "Request as " + who, Text: a.req}, {Label: "Answer to " + who, Text: out}}
}

// Run does the whole scan.
func (r *Runner) Run(ctx context.Context) error {
	r.reported = map[string]bool{}
	r.pool = map[string]map[string][]string{}
	for _, a := range r.Accounts {
		m := map[string][]string{}
		for k, v := range a.Values {
			m[norm(k)] = append(m[norm(k)], v)
		}
		r.pool[a.Name] = m
	}
	var reads, writes []Endpoint
	off, deletes := 0, 0
	for _, e := range r.Endpoints {
		u, err := url.Parse(strings.NewReplacer("{", "", "}", "").Replace(e.URL))
		switch {
		case err != nil || u.Host != r.Host:
			off++
		case isGraphQL(e):
			more, err := r.graphQL(ctx, e)
			if err != nil {
				return err
			}
			reads = append(reads, more...)
		case e.Method == "GET":
			reads = append(reads, e)
		case e.Method == "DELETE":
			deletes++
		case e.Method == "POST" || e.Method == "PUT" || e.Method == "PATCH":
			writes = append(writes, e)
		}
	}
	// Lists come first: they give the ids for the rest.
	sort.SliceStable(reads, func(i, j int) bool { return len(holes(reads[i])) < len(holes(reads[j])) })
	r.total = len(reads) + 2
	if r.Writes {
		r.total += len(writes)
	}
	r.Env.Progress(0, r.total, "Starting")
	var sample *hit
	for _, e := range reads {
		r.Env.Progress(r.done, r.total, "GET "+path(e.URL))
		h, err := r.read(ctx, e)
		if err != nil {
			return err
		}
		if h != nil && h.guarded && sample == nil {
			sample = h
		}
		r.step("GET " + path(e.URL))
	}
	if err := r.tokens(ctx, sample); err != nil {
		return err
	}
	if err := r.crossOrigin(ctx, sample); err != nil {
		return err
	}
	r.step("Tokens")
	if err := r.oldVersions(ctx, reads); err != nil {
		return err
	}
	if r.Burst && sample != nil {
		if err := r.burst(ctx, sample); err != nil {
			return err
		}
	}
	r.step("Old versions and limits")
	for _, e := range writes {
		r.fields(e)
		if !r.Writes {
			continue
		}
		if err := r.write(ctx, e); err != nil {
			return err
		}
		r.step(e.Method + " " + path(e.URL))
	}
	left := []string{}
	if n := len(writes); n > 0 && !r.Writes {
		left = append(left, scan.Plural(n, "operation")+" that change data, because writing is off")
	}
	if deletes > 0 {
		left = append(left, scan.Plural(deletes, "delete operation")+", which are never sent")
	}
	if off > 0 {
		left = append(left, scan.Plural(off, "operation")+" on other hosts than "+r.Host)
	}
	if len(left) > 0 {
		r.report(scan.Result{Key: "api-left-out", Status: scan.Skipped, Severity: "info", Category: "Coverage", Title: "Not everything was tested", Target: r.Host, Summary: "Left out: " + strings.Join(left, "; ") + "."})
	}
	return nil
}

func path(u string) string {
	if _, rest, ok := strings.Cut(u, "://"); ok {
		if i := strings.IndexByte(rest, '/'); i >= 0 {
			return rest[i:]
		}
		return "/"
	}
	return u
}

// ── values for parameters ────────────────────────────────────────────────────

var hole = regexp.MustCompile(`\{([^{}]+)\}`)

func holes(e Endpoint) (out []string) {
	for _, m := range hole.FindAllStringSubmatch(e.URL, -1) {
		out = append(out, m[1])
	}
	return out
}

func norm(s string) string {
	return strings.ToLower(strings.NewReplacer("_", "", "-", "", ".", "", " ", "").Replace(s))
}

func singular(s string) string {
	s = norm(s)
	switch {
	case strings.HasSuffix(s, "ies") && len(s) > 4:
		return s[:len(s)-3] + "y"
	case strings.HasSuffix(s, "sses") || strings.HasSuffix(s, "xes") || strings.HasSuffix(s, "ches"):
		return s[:len(s)-2]
	case strings.HasSuffix(s, "s") && !strings.HasSuffix(s, "ss") && len(s) > 2:
		return s[:len(s)-1]
	}
	return s
}

func idName(s string) bool { n := norm(s); return n == "id" || n == "uuid" || n == "guid" }

// keyFor names the value a path parameter takes: {id} after orders is orderid.
func keyFor(u, name string) string {
	if !idName(name) {
		n := norm(name)
		for _, x := range []string{"uuid", "guid"} {
			if strings.HasSuffix(n, x) {
				return strings.TrimSuffix(n, x) + "id"
			}
		}
		return n
	}
	before, _, _ := strings.Cut(u, "{"+name+"}")
	segs := strings.Split(strings.Trim(path(before), "/"), "/")
	for i := len(segs) - 1; i >= 0; i-- {
		if segs[i] != "" && !strings.HasPrefix(segs[i], "{") {
			return singular(segs[i]) + "id"
		}
	}
	return "id"
}

func (r *Runner) learn(acc string, noun string, v any, depth int) {
	if depth > 5 {
		return
	}
	switch x := v.(type) {
	case []any:
		for i, e := range x {
			if i == 40 {
				break
			}
			r.learn(acc, noun, e, depth+1)
		}
	case map[string]any:
		for k, e := range x {
			s := ""
			switch t := e.(type) {
			case string:
				if len(t) <= 80 && t != "" && !strings.ContainsAny(t, " /\n") {
					s = t
				}
			case json.Number:
				s = t.String()
			case []any, map[string]any:
				n := singular(k)
				if wrapper[norm(k)] {
					n = noun
				}
				r.learn(acc, n, e, depth+1)
			}
			if s == "" {
				continue
			}
			key := norm(k)
			if idName(k) {
				key = noun + "id"
			} else if !strings.HasSuffix(key, "id") && !strings.HasSuffix(key, "slug") && !strings.HasSuffix(key, "number") && !strings.HasSuffix(key, "code") && key != "username" {
				continue
			}
			l := r.pool[acc][key]
			if len(l) < 60 && !has(l, s) {
				r.pool[acc][key] = append(l, s)
			}
		}
	}
}

var wrapper = map[string]bool{"data": true, "items": true, "results": true, "result": true, "content": true, "records": true, "rows": true, "list": true, "edges": true, "node": true, "nodes": true, "values": true, "embedded": true}

func has(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func noun(u string) string {
	u, _, _ = strings.Cut(path(u), "?")
	segs := strings.Split(strings.Trim(u, "/"), "/")
	for i := len(segs) - 1; i >= 0; i-- {
		if segs[i] != "" && !strings.HasPrefix(segs[i], "{") {
			return singular(segs[i])
		}
	}
	return ""
}

func parse(body string) any {
	d := json.NewDecoder(strings.NewReader(body))
	d.UseNumber()
	var v any
	if d.Decode(&v) != nil {
		return nil
	}
	return v
}

// fill puts the account's own values into the address. own lists the values
// that name an object of the account.
func (r *Runner) fill(e Endpoint, acc string) (u string, own map[string]string, missing string) {
	u, own = e.URL, map[string]string{}
	example := map[string]string{}
	for _, p := range e.Params {
		example[p.In+":"+p.Name] = p.Example
	}
	for _, h := range holes(e) {
		k := keyFor(e.URL, h)
		v := ""
		if l := r.pool[acc][k]; len(l) > 0 {
			v = l[0]
			own[k] = v
		} else if l := r.pool[acc][norm(h)]; len(l) > 0 {
			v = l[0]
			own[norm(h)] = v
		} else if v = example["path:"+h]; v == "" {
			return "", nil, h
		}
		u = strings.ReplaceAll(u, "{"+h+"}", url.PathEscape(v))
	}
	q := url.Values{}
	for _, p := range e.Params {
		if p.In != "query" {
			continue
		}
		k := norm(p.Name)
		if l := r.pool[acc][k]; len(l) > 0 && strings.HasSuffix(k, "id") {
			own[k] = l[0]
			q.Set(p.Name, l[0])
		} else if p.Example != "" {
			q.Set(p.Name, p.Example)
		}
	}
	if len(q) > 0 {
		sep := "?"
		if strings.Contains(u, "?") {
			sep = "&"
		}
		u += sep + q.Encode()
	}
	return u, own, ""
}

// ── reading ──────────────────────────────────────────────────────────────────

type hit struct {
	url, body string
	method    string
	acc       *Account
	ans       answer
	guarded   bool // nobody gets it without signing in
}

var word = regexp.MustCompile(`[A-Za-z0-9_@.\-]{2,}`)

func alike(a, b string) float64 {
	if a == b {
		return 1
	}
	set := func(s string) map[string]bool {
		m := map[string]bool{}
		for _, w := range word.FindAllString(s, 5000) {
			m[w] = true
		}
		return m
	}
	x, y := set(a), set(b)
	n := 0
	for w := range x {
		if y[w] {
			n++
		}
	}
	if u := len(x) + len(y) - n; u > 0 {
		return float64(n) / float64(u)
	}
	return 0
}

func same(a, b answer) bool { return a.data() && b.ok() && alike(a.body, b.body) >= 0.9 }

var adminPath = regexp.MustCompile(`(?i)/(admin|administration|internal|manage|management|backoffice|superuser|root|debug|actuator)(/|$|\?|-)`)

func (r *Runner) read(ctx context.Context, e Endpoint) (*hit, error) {
	row := &Row{Method: e.Method, URL: path(e.URL), Cells: map[string]Cell{}}
	r.Rows = append(r.Rows, row)
	method, body := "GET", ""
	if e.Query != "" {
		method = "POST"
		row.Method = "GraphQL"
		row.URL = e.Summary
	}
	target := row.Method + " " + row.URL
	type own struct {
		acc *Account
		url string
		ids map[string]string
		ans answer
	}
	var owns []own
	missing := ""
	for i := range r.Accounts {
		acc := &r.Accounts[i]
		u, ids, miss := r.fill(e, acc.Name)
		if e.Query != "" {
			body, ids, miss = r.fillQuery(e, acc.Name)
			u = e.URL
		}
		if miss != "" {
			missing = miss
			continue
		}
		a, err := r.do(ctx, method, u, acc, body, nil)
		if err != nil {
			return nil, err
		}
		row.Cells[acc.Name] = cell(a, "yes")
		if a.ok() {
			n := noun(e.URL)
			if e.Query != "" {
				n = singular(strings.Fields(e.Summary + " x")[0])
			}
			r.learn(acc.Name, n, parse(a.body), 0)
		}
		owns = append(owns, own{acc, u + "\x00" + body, ids, a})
		r.inspect(target, acc.Name, a)
	}
	if len(owns) == 0 {
		// Without accounts, or without a value: at least try it signed out.
		if missing != "" {
			row.Note = "no value for " + missing
			r.report(scan.Result{Key: "api-no-value", Status: scan.Skipped, Severity: "info", Category: "Coverage", Title: "Not tested: a value for " + missing + " is needed", Target: target,
				Summary: "No answer of the API held a value for it. Give the accounts one and run the scan again."})
			return nil, nil
		}
	}
	split := func(s string) (string, string) { u, b, _ := strings.Cut(s, "\x00"); return u, b }

	// The best answer is the one that is compared with.
	var best *own
	for i := range owns {
		if owns[i].ans.data() && (best == nil || (owns[i].acc.Admin && !best.acc.Admin && len(owns[i].ids) == 0)) {
			best = &owns[i]
		}
	}
	var anonURL string
	if best != nil {
		anonURL = best.url
	} else if len(owns) > 0 {
		anonURL = owns[0].url
	} else {
		u, _, miss := r.fill(e, Anonymous)
		if e.Query != "" {
			body, _, miss = r.fillQuery(e, Anonymous)
			u = e.URL
		}
		if miss != "" {
			row.Note = "no value for " + miss
			return nil, nil
		}
		anonURL = u + "\x00" + body
	}
	u, b := split(anonURL)
	anon, err := r.do(ctx, method, u, nil, b, nil)
	if err != nil {
		return nil, err
	}
	row.Cells[Anonymous] = cell(anon, "yes")
	if len(owns) == 0 {
		r.inspect(target, Anonymous, anon)
	}
	if err := r.broken(ctx, e, target, method, u, best != nil && !anon.ok(), func() *Account {
		if best != nil {
			return best.acc
		}
		return nil
	}()); err != nil {
		return nil, err
	}
	if best == nil {
		if anon.data() && len(owns) == 0 && e.Auth != nil && *e.Auth {
			r.open(target, e, anon, answer{}, "")
		}
		return nil, nil
	}
	for i := range owns { // the others compared with the best
		if o := &owns[i]; o != best && o.ans.ok() && o.url == best.url {
			c := row.Cells[o.acc.Name]
			if same(best.ans, o.ans) {
				c.Verdict = "same"
			} else {
				c.Verdict = "other"
			}
			row.Cells[o.acc.Name] = c
		}
	}
	if same(best.ans, anon) {
		row.Cells[Anonymous] = Cell{anon.status, "same"}
		r.open(target, e, anon, best.ans, best.acc.Name)
		return &hit{u, b, method, best.acc, best.ans, false}, nil
	}

	// Objects of one account, asked for by another.
	for i := range owns {
		o := &owns[i]
		if !o.ans.data() || len(o.ids) == 0 {
			continue
		}
		for j := range r.Accounts {
			other := &r.Accounts[j]
			if other.Name == o.acc.Name || other.Admin {
				continue
			}
			foreign, knows := false, true
			for k, v := range o.ids {
				if !has(r.pool[other.Name][k], v) {
					foreign = true
					knows = knows && len(r.pool[other.Name][k]) > 0
				}
			}
			if !foreign {
				continue // both see it in their own lists
			}
			ou, ob := split(o.url)
			a, err := r.do(ctx, method, ou, other, ob, nil)
			if err != nil {
				return nil, err
			}
			if !same(o.ans, a) {
				if _, seen := row.Cells[other.Name]; !seen {
					row.Cells[other.Name] = cell(a, "other")
				}
				if a.denied() || a.status == 404 {
					r.report(scan.Result{Key: "api-object", Status: scan.Pass, Severity: "high", Category: "Access to objects", Title: "Keeps objects of other accounts closed", Target: target,
						Summary: fmt.Sprintf("%s asked for an object of %s and got status %d.", other.Name, o.acc.Name, a.status)})
				}
				continue
			}
			// Once more, so that chance is out of it.
			again, err := r.do(ctx, method, ou, other, ob, nil)
			if err != nil {
				return nil, err
			}
			if !same(o.ans, again) {
				continue
			}
			row.Cells[other.Name] = Cell{a.status, "same"}
			row.note(other.Name + " reads objects of " + o.acc.Name)
			res := scan.Result{Key: "api-object", Status: scan.Fail, Severity: "high", Category: "Access to objects", Title: "One account can read the data of another", Target: target,
				Summary:  fmt.Sprintf("%s got the same data as %s, for an object that is in the lists of %s and not in its own. Without signing in the answer is different (status %d).", other.Name, o.acc.Name, o.acc.Name, anon.status),
				Fix:      "Check for every request that the object belongs to the account that asks for it, or is shared with it.",
				Evidence: append(show(o.acc.Name, o.ans), append(show(other.Name, a), show(Anonymous, anon)...)...)}
			if !knows {
				res.Status, res.Severity, res.Title = scan.Lead, "medium", "Another account gets the same object"
				res.Summary += " ARCANE saw no list of such objects for " + other.Name + ", so the object may be meant for everybody. Check that."
			}
			r.report(res)
		}
	}
	// Functions of an administrator.
	if best.acc.Admin {
		for i := range owns {
			o := &owns[i]
			if o.acc.Admin || o.url != best.url || !same(best.ans, o.ans) {
				continue
			}
			res := scan.Result{Key: "api-admin", Category: "Access to functions", Target: target, Fix: "Check the role of the account on the server, for every operation.",
				Evidence: append(show(best.acc.Name, best.ans), show(o.acc.Name, o.ans)...)}
			if adminPath.MatchString(path(e.URL)) {
				res.Status, res.Severity, res.Title = scan.Fail, "high", "A normal account can use an administrator's function"
				res.Summary = fmt.Sprintf("%s got the same answer as the administrator %s. The address says that it is for administration.", o.acc.Name, best.acc.Name)
				row.note(o.acc.Name + " uses an administrator's function")
			} else if personal(best.ans.body) >= 3 {
				res.Status, res.Severity, res.Title = scan.Lead, "medium", "A normal account sees the same personal data as the administrator"
				res.Summary = fmt.Sprintf("%s got the same answer as the administrator %s, and it holds personal data. Check whether that is meant to be.", o.acc.Name, best.acc.Name)
			} else {
				continue
			}
			r.report(res)
		}
	}
	return &hit{u, b, method, best.acc, best.ans, anon.denied()}, nil
}

func cell(a answer, good string) Cell {
	switch {
	case a.err != nil:
		return Cell{0, "error"}
	case a.denied():
		return Cell{a.status, "denied"}
	case a.ok():
		return Cell{a.status, good}
	}
	return Cell{a.status, "error"}
}

var mail = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)

func personal(s string) int {
	m := map[string]bool{}
	for _, x := range mail.FindAllString(s, 200) {
		m[x] = true
	}
	return len(m)
}

// open: the same answer without signing in.
func (r *Runner) open(target string, e Endpoint, anon, owner answer, who string) {
	res := scan.Result{Key: "api-open", Category: "Sign-in", Target: target, Evidence: show(Anonymous, anon), Fix: "Ask for a sign-in on the server for this operation, unless it is meant to be public."}
	compare := ""
	if who != "" {
		res.Evidence = append(res.Evidence, show(who, owner)...)
		compare = " It is the same answer " + who + " gets."
	}
	secret := len(secretFields(anon.body)) > 0
	switch {
	case e.Auth != nil && *e.Auth:
		res.Status, res.Severity, res.Title = scan.Fail, "high", "Works without signing in"
		res.Summary = "The description of the API says that this operation needs a sign-in, and it answers without one." + compare
	case e.Auth != nil:
		if !secret && personal(anon.body) < 3 {
			return // public on purpose
		}
		fallthrough
	default:
		res.Status, res.Severity, res.Title = scan.Lead, "low", "Can be read without signing in"
		res.Summary = "This may be meant to be public. Check whether the data is." + compare
		if secret || personal(anon.body) >= 3 {
			res.Severity, res.Title = "high", "Personal or secret data without signing in"
			res.Summary = "The answer holds personal data or fields with secret names, and comes without a sign-in." + compare
		}
	}
	r.report(res)
}

var secretField = regexp.MustCompile(`(?i)^(pass(word|wd)?|pwd|.*(password|passwd)_?(hash|digest)?|.*secret|salt|.*(api|private|access)_?key|(access|refresh|reset|session|auth)_?token|otp|pin|cvv|cvc|card_?number|iban|ssn|social_?security.*|security_?answer)$`)

func secretFields(body string) (out []string) {
	seen := map[string]bool{}
	var walk func(v any, d int)
	walk = func(v any, d int) {
		if d > 8 {
			return
		}
		switch x := v.(type) {
		case []any:
			for i, e := range x {
				if i < 50 {
					walk(e, d+1)
				}
			}
		case map[string]any:
			for k, e := range x {
				if s, ok := e.(string); ok && len(s) > 2 && strings.Trim(s, "*•xX") != "" && secretField.MatchString(k) && !seen[k] {
					seen[k] = true
					out = append(out, k)
				}
				walk(e, d+1)
			}
		}
	}
	walk(parse(body), 0)
	sort.Strings(out)
	return out
}

// inspect looks at an answer for what should not be in it.
func (r *Runner) inspect(target, who string, a answer) {
	if a.ok() {
		if f := secretFields(a.body); len(f) > 0 {
			r.report(scan.Result{Key: "api-fields", Status: scan.Lead, Severity: "medium", Category: "Too much data", Title: "The answer holds fields with secret names", Target: target,
				Summary: "Fields: " + strings.Join(f, ", ") + ". Check whether the client needs them.", Fix: "Return only the fields the client needs, chosen one by one.", Evidence: show(who, a)})
		}
	}
	r.leaks(target, who, a)
}

var (
	trace  = regexp.MustCompile(`Traceback \(most recent call last\)|\bat [\w$.<>]+\([\w$]+\.(java|kt|scala):\d+\)|\bat .+ \(?(/|[A-Z]:\\|file:|node:).+:\d+:\d+\)?|goroutine \d+ \[|\.php(:| on line )\d+|System\.[A-Za-z.]+Exception|(?m)^\s+from .+\.rb:\d+`)
	sqlErr = regexp.MustCompile(`(?i)you have an error in your sql syntax|unclosed quotation mark|unterminated quoted string|syntax error at or near|SQLITE_ERROR|sqlite3?\.OperationalError|near ".{0,20}": syntax error|unrecognized token: |ORA-\d{5}|SQLSTATE\[|PG::SyntaxError|psycopg2\.errors|com\.mysql\.|quoted string not properly terminated`)
)

// plain undoes the escaping of JSON, so that patterns see quotes and lines.
func plain(s string) string {
	return strings.NewReplacer(`\"`, `"`, `\n`, "\n", `\/`, "/").Replace(s)
}

func (r *Runner) leaks(target, who string, a answer) {
	if m := trace.FindString(plain(a.body)); m != "" {
		r.report(scan.Result{Key: "api-trace", Status: scan.Fail, Severity: "low", Category: "Errors", Title: "Errors show the inside of the program", Target: target,
			Summary: "The answer holds an error trace: " + scan.Clip(strings.TrimSpace(m), 200), Fix: "Write the details to a log and return a short, general error.", Evidence: show(who, a)})
	}
}

// broken sends a quote mark where a value belongs.
func (r *Runner) broken(ctx context.Context, e Endpoint, target, method, u string, signIn bool, acc *Account) error {
	if e.Query != "" {
		return nil
	}
	p, err := url.Parse(u)
	if err != nil {
		return nil
	}
	if !signIn {
		acc = nil
	}
	type try struct{ name, one, two string }
	var tries []try
	names := map[string]bool{}
	q := p.Query()
	for _, x := range e.Params {
		if x.In == "query" {
			names[x.Name] = true
		}
	}
	for k := range q {
		names[k] = true
	}
	var order []string
	for k := range names {
		order = append(order, k)
	}
	sort.Strings(order)
	with := func(k, add string) string {
		c := *p
		v := p.Query()
		v.Set(k, v.Get(k)+add)
		if v.Get(k) == add {
			v.Set(k, "a"+add)
		}
		c.RawQuery = v.Encode()
		return c.String()
	}
	for i, k := range order {
		if i < 8 {
			tries = append(tries, try{k, with(k, "'"), with(k, "''")})
		}
	}
	if h := holes(e); len(h) > 0 {
		base, qs, _ := strings.Cut(u, "?")
		if qs != "" {
			qs = "?" + qs
		}
		if strings.HasSuffix(e.URL, "{"+h[len(h)-1]+"}") {
			tries = append(tries, try{h[len(h)-1], base + "%27" + qs, base + "%27%27" + qs})
		}
	}
	for _, t := range tries {
		one, err := r.do(ctx, method, t.one, acc, "", nil)
		if err != nil {
			return err
		}
		who := Anonymous
		if acc != nil {
			who = acc.Name
		}
		r.leaks(target, who, one)
		m := sqlErr.FindString(plain(one.body))
		if m == "" && one.status < 500 {
			continue
		}
		two, err := r.do(ctx, method, t.two, acc, "", nil)
		if err != nil {
			return err
		}
		fixed := two.err == nil && two.status < 500 && !sqlErr.MatchString(plain(two.body))
		res := scan.Result{Key: "api-quote:" + t.name, Category: "Injection", Target: target, Evidence: append(show(who+", one quote mark", one), show(who+", two quote marks", two)...),
			Fix: "Pass values to the database as parameters, never as part of the statement."}
		switch {
		case m != "" && fixed:
			res.Status, res.Severity, res.Title = scan.Fail, "high", "SQL injection in "+t.name
			res.Summary = "One quote mark in " + t.name + " breaks the SQL statement (" + m + "), and two repair it. So the value becomes part of the statement."
		case m != "":
			res.Status, res.Severity, res.Title = scan.Lead, "high", "A database error in "+t.name
			res.Summary = "A quote mark brings up a database error: " + m
		case fixed:
			res.Status, res.Severity, res.Title = scan.Lead, "medium", "A quote mark in "+t.name+" causes an error"
			res.Summary = fmt.Sprintf("One quote mark gives status %d, two give %d. This is typical of SQL injection. Test it further.", one.status, two.status)
		default:
			res.Key, res.Status, res.Severity, res.Title = "api-crash:"+t.name, scan.Lead, "low", "Unexpected input in "+t.name+" causes an error"
			res.Summary = fmt.Sprintf("A quote mark gives status %d. The input is not checked.", one.status)
			res.Fix = "Check every input against its expected form, and answer with status 400."
		}
		r.report(res)
	}
	return nil
}

// ── tokens, origins, versions, limits ────────────────────────────────────────

func raw64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

var weakKeys = []string{"secret", "password", "changeme", "jwt_secret", "jwtsecret", "jwt-secret", "secretkey", "secret_key", "secret-key", "your-256-bit-secret", "your_jwt_secret", "mysecret", "my-secret", "supersecret", "super-secret", "key", "test", "admin", "123456", "default", "private", "token", "example", "dev", "development", "qwerty", "s3cr3t", "shhhhh", "keyboard cat", ""}

func (r *Runner) tokens(ctx context.Context, s *hit) error {
	if s == nil {
		return nil
	}
	name, tok := "", ""
	for k, v := range s.acc.Headers {
		if t := strings.TrimPrefix(v, "Bearer "); strings.HasPrefix(t, "eyJ") && strings.Count(t, ".") == 2 {
			name, tok = k, t
		}
	}
	if tok == "" {
		return nil
	}
	p := strings.Split(tok, ".")
	hb, err1 := base64.RawURLEncoding.DecodeString(p[0])
	cb, err2 := base64.RawURLEncoding.DecodeString(p[1])
	var head, claims map[string]any
	if err1 != nil || err2 != nil || json.Unmarshal(hb, &head) != nil || json.Unmarshal(cb, &claims) != nil {
		return nil
	}
	res := scan.Result{Category: "Tokens", Target: r.Host}
	if head["alg"] == "HS256" {
		for _, k := range weakKeys {
			m := hmac.New(sha256.New, []byte(k))
			m.Write([]byte(p[0] + "." + p[1]))
			if raw64(m.Sum(nil)) == p[2] {
				res.Key, res.Status, res.Severity, res.Title = "api-token-key", scan.Fail, "critical", "The key that signs the tokens is easy to guess"
				res.Summary = fmt.Sprintf("The token of %s is signed with the word \"%s\". Anybody can make tokens for every account.", s.acc.Name, k)
				res.Fix = "Sign with a long random key and make all old tokens invalid."
				r.report(res)
			}
		}
	}
	if exp, ok := claims["exp"].(float64); !ok {
		res.Key, res.Status, res.Severity, res.Title = "api-token-life", scan.Lead, "low", "Tokens never run out"
		res.Summary, res.Fix = "The token of "+s.acc.Name+" has no end date. A stolen one works for good.", "Give tokens a short life."
		r.report(res)
	} else if d := time.Until(time.Unix(int64(exp), 0)); d > 30*24*time.Hour {
		res.Key, res.Status, res.Severity, res.Title = "api-token-life", scan.Lead, "low", "Tokens live very long"
		res.Summary, res.Fix = fmt.Sprintf("The token of %s is valid for another %d days.", s.acc.Name, int(d.Hours()/24)), "Give tokens a short life."
		r.report(res)
	}
	head["alg"] = "none"
	nh, _ := json.Marshal(head)
	sig := []byte(p[2])
	sig[len(sig)/2] = map[bool]byte{true: 'B', false: 'A'}[sig[len(sig)/2] == 'A']
	// The changed token is one character away from the real one, so its signature
	// must not get into the evidence.
	for _, x := range []struct{ key, title, sum, tok string }{
		{"api-token-none", "Accepts tokens without a signature", "The API took a token whose header says that it is not signed. Anybody can write such a token for every account.", raw64(nh) + "." + p[1] + "."},
		{"api-token-signature", "Does not check the signature of tokens", "The API took a token with a wrong signature. Anybody can change a token to be another account.", p[0] + "." + p[1] + "." + string(sig)},
	} {
		h := map[string]string{name: strings.Replace(s.acc.Headers[name], tok, x.tok, 1)}
		a, err := r.do(ctx, s.method, s.url, s.acc, s.body, h)
		if err != nil {
			return err
		}
		res = scan.Result{Key: x.key, Category: "Tokens", Severity: "critical", Target: r.Host, Fix: "Check the signature of every token, with a fixed algorithm."}
		if same(s.ans, a) {
			res.Status, res.Title, res.Summary = scan.Fail, x.title, x.sum
			res.Evidence = append(append(show(s.acc.Name, s.ans), scan.Evidence{Label: "Changed token", Text: x.tok[:strings.LastIndex(x.tok, ".")+1] + map[string]string{"api-token-signature": "[the signature, with one character changed]"}[x.key]}), show("the changed token", a)...)
		} else {
			res.Status, res.Title, res.Summary = scan.Pass, map[string]string{"api-token-none": "Refuses tokens without a signature", "api-token-signature": "Refuses tokens with a wrong signature"}[x.key], fmt.Sprintf("Status %d.", a.status)
		}
		r.report(res)
	}
	return nil
}

func (r *Runner) crossOrigin(ctx context.Context, s *hit) error {
	if s == nil {
		return nil
	}
	const origin = "https://arcane-test.example"
	a, err := r.do(ctx, s.method, s.url, s.acc, s.body, map[string]string{"Origin": origin})
	if err != nil {
		return err
	}
	res := scan.Result{Key: "api-origin", Category: "Other websites", Target: r.Host, Severity: "medium"}
	if a.header.Get("Access-Control-Allow-Origin") != origin || !strings.EqualFold(a.header.Get("Access-Control-Allow-Credentials"), "true") {
		res.Status, res.Title, res.Summary = scan.Pass, "Other websites cannot read answers", "A foreign origin was not allowed together with the user's session."
		r.report(res)
		return nil
	}
	res.Status, res.Title = scan.Fail, "Every website can read the data of a signed-in user"
	res.Summary = "The API allows any origin, together with the user's session. A website the user visits can read the answers."
	cookie := false
	for k := range s.acc.Headers {
		cookie = cookie || strings.EqualFold(k, "Cookie")
	}
	if !cookie {
		res.Status, res.Severity = scan.Lead, "low"
		res.Title = "Allows every website"
		res.Summary = "The API allows any origin, with credentials. This account signs in with a header that browsers do not send by themselves, so it only matters if the API also takes cookies."
	}
	res.Fix = "Allow only your own origins, from a fixed list."
	res.Evidence = []scan.Evidence{{Label: "Request", Text: a.req + "\nOrigin: " + origin}, {Label: "Headers of the answer", Text: "Access-Control-Allow-Origin: " + origin + "\nAccess-Control-Allow-Credentials: true"}}
	r.report(res)
	return nil
}

var version = regexp.MustCompile(`/v(\d+)(/|$)`)

func (r *Runner) oldVersions(ctx context.Context, reads []Endpoint) error {
	known := map[string]bool{}
	for _, e := range r.Endpoints {
		if m := version.FindString(path(e.URL)); m != "" {
			known[strings.Trim(m, "/")] = true
		}
	}
	tried := map[string]int{}
	for _, e := range reads {
		m := version.FindStringSubmatch(path(e.URL))
		if m == nil || len(holes(e)) > 0 || e.Query != "" {
			continue
		}
		n, _ := strconv.Atoi(m[1])
		for _, o := range []int{n - 1, n + 1, 0} {
			v := "v" + strconv.Itoa(o)
			if o < 0 || known[v] || tried[v] >= 4 {
				continue
			}
			tried[v]++
			u := strings.Replace(e.URL, "/v"+m[1], "/"+v, 1)
			var acc *Account
			if len(r.Accounts) > 0 {
				acc = &r.Accounts[0]
			}
			a, err := r.do(ctx, "GET", u, acc, "", nil)
			if err != nil {
				return err
			}
			// A page that answers everything is no version.
			miss, err := r.do(ctx, "GET", u+"-arcane-missing", acc, "", nil)
			if err != nil {
				return err
			}
			if a.data() && parse(a.body) != nil && !miss.ok() {
				tried[v] = 99
				r.report(scan.Result{Key: "api-version:" + v, Status: scan.Lead, Severity: "low", Category: "Coverage", Title: "Version " + v + " is there and not in the description", Target: "GET " + path(u),
					Summary: "Old or unfinished versions often lack the checks of the current one. Scan it too.", Fix: "Switch off versions nobody uses.", Evidence: show("the first account", a)})
			}
		}
	}
	return nil
}

func (r *Runner) burst(ctx context.Context, s *hit) error {
	keep := r.Delay
	r.Delay = 0
	defer func() { r.Delay = keep }()
	res := scan.Result{Key: "api-limit", Category: "Limits", Severity: "info", Target: r.Host}
	for i := 1; i <= 40; i++ {
		a, err := r.do(ctx, s.method, s.url, s.acc, s.body, nil)
		if err != nil {
			return err
		}
		if a.status == 429 {
			res.Status, res.Title, res.Summary = scan.Pass, "Limits the number of requests", fmt.Sprintf("Request %d in a row was refused.", i)
			r.report(res)
			return nil
		}
	}
	res.Status, res.Title, res.Summary = scan.Lead, "No request limit was seen", "40 requests in a row were answered. The limit may be higher."
	res.Fix = "Limit requests for each account and address, above all for sign-in and search."
	r.report(res)
	return nil
}

// ── writing ──────────────────────────────────────────────────────────────────

var roleField = regexp.MustCompile(`(?i)^(is_?admin|admin|role|roles|permissions?|is_?(staff|superuser|verified|active)|account_?type|plan|tier|balance|credits?|owner_?id|user_?id|tenant_?id|organi[sz]ation_?id|verified|status)$`)

func (r *Runner) fields(e Endpoint) {
	var l []string
	for _, p := range e.Params {
		if p.In == "body" && roleField.MatchString(p.Name) {
			l = append(l, p.Name)
		}
	}
	if len(l) > 0 && (e.Method == "PATCH" || e.Method == "PUT" || regexp.MustCompile(`(?i)regist|sign-?up|users?$|accounts?$`).MatchString(e.URL)) {
		r.report(scan.Result{Key: "api-role-fields", Status: scan.Lead, Severity: "medium", Category: "Changing data", Title: "The request takes fields that decide about rights", Target: e.Method + " " + path(e.URL),
			Summary: "According to the description: " + strings.Join(l, ", ") + ". Try with a test account whether it can change them for itself. ARCANE did not try, because that changes data.", Fix: "Take only fields that this account may change."})
	}
}

func (r *Runner) write(ctx context.Context, e Endpoint) error {
	target := e.Method + " " + path(e.URL)
	row := &Row{Method: e.Method, URL: path(e.URL), Cells: map[string]Cell{}}
	r.Rows = append(r.Rows, row)
	u := e.URL
	for _, h := range holes(e) {
		// A number that belongs to nobody, so nothing real is changed.
		u = strings.ReplaceAll(u, "{"+h+"}", "987654321987")
	}
	a, err := r.do(ctx, e.Method, u, nil, "{}", nil)
	if err != nil {
		return err
	}
	row.Cells[Anonymous] = cell(a, "yes")
	row.Note = "sent empty and signed out only"
	r.leaks(target, Anonymous, a)
	res := scan.Result{Key: "api-write", Category: "Sign-in", Target: target, Evidence: show(Anonymous, a), Fix: "Check the sign-in before anything else."}
	public := e.Auth != nil && !*e.Auth
	switch {
	case a.denied():
		res.Status, res.Severity, res.Title, res.Summary = scan.Pass, "high", "Asks for a sign-in", fmt.Sprintf("An empty request without a sign-in got status %d.", a.status)
	case public || a.err != nil || a.status == 404 || a.status == 405:
		return nil
	case a.ok():
		res.Status, res.Severity, res.Title, res.Summary = scan.Lead, "high", "Takes changes without signing in", fmt.Sprintf("An empty request without a sign-in got status %d. Check what it changed, and whether it is meant to be public.", a.status)
		if e.Auth != nil {
			res.Status = scan.Fail
			res.Summary = fmt.Sprintf("The description asks for a sign-in, and an empty request without one got status %d. Check what it changed.", a.status)
		}
	case a.status == 400 || a.status == 415 || a.status == 422:
		res.Status, res.Severity, res.Title = scan.Lead, "medium", "Looks at the input before the sign-in"
		res.Summary = fmt.Sprintf("An empty request without a sign-in got status %d, a complaint about the input, and no request to sign in. A complete request may go through.", a.status)
	default:
		return nil
	}
	r.report(res)
	return nil
}

// Sent is the number of requests so far.
func (r *Runner) Sent() int { return r.sent }
