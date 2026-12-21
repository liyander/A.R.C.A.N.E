package server

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// Coverage map: which endpoint of a task was tested for which bug class, so
// the planner can aim at what is left instead of re-testing the login page.
// Race tester: send many copies of one request at the same instant.

// ── coverage ─────────────────────────────────────────────────────────────────

// EndpointCoverage is one endpoint row of the map.
type EndpointCoverage struct {
	db.TaskEndpoint
	Tested    map[string]string `json:"tested"`    // class -> status
	Suggested []string          `json:"suggested"` // classes worth trying, from the parameters
	Untested  []string          `json:"untested"`  // suggested classes not tried yet
}

var numSeg = regexp.MustCompile(`/\d+(/|$)`)

var templSeg = regexp.MustCompile(`(\{[^/}]+\}|%7B[^/]*?%7D|:[A-Za-z_][A-Za-z0-9_]*)`)

// suggestClasses guesses which bug classes an endpoint invites from its
// method, path and parameter names.
func suggestClasses(e db.TaskEndpoint) []string {
	set := map[string]bool{}
	path := strings.ToLower(e.URL)
	if u, err := url.Parse(e.URL); err == nil {
		path = strings.ToLower(u.Path)
	}
	names := make([]string, 0, len(e.ParamNames))
	for _, n := range e.ParamNames {
		names = append(names, strings.ToLower(n))
	}
	has := func(words ...string) bool {
		for _, n := range names {
			for _, w := range words {
				if n == w || strings.HasSuffix(n, "_"+w) || strings.HasSuffix(n, w) && len(w) > 3 {
					return true
				}
			}
		}
		return false
	}
	if templSeg.MatchString(e.URL) || has("id", "uid", "user", "account", "order", "invoice", "owner", "uuid") || numSeg.MatchString(path) {
		set["access_control"] = true
	}
	if has("url", "uri", "link", "callback", "webhook", "redirect", "next", "return", "dest", "target", "image", "feed") {
		set["ssrf"] = true
		set["open_redirect"] = true
	}
	if has("file", "path", "filename", "dir", "template", "page", "doc", "download") {
		set["path_traversal"] = true
	}
	if has("q", "query", "search", "filter", "sort", "order", "name", "where", "keyword") {
		set["sqli"] = true
	}
	if has("q", "query", "search", "name", "comment", "message", "title", "bio", "description", "text", "html") {
		set["xss"] = true
	}
	if has("cmd", "exec", "command", "host", "ip", "ping") {
		set["command_injection"] = true
	}
	if strings.Contains(path, "login") || strings.Contains(path, "auth") || strings.Contains(path, "token") || strings.Contains(path, "password") || strings.Contains(path, "reset") {
		set["authentication"] = true
	}
	if strings.Contains(path, "graphql") {
		set["graphql"] = true
		set["access_control"] = true
	}
	if e.Method != "GET" && e.Method != "HEAD" && e.Method != "OPTIONS" {
		if strings.Contains(path, "redeem") || strings.Contains(path, "coupon") || strings.Contains(path, "transfer") || strings.Contains(path, "vote") ||
			strings.Contains(path, "checkout") || strings.Contains(path, "withdraw") || strings.Contains(path, "invite") || strings.Contains(path, "like") {
			set["race_condition"] = true
		}
		if has("role", "is_admin", "admin", "permissions", "plan", "price", "balance") {
			set["mass_assignment"] = true
		}
	}
	if strings.Contains(path, "upload") || has("upload", "avatar", "attachment") {
		set["file_upload"] = true
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// coverageMatcher maps a recorded URL onto an endpoint, including templated
// paths such as /users/{id} recorded as /users/42.
type coverageMatcher struct {
	exact map[string]int // method + " " + url -> index
	templ []struct {
		method string
		re     *regexp.Regexp
		idx    int
	}
}

func newCoverageMatcher(eps []db.TaskEndpoint) *coverageMatcher {
	m := &coverageMatcher{exact: map[string]int{}}
	for i, e := range eps {
		u := db.CoverageURL(e.URL)
		m.exact[e.Method+" "+u] = i
		if templSeg.MatchString(u) {
			parts := templSeg.Split(u, -1)
			for j := range parts {
				parts[j] = regexp.QuoteMeta(parts[j])
			}
			if re, err := regexp.Compile("^" + strings.Join(parts, "[^/]+") + "$"); err == nil {
				m.templ = append(m.templ, struct {
					method string
					re     *regexp.Regexp
					idx    int
				}{e.Method, re, i})
			}
		}
	}
	return m
}

func (m *coverageMatcher) find(method, u string) int {
	if i, ok := m.exact[method+" "+u]; ok {
		return i
	}
	for _, t := range m.templ {
		if t.method == method && t.re.MatchString(u) {
			return t.idx
		}
	}
	return -1
}

// coverageMap builds the endpoint × class map of a task. Coverage on URLs
// that are not endpoint assets is returned separately.
func (s *Server) coverageMap(taskID int64) ([]EndpointCoverage, []db.CoverageEntry, error) {
	eps, err := s.m.pg.TaskEndpoints(taskID, 3000)
	if err != nil {
		return nil, nil, err
	}
	cov, err := s.m.pg.ListCoverage(taskID)
	if err != nil {
		return nil, nil, err
	}
	rows := make([]EndpointCoverage, len(eps))
	for i, e := range eps {
		rows[i] = EndpointCoverage{TaskEndpoint: e, Tested: map[string]string{}, Suggested: suggestClasses(e)}
	}
	m := newCoverageMatcher(eps)
	var other []db.CoverageEntry
	for _, c := range cov {
		i := m.find(c.Method, c.URL)
		if i < 0 {
			other = append(other, c)
			continue
		}
		// A vulnerable result outranks later "tried" notes on another concrete URL.
		if prev := rows[i].Tested[c.VulnClass]; prev == "vulnerable" {
			continue
		}
		rows[i].Tested[c.VulnClass] = c.Status
	}
	for i := range rows {
		rows[i].Untested = []string{}
		for _, c := range rows[i].Suggested {
			if _, ok := rows[i].Tested[c]; !ok {
				rows[i].Untested = append(rows[i].Untested, c)
			}
		}
	}
	return rows, other, nil
}

func (s *Server) coverageMapAPI(w http.ResponseWriter, r *http.Request) {
	if s.pg(w) == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad task id")
		return
	}
	rows, other, err := s.coverageMap(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if other == nil {
		other = []db.CoverageEntry{}
	}
	writeJSON(w, 200, map[string]any{"endpoints": rows, "other": other})
}

func (s *Server) toolRecordCoverage() actool.CoreTool {
	return wrTool("record_coverage",
		"Record that you tested an endpoint for a bug class, whatever the outcome, so other workers and the planner do not repeat it. "+
			"Call it after each real test: status tried (tested, no conclusion), vulnerable, not_vulnerable, or blocked (WAF, auth, rate limit). "+
			"Classes: sqli, xss, access_control, ssrf, open_redirect, path_traversal, command_injection, authentication, race_condition, mass_assignment, file_upload, graphql, or your own.",
		objSchema(map[string]any{
			"method":     strParam("HTTP method"),
			"url":        strParam("Endpoint URL (query string is ignored)"),
			"vuln_class": strParam("Bug class tested"),
			"status":     map[string]any{"type": "string", "enum": []string{"tried", "vulnerable", "not_vulnerable", "blocked"}},
			"note":       strParam("One line: what you sent and what happened"),
		}, "url", "vuln_class", "status"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			tid := toolTaskID(ctx)
			if tid <= 0 {
				return actool.Errorf("record_coverage only works inside a task"), nil
			}
			var e db.CoverageEntry
			if err := json.Unmarshal(in, &e); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			e.TaskID = tid
			e.Note = clip(e.Note, 500)
			e.Worker = aiActor(ctx)
			if err := s.m.pg.RecordCoverage(&e); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("recorded %s %s: %s %s", e.Method, e.URL, e.VulnClass, e.Status)), nil
		})
}

func (s *Server) toolCoverageGaps() actool.CoreTool {
	return roTool("coverage_gaps",
		"Show what has not been tested yet in a task: endpoints with no tests at all, and endpoints whose likely bug classes (from their parameters) were not tried. "+
			"Use it to plan the next intents instead of re-testing covered ground.",
		objSchema(map[string]any{
			"task_id":    intParam("Task; defaults to the current one"),
			"vuln_class": strParam("Only endpoints not yet tested for this class"),
			"limit":      intParam("Default 40"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID    json.RawMessage `json:"task_id"`
				VulnClass string          `json:"vuln_class"`
				Limit     int             `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			tid := parseProfileID(a.TaskID)
			if tid <= 0 {
				tid = toolTaskID(ctx)
			}
			if tid <= 0 {
				return actool.Errorf("task_id is required"), nil
			}
			if a.Limit <= 0 || a.Limit > 300 {
				a.Limit = 40
			}
			rows, _, err := s.coverageMap(tid)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			class := db.NormalizeVulnClass(a.VulnClass)
			tested, vulnerable := 0, 0
			var untouched, partial []string
			for _, r := range rows {
				if len(r.Tested) > 0 {
					tested++
				}
				for _, st := range r.Tested {
					if st == "vulnerable" {
						vulnerable++
						break
					}
				}
				line := r.Method + " " + r.URL
				switch {
				case class != "":
					if _, ok := r.Tested[class]; !ok {
						untouched = append(untouched, line)
					}
				case len(r.Tested) == 0:
					if len(r.Suggested) > 0 {
						line += "  → try " + strings.Join(r.Suggested, ", ")
					}
					untouched = append(untouched, line)
				case len(r.Untested) > 0:
					partial = append(partial, line+"  → not tried: "+strings.Join(r.Untested, ", "))
				}
			}
			cut := func(l []string) []string {
				if len(l) > a.Limit {
					return append(l[:a.Limit], fmt.Sprintf("… and %d more", len(l)-a.Limit))
				}
				return l
			}
			return jsonResult(map[string]any{
				"endpoints": len(rows), "tested": tested, "with_vulnerable_result": vulnerable,
				"untested": cut(untouched), "partly_tested": cut(partial),
			})
		})
}

// ── race tester ──────────────────────────────────────────────────────────────

type raceRequest struct {
	Method  string `json:"method"`
	URL     string `json:"url"`
	Headers string `json:"headers"` // "Name: value" lines
	Body    string `json:"body"`
	Count   int    `json:"count"`
	Proxy   *bool  `json:"via_proxy"`
}

type raceResponse struct {
	Index      int    `json:"index"`
	Status     int    `json:"status"`
	Length     int    `json:"length"`
	Hash       string `json:"hash"`
	DurationMS int    `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

type raceGroup struct {
	Status int    `json:"status"`
	Length int    `json:"length"`
	Hash   string `json:"hash"`
	Count  int    `json:"count"`
	Sample string `json:"sample"`
	Error  string `json:"error,omitempty"`
}

type raceResult struct {
	Sent        int            `json:"sent"`
	SpreadMS    int            `json:"spread_ms"` // time between the first and last request leaving
	Groups      []raceGroup    `json:"groups"`
	Responses   []raceResponse `json:"responses"`
	Distinct    int            `json:"distinct"`
	Explanation string         `json:"explanation"`
}

// runRace sends count copies of one request released together. Connections
// are opened first so the requests leave as close together as possible.
func (s *Server) runRace(ctx context.Context, rq raceRequest) (*raceResult, error) {
	method := strings.ToUpper(strings.TrimSpace(nz(rq.Method, "POST")))
	u, err := url.Parse(strings.TrimSpace(rq.URL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("url must be an absolute http(s) URL")
	}
	if rq.Count < 2 {
		rq.Count = 10
	}
	if rq.Count > 50 {
		rq.Count = 50
	}
	tr := &http.Transport{
		TLSClientConfig:       &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // test targets
		ResponseHeaderTimeout: 30 * time.Second,
		MaxIdleConnsPerHost:   rq.Count,
		MaxConnsPerHost:       0,
		DisableCompression:    true,
	}
	if rq.Proxy == nil || *rq.Proxy {
		if addr := s.m.ProxyAddr(); addr != "" {
			if !strings.Contains(addr, "://") {
				addr = "http://" + addr
			}
			if pu, err := url.Parse(addr); err == nil {
				tr.Proxy = http.ProxyURL(pu)
			}
		}
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 60 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	build := func() (*http.Request, error) {
		var body io.Reader
		if rq.Body != "" {
			body = strings.NewReader(rq.Body)
		}
		req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(rq.Headers, "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), ":")
			if !ok || strings.TrimSpace(k) == "" {
				continue
			}
			k = strings.TrimSpace(k)
			switch {
			case strings.EqualFold(k, "Host"):
				req.Host = strings.TrimSpace(v)
			case strings.EqualFold(k, "Content-Length"):
			default:
				req.Header.Add(k, strings.TrimSpace(v))
			}
		}
		return req, nil
	}
	reqs := make([]*http.Request, rq.Count)
	for i := range reqs {
		if reqs[i], err = build(); err != nil {
			return nil, err
		}
	}
	res := &raceResult{Sent: rq.Count, Responses: make([]raceResponse, rq.Count)}
	start := make(chan struct{})
	var wg sync.WaitGroup
	var mu sync.Mutex
	var first, last time.Time
	for i := range reqs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			t0 := time.Now()
			mu.Lock()
			if first.IsZero() || t0.Before(first) {
				first = t0
			}
			if t0.After(last) {
				last = t0
			}
			mu.Unlock()
			r := raceResponse{Index: i}
			resp, err := client.Do(reqs[i])
			r.DurationMS = int(time.Since(t0).Milliseconds())
			if err != nil {
				r.Error = err.Error()
			} else {
				b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
				resp.Body.Close()
				r.Status, r.Length = resp.StatusCode, len(b)
				sum := sha256.Sum256(b)
				r.Hash = hex.EncodeToString(sum[:6])
				mu.Lock()
				if res.Groups == nil {
					res.Groups = []raceGroup{}
				}
				found := false
				for gi := range res.Groups {
					if res.Groups[gi].Hash == r.Hash && res.Groups[gi].Status == r.Status {
						res.Groups[gi].Count++
						found = true
					}
				}
				if !found {
					res.Groups = append(res.Groups, raceGroup{Status: r.Status, Length: r.Length, Hash: r.Hash, Count: 1, Sample: clip(strings.ToValidUTF8(string(b), "?"), 400)})
				}
				mu.Unlock()
			}
			mu.Lock()
			res.Responses[i] = r
			if r.Error != "" {
				found := false
				for gi := range res.Groups {
					if res.Groups[gi].Error == r.Error {
						res.Groups[gi].Count++
						found = true
					}
				}
				if !found {
					res.Groups = append(res.Groups, raceGroup{Count: 1, Error: clip(r.Error, 200)})
				}
			}
			mu.Unlock()
		}(i)
	}
	time.Sleep(20 * time.Millisecond) // let every goroutine reach the barrier
	close(start)
	wg.Wait()
	res.SpreadMS = int(last.Sub(first).Milliseconds())
	sort.Slice(res.Groups, func(i, j int) bool { return res.Groups[i].Count > res.Groups[j].Count })
	res.Distinct = len(res.Groups)
	switch {
	case res.Distinct == 1:
		res.Explanation = "Every copy got the same response. If the action should only succeed once, check the resulting state (balance, count, coupon use) too: identical responses can still hide a double-spend."
	default:
		res.Explanation = "If more copies succeeded than the limit allows (e.g. several 200s for a one-time coupon), that is a race condition; confirm by checking the resulting state."
	}
	return res, nil
}

func (s *Server) raceAPI(w http.ResponseWriter, r *http.Request) {
	var rq raceRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2<<20)).Decode(&rq); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	res, err := s.runRace(r.Context(), rq)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, res)
}

func (s *Server) toolRaceRequest() actool.CoreTool {
	return wrTool("race_request",
		"Send 2–50 copies of one HTTP request released at the same instant, through the recording proxy, and group the responses. "+
			"Use it for limit-overrun races: redeeming a coupon, transferring funds, voting, accepting an invite, creating a resource with a unique name. "+
			"Then check the resulting state, since identical responses can still hide a double-spend. Only on in-scope targets, and never on actions that cause real harm.",
		objSchema(map[string]any{
			"method":  strParam("HTTP method, default POST"),
			"url":     strParam("Absolute URL"),
			"headers": strParam("Header lines, 'Name: value' separated by newlines (cookies, auth, content type)"),
			"body":    strParam("Request body"),
			"count":   intParam("Copies to send, 2–50 (default 10)"),
		}, "url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var rq raceRequest
			if err := json.Unmarshal(in, &rq); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			rq.Proxy = nil // agents always go through the recording proxy
			res, err := s.runRace(ctx, rq)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			res.Responses = nil
			return jsonResult(res)
		})
}
