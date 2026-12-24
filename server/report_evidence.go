package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/liyander/A.R.C.A.N.E/report"
	"github.com/liyander/A.R.C.A.N.E/traffic"
)

// The task report proves each finding with the HTTP exchange behind it, so a
// reader can check the claim instead of trusting the agent's summary:
//
//   - traffic the agent bound to the finding (hash-verified snapshots), or,
//     when it bound nothing, proxy traffic whose URL matches the PoC — labelled
//     as matched, never presented as attached;
//   - the Verifier's independent second opinion;
//   - a screenshot of the captured response, rendered from the stored bytes
//     (no new request to the target for the page itself; scripts blocked by CSP).

const (
	proofRequestMax  = 2500
	proofResponseMax = 3500
	proofMaxPerFind  = 3
)

func (s *Server) reportEvidence(ctx context.Context, t *Task, nodes []*db.Node) (map[int64][]report.Exchange, map[int64]report.Verification, map[int64][]report.PoC) {
	evidence := map[int64][]report.Exchange{}
	verify := map[int64]report.Verification{}
	pocs := map[int64][]report.PoC{}
	if s.m == nil || s.m.pg == nil || len(nodes) == 0 {
		return evidence, verify, pocs
	}
	nodeIDs := make([]string, 0, len(nodes))
	for _, n := range nodes {
		nodeIDs = append(nodeIDs, strconv.FormatInt(n.ID, 10))
	}
	// node IDs are int64s formatted above, so the IN list cannot carry SQL.
	rows, err := s.m.pg.QueryContext(ctx, `SELECT id, node_id, summary, evidence FROM findings WHERE node_id IN (`+strings.Join(nodeIDs, ",")+`)`)
	if err != nil {
		return evidence, verify, pocs
	}
	type rec struct {
		id, node          int64
		summary, evidence string
	}
	var recs []rec
	for rows.Next() {
		var r rec
		if rows.Scan(&r.id, &r.node, &r.summary, &r.evidence) == nil {
			recs = append(recs, r)
		}
	}
	rows.Close()

	ids := make([]int64, 0, len(recs))
	byFinding := map[int64]int64{}
	for _, r := range recs {
		ids = append(ids, r.id)
		byFinding[r.id] = r.node
	}
	if jobs, err := s.m.pg.LatestJobs("verify", ids); err == nil {
		for fid, j := range jobs {
			if j == nil || j.Status != "done" {
				continue
			}
			v := report.Verification{Verdict: j.Verdict, Summary: j.Summary, By: "Verifier"}
			if j.FinishedAt != nil {
				v.At = *j.FinishedAt
			}
			verify[byFinding[fid]] = v
		}
	}

	nodePoC := map[int64]string{}
	for _, n := range nodes {
		var p struct {
			Evidence struct {
				PoC string `json:"poc"`
			} `json:"evidence"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		nodePoC[n.ID] = p.Evidence.PoC
	}

	store := s.evidenceStore()
	for _, r := range recs {
		needles := proofNeedles(r.summary + "\n" + r.evidence + "\n" + nodePoC[r.node])
		var exs []report.Exchange
		if ft, err := s.m.pg.GetFindingTraffic(ctx, r.id); err == nil && ft != nil {
			for _, bnd := range ft.Bindings {
				if len(exs) >= proofMaxPerFind {
					break
				}
				snap := bnd.Snapshot
				reqBody := readSnapshotSide(store.OpenBody, snap, "request", 64<<10)
				respHead, respBody := decodeHTTPBody(snap.RespHead, readSnapshotSide(store.OpenBody, snap, "response", 2<<20))
				ex := report.Exchange{
					Source: "bound", Role: bnd.Role, Note: bnd.Note,
					Method: snap.Method, URL: snap.URL, Status: snap.Status,
					CapturedAt: time.Unix(snap.CapturedAt, 0),
					Request:    excerptHTTP(snap.ReqHead, reqBody, nil, proofRequestMax),
					Response:   excerptHTTP(respHead, respBody, needles, proofResponseMax),
					SHA256:     snap.RespHash,
				}
				if isHTMLResponse(snap.ContentType, respHead) {
					ex.Screenshot = s.proofScreenshot(ctx, snap.URL, respBody)
				}
				exs = append(exs, ex)
			}
		}
		if len(exs) == 0 {
			exs = s.matchedProof(ctx, t, nodePoC[r.node]+"\n"+r.evidence, needles)
		}
		if len(exs) > 0 {
			evidence[r.node] = exs
		}
		if ps, err := s.m.pg.ListPoCs(0, r.id, 5); err == nil {
			for _, p := range ps {
				rp := report.PoC{ID: p.ID, Title: p.Title, Language: p.Language, Status: p.Status, Script: p.Script}
				if p.LastRunAt != nil {
					rp.LastRun = *p.LastRunAt
				}
				pocs[r.node] = append(pocs[r.node], rp)
			}
		}
	}
	return evidence, verify, pocs
}

func readSnapshotSide(open func(db.TrafficEvidenceSnapshot, string) (*os.File, int64, error), snap db.TrafficEvidenceSnapshot, side string, limit int64) string {
	f, _, err := open(snap, side)
	if err != nil {
		return ""
	}
	defer f.Close()
	raw, _ := io.ReadAll(io.LimitReader(f, limit))
	return string(raw)
}

var (
	pocAbsURLRe     = regexp.MustCompile(`https?://[^\s'"<>\x60]+`)
	pocPayloadURLRe = regexp.MustCompile(`https?://[^\s'"\x60]+`)
	pocRelLineRe    = regexp.MustCompile(`(?m)\b(GET|POST|PUT|PATCH|DELETE)\s+(/[^\s'"<>\x60]*)`)
	quotedNeedle    = regexp.MustCompile(`["'\x60]([^"'\x60\n]{6,120})["'\x60]`)
	wordNeedleRe    = regexp.MustCompile(`[A-Za-z0-9_.\-]{10,}`)
	targetURLInRe   = regexp.MustCompile(`https?://[^\s/'"<>]+`)
	// A "Name: value" header line inside pasted evidence.
	headerLineRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9\-]{1,40}:\s`)
	// Leaks with a recognisable shape: /etc/passwd lines, id output, Windows
	// ini sections, AWS keys, private keys.
	leakShapeRe = regexp.MustCompile(`[a-z_][a-z0-9_\-]*:[x*!]?:\d+:\d+:[^\s"'<>]*|uid=\d+\([a-z0-9_\-]+\)[^\n"'<>]{0,40}|\[(?:fonts|extensions|boot loader)\]|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----`)
	// "Response:" sections an agent pasted into a finding's evidence.
	evidenceRespRe = regexp.MustCompile(`(?is)response:?\s*\n(.{1,1000})`)
)

// matchedProof finds recorded proxy traffic for the URLs a finding's PoC names,
// within the task's lifetime. Requests are compared after URL-decoding so a PoC
// written with raw quotes matches traffic that was sent percent-encoded.
func (s *Server) matchedProof(ctx context.Context, t *Task, poc string, needles []string) []report.Exchange {
	tr := s.m.Traffic()
	if tr == nil || strings.TrimSpace(poc) == "" {
		return nil
	}
	base := ""
	if m := targetURLInRe.FindString(t.Description + " " + t.Goal); m != "" {
		base = m
	}
	var wants []*url.URL
	seenWant := map[string]bool{}
	addWant := func(u string) {
		u = strings.TrimRight(u, ".,;)")
		if seenWant[u] {
			return
		}
		seenWant[u] = true
		if pu, err := url.Parse(u); err == nil && pu.Host != "" {
			wants = append(wants, pu)
		}
	}
	// A payload often carries < and > (?search=<script>…): try the URL with
	// them first, then cut at the first < as before.
	for _, u := range pocPayloadURLRe.FindAllString(poc, 8) {
		addWant(u) // ends in > for ...</script>
		if strings.HasSuffix(u, ">") {
			addWant(strings.TrimSuffix(u, ">")) // or a <https://…> link
		}
	}
	for _, u := range pocAbsURLRe.FindAllString(poc, 8) {
		addWant(u)
	}
	if base != "" {
		for _, m := range pocRelLineRe.FindAllStringSubmatch(poc, 8) {
			if pu, err := url.Parse(base + m[2]); err == nil {
				wants = append(wants, pu)
			}
		}
	}
	if len(wants) == 0 {
		return nil
	}
	since := t.CreatedAt - 60
	var out []report.Exchange
	seen := map[string]bool{}
	seenKey := map[string]bool{}
	for _, want := range wants {
		if len(out) >= proofMaxPerFind {
			break
		}
		wantKey := strings.ToLower(want.Hostname()) + decodedPathQuery(want)
		if seenKey[wantKey] {
			continue
		}
		seenKey[wantKey] = true
		rows, _, err := tr.Page(traffic.PageQuery{Host: want.Hostname(), RespMin: -1, RespMax: -1, Sort: "ts", Order: "desc"}, 0, 500)
		if err != nil {
			continue
		}
		// Newest first. A URL tried many times (POST /product/stock with one
		// payload after another) is matched to the newest response that holds
		// what the finding says leaked, else simply the newest.
		var best *traffic.ExchangeMeta
		var req, resp string
		tried := 0
		strong := strongNeedles(needles)
		for i := range rows {
			e := &rows[i]
			if e.TS < since || seen[e.ID] {
				continue
			}
			eu, err := url.Parse(e.URL)
			if err != nil || strings.ToLower(eu.Hostname())+decodedPathQuery(eu) != wantKey {
				continue
			}
			q, r, err := tr.Get(e.ID)
			if err != nil {
				continue
			}
			if best == nil {
				best, req, resp = e, q, r
			}
			if len(strong) == 0 || tried >= 25 {
				break
			}
			tried++
			_, body := decodeHTTPBody(splitRaw(r))
			if containsAnyFold(body, strong) {
				best, req, resp = e, q, r
				break
			}
		}
		if best == nil {
			continue
		}
		seen[best.ID] = true
		reqHead, reqBody := splitRaw(req)
		respHead, respBody := decodeHTTPBody(splitRaw(resp))
		ex := report.Exchange{
			Source: "matched", Method: best.Method, URL: best.URL, Status: best.Status,
			CapturedAt: time.Unix(best.TS, 0),
			Request:    excerptHTTP(reqHead, reqBody, nil, proofRequestMax),
			Response:   excerptHTTP(respHead, respBody, needles, proofResponseMax),
		}
		if isHTMLResponse(best.ContentType, respHead) && !strings.Contains(respBody, "…[truncated] @blob") {
			ex.Screenshot = s.proofScreenshot(ctx, best.URL, respBody)
		}
		out = append(out, ex)
	}
	return out
}

func decodedPathQuery(u *url.URL) string {
	p, err := url.PathUnescape(u.EscapedPath())
	if err != nil {
		p = u.Path
	}
	q := strings.ReplaceAll(u.RawQuery, "+", " ")
	if dq, err := url.QueryUnescape(q); err == nil {
		q = dq
	}
	return strings.TrimRight(p, "/") + "?" + q
}

// strongNeedles keeps the needles that would not turn up on an ordinary page:
// leak shapes (passwd lines, keys) and tokens mixing letters and digits.
func strongNeedles(needles []string) []string {
	var out []string
	for _, n := range needles {
		if len(n) >= 6 && (leakShapeRe.MatchString(n) || indicatorScore(n, true) >= 400) {
			out = append(out, n)
		}
	}
	return out
}

// containsAnyFold reports whether s holds one of the needles, ignoring case.
func containsAnyFold(s string, needles []string) bool {
	ls := strings.ToLower(s)
	for _, n := range needles {
		if len(n) >= 6 && strings.Contains(ls, strings.ToLower(n)) {
			return true
		}
	}
	return false
}

// splitRaw splits raw HTTP text at the first blank line.
func splitRaw(raw string) (head, body string) {
	// Only the head is normalised: the body may be compressed or binary, and
	// rewriting CRLF inside it would corrupt it.
	crlf, lf := strings.Index(raw, "\r\n\r\n"), strings.Index(raw, "\n\n")
	switch {
	case crlf >= 0 && (lf < 0 || crlf <= lf):
		return strings.ReplaceAll(raw[:crlf], "\r\n", "\n"), raw[crlf+4:]
	case lf >= 0:
		return strings.ReplaceAll(raw[:lf], "\r\n", "\n"), raw[lf+2:]
	}
	if i := strings.Index(raw, "\n"); i >= 0 && strings.HasPrefix(raw, "HTTP/") {
		return strings.TrimRight(raw[:i], "\r"), raw[i+1:]
	}
	return strings.ReplaceAll(raw, "\r\n", "\n"), ""
}

// proofNeedles picks strings worth finding in a response: quoted values and
// long tokens from the finding's own text (e.g. the leaked version banner).
func proofNeedles(text string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if len(s) < 6 || seen[strings.ToLower(s)] {
			return
		}
		seen[strings.ToLower(s)] = true
		out = append(out, s)
	}
	for _, m := range leakShapeRe.FindAllString(text, 10) {
		add(m)
	}
	// Body lines of a pasted response (not its status line or headers).
	for _, m := range evidenceRespRe.FindAllStringSubmatch(text, 3) {
		for _, ln := range strings.Split(m[1], "\n") {
			ln = strings.Trim(strings.TrimSpace(ln), `"'`)
			if ln == "" || strings.HasPrefix(ln, "HTTP/") || headerLineRe.MatchString(ln) {
				continue
			}
			if len(ln) > 60 {
				ln = ln[:60]
			}
			add(ln)
		}
	}
	for _, m := range quotedNeedle.FindAllStringSubmatch(text, 40) {
		add(m[1])
	}
	for _, w := range wordNeedleRe.FindAllString(text, 80) {
		// Sentence punctuation is not part of the token ("...: s3cr3tval.").
		w = strings.Trim(w, ".-_")
		if !strings.Contains(w, "http") && !strings.Contains(w, "/") {
			add(w)
		}
	}
	return out
}

// excerptHTTP keeps the head and the part of the body that matters: around the
// first needle the body contains (what the finding says leaked), else the start.
func excerptHTTP(head, body string, needles []string, max int) string {
	head = strings.TrimRight(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	if len(head) > max/2 {
		head = head[:max/2] + "\n…"
	}
	budget := max - len(head)
	if budget < 200 {
		budget = 200
	}
	body = strings.ToValidUTF8(body, "�")
	if len(body) <= budget {
		if body == "" {
			return head
		}
		return head + "\n\n" + body
	}
	start := 0
	lower := strings.ToLower(body)
	for _, n := range needles {
		if i := strings.Index(lower, strings.ToLower(n)); i >= 0 {
			start = i - budget/3
			break
		}
	}
	if start < 0 {
		start = 0
	}
	if start+budget > len(body) {
		start = len(body) - budget
	}
	start = runeStart(body, start)
	end := runeStart(body, start+budget)
	if end <= start {
		end = len(body)
	}
	ex := body[start:end]
	if start > 0 {
		ex = fmt.Sprintf("…[%d bytes before]\n", start) + ex
	}
	if end < len(body) {
		ex += fmt.Sprintf("\n…[%d bytes after]", len(body)-end)
	}
	return head + "\n\n" + ex
}

func runeStart(s string, i int) int {
	if i <= 0 {
		return 0
	}
	if i >= len(s) {
		return len(s)
	}
	for i > 0 && s[i]&0xc0 == 0x80 {
		i--
	}
	return i
}

func isHTMLResponse(contentType, head string) bool {
	ct := strings.ToLower(contentType)
	if ct == "" {
		for _, line := range strings.Split(strings.ToLower(head), "\n") {
			if strings.HasPrefix(line, "content-type:") {
				ct = line
				break
			}
		}
	}
	return strings.Contains(ct, "text/html")
}

// ---- screenshots ----

var (
	screenshotMu   sync.Mutex
	browserOnce    sync.Once
	browserPath    string
	screenNameRe   = regexp.MustCompile(`^[a-f0-9]{64}\.png$`)
	headInsertRe   = regexp.MustCompile(`(?i)<head[^>]*>`)
	screenshotWait = 45 * time.Second
)

func findBrowser() string {
	browserOnce.Do(func() {
		cands := []string{os.Getenv("ARCANE_CHROME")}
		for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)", "LocalAppData"} {
			if d := os.Getenv(env); d != "" {
				cands = append(cands,
					filepath.Join(d, "Google", "Chrome", "Application", "chrome.exe"),
					filepath.Join(d, "Microsoft", "Edge", "Application", "msedge.exe"))
			}
		}
		cands = append(cands, "/usr/bin/google-chrome", "/usr/bin/chromium", "/usr/bin/chromium-browser",
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome")
		for _, c := range cands {
			if c == "" {
				continue
			}
			if st, err := os.Stat(c); err == nil && !st.IsDir() {
				browserPath = c
				return
			}
		}
		for _, n := range []string{"google-chrome", "chromium", "chrome", "msedge"} {
			if p, err := exec.LookPath(n); err == nil {
				browserPath = p
				return
			}
		}
	})
	return browserPath
}

// proofScreenshot renders a captured HTML response to PNG and returns the URL
// it is served from, or "" when no browser is available or rendering fails.
// The page is loaded from the stored bytes with scripts disabled; a <base> tag
// lets its stylesheets and images load so it looks like what the agent saw.
func (s *Server) proofScreenshot(ctx context.Context, pageURL, body string) string {
	if strings.TrimSpace(body) == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(pageURL + "\x00" + body))
	name := hex.EncodeToString(sum[:]) + ".png"
	dir := filepath.Join(s.m.dir, "evidence", "screens")
	out := filepath.Join(dir, name)
	if st, err := os.Stat(out); err == nil && st.Size() > 0 {
		return "/api/evidence/screens/" + name
	}
	bin := findBrowser()
	if bin == "" {
		return ""
	}
	screenshotMu.Lock() // one browser at a time; reports are not latency-critical
	defer screenshotMu.Unlock()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return ""
	}
	tmp, err := os.MkdirTemp("", "arcane-shot-")
	if err != nil {
		return ""
	}
	defer os.RemoveAll(tmp)
	html := body
	if u, err := url.Parse(pageURL); err == nil && u.Host != "" {
		// CSP instead of a browser flag: --blink-settings=scriptEnabled=false makes
		// recent Chrome exit without writing the screenshot.
		baseTag := `<meta http-equiv="Content-Security-Policy" content="script-src 'none'; object-src 'none'">` +
			`<base href="` + strings.ReplaceAll(u.Scheme+"://"+u.Host+u.Path, `"`, "%22") + `">`
		if loc := headInsertRe.FindStringIndex(html); loc != nil {
			html = html[:loc[1]] + baseTag + html[loc[1]:]
		} else {
			html = baseTag + html
		}
	}
	page := filepath.Join(tmp, "page.html")
	if os.WriteFile(page, []byte(html), 0o600) != nil {
		return ""
	}
	cctx, cancel := context.WithTimeout(ctx, screenshotWait)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin,
		"--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run",
		"--no-default-browser-check", "--disable-extensions", "--mute-audio",
		"--user-data-dir="+filepath.Join(tmp, "profile"),
		"--window-size=1280,1400",
		"--screenshot="+out,
		"file:///"+strings.TrimPrefix(filepath.ToSlash(page), "/"))
	if err := cmd.Run(); err != nil {
		_ = os.Remove(out)
		return ""
	}
	if st, err := os.Stat(out); err != nil || st.Size() == 0 {
		return ""
	}
	return "/api/evidence/screens/" + name
}

func (s *Server) evidenceScreenshotAPI(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !screenNameRe.MatchString(name) {
		writeErr(w, 404, "not found")
		return
	}
	f, err := os.Open(filepath.Join(s.m.dir, "evidence", "screens", name))
	if err != nil {
		writeErr(w, 404, "not found")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "private, max-age=86400")
	_, _ = io.Copy(w, f)
}
