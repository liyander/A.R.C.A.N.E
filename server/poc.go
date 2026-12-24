package server

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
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
	"unicode/utf8"

	"github.com/liyander/A.R.C.A.N.E/agent"
	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/liyander/A.R.C.A.N.E/traffic"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// PoC module: every task (and sub-task) result can carry a script that
// reproduces it. Scripts come from three places:
//
//   - generated: built from the proof traffic behind a finding (the requests
//     that proved it, replayed in order, with the leaked value as the check);
//   - agent: a worker saves the script for the sub-task it is working on;
//   - operator: written or edited in the PoC page.
//
// Runs go through the ARCANE recording proxy, so every reproduction leaves
// traffic behind, and each run is stored with its output and a verdict:
// exit code 0 means reproduced.

const (
	pocRunTimeout  = 90 * time.Second
	pocOutputLimit = 64 << 10
	pocMinAge      = 2 * time.Minute // let the agent bind its proof traffic first
)

var pocBindings = map[string][]string{
	"save_poc":     {"worker", "planner", "mainagent", "auto", verifierAgentKey},
	"list_pocs":    {"worker", "planner", "mainagent", "auto", verifierAgentKey},
	"run_poc":      {"worker", "mainagent", "auto", verifierAgentKey},
	"generate_poc": {"worker", "planner", "mainagent", "auto", verifierAgentKey},
}

func init() {
	for k, v := range pocBindings {
		automationBindings[k] = v
	}
}

func (s *Server) pocTools() []actool.CoreTool {
	return []actool.CoreTool{s.toolSavePoC(), s.toolListPoCs(), s.toolRunPoC(), s.toolGeneratePoC()}
}

// ── generation ──────────────────────────────────────────────────────────────

type rawExchange struct {
	Role    string
	Method  string
	URL     string
	ReqHead string
	ReqBody string
	Status  int
	RespRaw string // head + body, for picking the indicator
}

type findingRow struct {
	ID        int64
	TaskID    int64
	NodeID    int64
	Title     string
	Summary   string
	Evidence  string
	PoC       string
	CreatedAt time.Time
}

func (s *Server) loadFindingRow(ctx context.Context, id int64) (*findingRow, error) {
	f := &findingRow{ID: id}
	var task, node sql.NullInt64
	var poc sql.NullString
	err := s.m.pg.QueryRowContext(ctx, `SELECT f.task_id, f.node_id, COALESCE(NULLIF(f.name,''), f.vulnclass, 'finding'), f.summary, f.evidence,
  n.payload->'evidence'->>'poc', f.created_at
FROM findings f LEFT JOIN exploration_nodes n ON n.id=f.node_id WHERE f.id=$1`, id).
		Scan(&task, &node, &f.Title, &f.Summary, &f.Evidence, &poc, &f.CreatedAt)
	if err != nil {
		return nil, err
	}
	f.TaskID, f.NodeID, f.PoC = task.Int64, node.Int64, poc.String
	return f, nil
}

// findingExchanges returns the requests that prove a finding, in order: the
// bound snapshots, else proxy traffic matching the PoC URLs.
func (s *Server) findingExchanges(ctx context.Context, f *findingRow) []rawExchange {
	var out []rawExchange
	if ft, err := s.m.pg.GetFindingTraffic(ctx, f.ID); err == nil && ft != nil {
		store := s.evidenceStore()
		for _, b := range ft.Bindings {
			snap := b.Snapshot
			// Decode before joining: a stored head may end in a newline, and an
			// extra one in front of a gzip stream makes it undecodable.
			respHead, respBody := decodeHTTPBody(snap.RespHead, readSnapshotSide(store.OpenBody, snap, "response", 2<<20))
			out = append(out, rawExchange{
				Role: b.Role, Method: snap.Method, URL: snap.URL, Status: snap.Status,
				ReqHead: snap.ReqHead,
				ReqBody: readSnapshotSide(store.OpenBody, snap, "request", 1<<20),
				RespRaw: strings.TrimRight(respHead, "\r\n") + "\n\n" + respBody,
			})
		}
	}
	if len(out) > 0 {
		return out
	}
	t, ok := s.m.Task(strconv.FormatInt(f.TaskID, 10))
	if !ok || t == nil {
		return nil
	}
	tr := s.m.Traffic()
	needles := proofNeedles(f.Title + "\n" + f.Summary + "\n" + f.Evidence + "\n" + f.PoC)
	for _, ex := range s.matchedProof(ctx, t, f.PoC+"\n"+f.Evidence, needles) {
		// matchedProof excerpts; read the full exchange again for replay.
		rows, _, err := tr.Page(trafficPageForURL(ex.URL), 0, 50)
		if err != nil {
			continue
		}
		for _, row := range rows {
			if row.URL != ex.URL || row.TS != ex.CapturedAt.Unix() {
				continue
			}
			req, resp, err := tr.Get(row.ID)
			if err != nil || strings.Contains(req, "…[truncated] @blob") {
				break
			}
			head, body := splitRaw(req)
			out = append(out, rawExchange{Role: "proof", Method: row.Method, URL: row.URL, Status: row.Status, ReqHead: head, ReqBody: body, RespRaw: decodeHTTPMessage(resp)})
			break
		}
	}
	return out
}

// pocStep is one request in a generated script. Only strings and ints, so the
// JSON is also a valid Python literal.
type pocStep struct {
	Role         string            `json:"role,omitempty"`
	Method       string            `json:"method"`
	URL          string            `json:"url"`
	Headers      map[string]string `json:"headers"`
	Body         string            `json:"body,omitempty"`
	BodyB64      string            `json:"body_b64,omitempty"`
	ExpectStatus int               `json:"expect_status,omitempty"`
}

var droppedReplayHeaders = map[string]bool{
	"host": true, "content-length": true, "connection": true, "accept-encoding": true,
	"proxy-connection": true, "proxy-authorization": true, "keep-alive": true, "te": true,
	"transfer-encoding": true, "upgrade": true, "if-none-match": true, "if-modified-since": true,
}

func parseReqHeaders(head string) map[string]string {
	h := map[string]string{}
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	for i, line := range lines {
		if i == 0 && (strings.Contains(line, " HTTP/") || strings.HasPrefix(line, "GET ") || strings.HasPrefix(line, "POST ")) {
			continue // request line
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k == "" || droppedReplayHeaders[strings.ToLower(k)] || strings.HasPrefix(k, ":") {
			continue
		}
		h[k] = strings.TrimSpace(v)
	}
	return h
}

// pickIndicator chooses what a reproduction must see: a value the finding
// mentions that appears in the proof response, preferring one the request did
// not send itself (a leaked value rather than a reflection).
func pickIndicator(f *findingRow, ex rawExchange) string {
	_, body := splitRaw(ex.RespRaw)
	if body == "" {
		return ""
	}
	lower := strings.ToLower(body)
	reqLower := strings.ToLower(ex.URL + "\n" + ex.ReqBody)
	if u, err := url.QueryUnescape(reqLower); err == nil {
		reqLower += "\n" + u
	}
	best, bestScore := "", math.MinInt
	for i, n := range proofNeedles(f.Title + "\n" + f.Summary + "\n" + f.Evidence + "\n" + f.PoC) {
		ln := strings.ToLower(n)
		if len(n) < 6 || !strings.Contains(lower, ln) {
			continue
		}
		reflected := strings.Contains(reqLower, ln)
		// An echoed word ("category") is on every page; an echoed value only
		// proves something when it is markup the page failed to encode.
		if reflected && !markupPayloadRe.MatchString(n) {
			continue
		}
		if sc := indicatorScore(n, reflected) - i; sc > bestScore {
			best, bestScore = n, sc
		}
	}
	// The whole injected value, echoed verbatim, beats a fragment of it.
	for _, v := range requestValues(ex) {
		if len(v) >= 6 && markupPayloadRe.MatchString(v) && strings.Contains(body, v) {
			if sc := 500 + min(len(v), 100); sc > bestScore {
				best, bestScore = v, sc
			}
		}
	}
	return best
}

// markupPayloadRe matches injected markup or script: what a reflected-XSS
// proof shows unencoded in the response.
var markupPayloadRe = regexp.MustCompile(`(?i)<[a-z!/][^>]*>|javascript:|\bon[a-z]+\s*=`)

// requestValues are the decoded query and form values a request sent.
func requestValues(ex rawExchange) []string {
	var out []string
	if u, err := url.Parse(ex.URL); err == nil {
		for _, vs := range parseQueryLoose(u.RawQuery) {
			out = append(out, vs...)
		}
	}
	if tb := strings.TrimSpace(ex.ReqBody); tb != "" && !strings.ContainsAny(tb[:1], "{<[") { // not JSON or XML
		for _, vs := range parseQueryLoose(ex.ReqBody) {
			out = append(out, vs...)
		}
	}
	return out
}

// parseQueryLoose is url.ParseQuery that keeps what it can of a malformed
// query: payloads are often not valid percent-encoding.
func parseQueryLoose(q string) map[string][]string {
	out := map[string][]string{}
	for _, kv := range strings.Split(q, "&") {
		k, v, _ := strings.Cut(kv, "=")
		dv := strings.ReplaceAll(v, "+", " ")
		if d, err := url.QueryUnescape(dv); err == nil {
			dv = d
		}
		out[k] = append(out[k], dv)
	}
	return out
}

// indicatorScore ranks what proves a finding best: a value the server leaked
// (not one the request sent and the page echoed), with a shape no ordinary
// page has — a secret-like token mixing letters and digits, a passwd line —
// over a plain word such as "administrator" that any page could contain.
func indicatorScore(n string, reflected bool) int {
	sc := 0
	if !reflected {
		sc += 1000
	}
	if leakShapeRe.MatchString(n) {
		sc += 600
	}
	var letters, digits bool
	for _, r := range n {
		switch {
		case r >= '0' && r <= '9':
			digits = true
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
			letters = true
		}
	}
	if letters && digits && !strings.ContainsAny(n, " ") {
		sc += 400
	}
	if strings.ContainsAny(n, " ") {
		sc -= 100 // prose from the summary matches by coincidence more often
	}
	if len(n) > 40 {
		sc -= 50
	}
	return sc
}

func pyQuote(s string) string {
	b, _ := json.Marshal(s) // JSON string escapes are valid Python escapes
	return string(b)
}

func buildPoCScript(f *findingRow, exs []rawExchange, indicator string) string {
	steps := make([]pocStep, 0, len(exs))
	for _, ex := range exs {
		st := pocStep{Role: ex.Role, Method: strings.ToUpper(nz(ex.Method, "GET")), URL: ex.URL, Headers: parseReqHeaders(ex.ReqHead), ExpectStatus: ex.Status}
		if ex.ReqBody != "" {
			if utf8.ValidString(ex.ReqBody) && !strings.ContainsRune(ex.ReqBody, 0) {
				st.Body = ex.ReqBody
			} else {
				st.BodyB64 = base64.StdEncoding.EncodeToString([]byte(ex.ReqBody))
			}
		}
		steps = append(steps, st)
	}
	var sb bytes.Buffer
	enc := json.NewEncoder(&sb)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "    ")
	_ = enc.Encode(steps)
	var b strings.Builder
	fmt.Fprintf(&b, `#!/usr/bin/env python3
"""PoC: %s

Finding #%d, task #%d. Generated by ARCANE on %s from the captured traffic
that proved the finding: the requests below are replayed in order and the
last response is checked for the indicator.

Usage:  python poc.py [--proxy http://127.0.0.1:8788] [--insecure] [--cookie "name=value"]
Exit:   0 = reproduced, 1 = not reproduced, 2 = could not run

Session cookies captured at the time may have expired: log in again and pass
--cookie, or edit the headers below.
"""
import argparse
import base64
import http.cookiejar
import ssl
import sys
import urllib.error
import urllib.request

INDICATOR = %s

STEPS = %s

def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--proxy", help="send through an HTTP proxy, e.g. http://127.0.0.1:8788")
    ap.add_argument("--insecure", action="store_true", help="do not verify TLS certificates")
    ap.add_argument("--cookie", help="replace the Cookie header on every request")
    ap.add_argument("--timeout", type=float, default=30)
    a = ap.parse_args()

    ctx = ssl.create_default_context()
    if a.insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    handlers = [urllib.request.HTTPSHandler(context=ctx), urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar())]
    if a.proxy:
        handlers.append(urllib.request.ProxyHandler({"http": a.proxy, "https": a.proxy}))

    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    opener = urllib.request.build_opener(NoRedirect, *handlers)

    body = b""
    status = 0
    for i, step in enumerate(STEPS, 1):
        data = None
        if step.get("body_b64"):
            data = base64.b64decode(step["body_b64"])
        elif step.get("body"):
            data = step["body"].encode()
        headers = dict(step["headers"])
        if a.cookie:
            headers = {k: v for k, v in headers.items() if k.lower() != "cookie"}
            headers["Cookie"] = a.cookie
        req = urllib.request.Request(step["url"], data=data, headers=headers, method=step["method"])
        try:
            with opener.open(req, timeout=a.timeout) as resp:
                status, body = resp.status, resp.read()
        except urllib.error.HTTPError as e:
            status, body = e.code, e.read()
        except Exception as e:
            print(f"[{i}] {step['method']} {step['url']} -> error: {e}")
            return 2
        exp = step.get("expect_status")
        note = "" if not exp or exp == status else f" (captured: {exp})"
        print(f"[{i}] {step['method']} {step['url']} -> {status}{note}, {len(body)} bytes")

    text = body.decode("utf-8", "replace")
    if INDICATOR:
        at = text.lower().find(INDICATOR.lower())
        if at < 0:
            print(f"NOT REPRODUCED: the last response does not contain {INDICATOR!r}")
            return 1
        print(f"REPRODUCED: found {INDICATOR!r} in the last response:")
        print("  ..." + text[max(0, at - 120):at + len(INDICATOR) + 120].replace("\n", " ") + "...")
        return 0
    exp = STEPS[-1].get("expect_status")
    if exp and status == exp:
        print(f"REPRODUCED: status {status} matches the captured response (no text indicator; check the body)")
        return 0
    print(f"NOT REPRODUCED: status {status}, captured {exp}")
    return 1

if __name__ == "__main__":
    sys.exit(main())
`, strings.ReplaceAll(f.Title, `"""`, `'''`), f.ID, f.TaskID, time.Now().Format("2006-01-02 15:04"), pyQuote(indicator), strings.TrimRight(sb.String(), "\n"))
	return b.String()
}

var errNoProof = errors.New("no captured request/response for this finding; bind its traffic (bind_finding_traffic) or save a PoC by hand")

// generatePoC builds (or rebuilds) the generated PoC for a finding.
func (s *Server) generatePoC(ctx context.Context, findingID int64, by string) (*db.PoCScript, error) {
	f, err := s.loadFindingRow(ctx, findingID)
	if err != nil {
		return nil, err
	}
	exs := s.findingExchanges(ctx, f)
	var p *db.PoCScript
	switch {
	case len(exs) > 0:
		// Baselines go first, then the proof; the indicator comes from the last one.
		indicator := pickIndicator(f, exs[len(exs)-1])
		p = &db.PoCScript{
			TaskID: ptrIf(f.TaskID), FindingID: &f.ID, Title: "Reproduce: " + f.Title,
			Language: "python", Script: buildPoCScript(f, exs, indicator), Indicator: indicator,
			Source: "generated", CreatedBy: by,
			Notes: fmt.Sprintf("Generated from %d captured request(s).", len(exs)),
		}
		if indicator == "" {
			p.Notes += " No text from the finding appears in the captured response, so a run only compares the status code: add an indicator for a real check."
		}
	case isFramingFinding(f):
		target := s.framingTarget(f)
		if target == "" {
			return nil, errNoProof
		}
		p = &db.PoCScript{
			TaskID: ptrIf(f.TaskID), FindingID: &f.ID, Title: "Reproduce: " + f.Title,
			Language: "python", Script: buildFramingPoCScript(f, target), Indicator: "framable: no X-Frame-Options or CSP frame-ancestors",
			Source: "generated", CreatedBy: by,
			Notes: "Clickjacking check: loads " + target + " and reproduces when nothing stops it being framed. --html writes an overlay demo page.",
		}
	default:
		return nil, errNoProof
	}
	if f.NodeID > 0 {
		if intent := s.findingIntent(ctx, f.NodeID); intent > 0 {
			p.IntentID = &intent
		}
	}
	// Replace an earlier generated script instead of piling up copies.
	if olds, err := s.m.pg.ListPoCs(0, f.ID, 50); err == nil {
		for _, o := range olds {
			if o.Source == "generated" {
				p.ID = o.ID
				break
			}
		}
	}
	if err := s.m.pg.SavePoC(p); err != nil {
		return nil, err
	}
	return s.m.pg.GetPoC(p.ID)
}

// findingIntent returns the intent (sub-task) a finding node came from, if any.
func (s *Server) findingIntent(ctx context.Context, nodeID int64) int64 {
	var id sql.NullInt64
	_ = s.m.pg.QueryRowContext(ctx, `SELECT n.id FROM exploration_edges e
JOIN exploration_nodes n ON n.kind='intent' AND n.id = CASE WHEN e.rel='yields' THEN e.src_id ELSE e.dst_id END
WHERE (e.rel='yields' AND e.dst_id=$1) OR (e.rel='derived_from' AND e.src_id=$1)
ORDER BY n.id DESC LIMIT 1`, nodeID).Scan(&id)
	return id.Int64
}

func ptrIf(v int64) *int64 {
	if v <= 0 {
		return nil
	}
	return &v
}



// ── running ─────────────────────────────────────────────────────────────────

var pocRunMu sync.Mutex

func findInterpreter(lang string) (string, []string, string, error) {
	switch strings.ToLower(lang) {
	case "python", "python3", "py":
		for _, c := range []string{"python3", "python", "py"} {
			if p, err := exec.LookPath(c); err == nil {
				if c == "py" {
					return p, []string{"-3"}, ".py", nil
				}
				return p, nil, ".py", nil
			}
		}
		return "", nil, "", errors.New("python is not installed on this machine")
	case "bash", "sh", "shell":
		for _, c := range []string{"bash", "sh"} {
			if p, err := exec.LookPath(c); err == nil {
				return p, nil, ".sh", nil
			}
		}
		return "", nil, "", errors.New("bash is not installed on this machine")
	case "powershell", "pwsh":
		for _, c := range []string{"pwsh", "powershell"} {
			if p, err := exec.LookPath(c); err == nil {
				return p, []string{"-NoProfile", "-ExecutionPolicy", "Bypass", "-File"}, ".ps1", nil
			}
		}
		return "", nil, "", errors.New("PowerShell is not installed")
	}
	return "", nil, "", fmt.Errorf("unsupported language %q (python, bash or powershell)", lang)
}

// runPoC executes a script against the live target through the recording
// proxy. It is a deliberate reproduction: only run it against targets in scope.
func (s *Server) runPoC(ctx context.Context, p *db.PoCScript, by string) (*db.PoCRun, error) {
	bin, pre, ext, err := findInterpreter(p.Language)
	if err != nil {
		return nil, err
	}
	pocRunMu.Lock()
	defer pocRunMu.Unlock()
	dir, err := os.MkdirTemp("", "arcane-poc-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	script := filepath.Join(dir, "poc"+ext)
	if err := os.WriteFile(script, []byte(p.Script), 0o600); err != nil {
		return nil, err
	}
	args := append(append([]string{}, pre...), script)
	proxy := ""
	if addr := s.m.ProxyAddr(); addr != "" {
		proxy = "http://" + strings.TrimPrefix(addr, "http://")
		if p.Source == "generated" {
			args = append(args, "--proxy", proxy)
		}
	}
	cctx, cancel := context.WithTimeout(ctx, pocRunTimeout)
	defer cancel()
	cmd := exec.CommandContext(cctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = os.Environ()
	if proxy != "" {
		// Agent- and operator-written scripts pick the proxy up from the
		// environment (urllib, requests, curl), and trust its CA.
		ca := filepath.Join(s.m.dir, "traffic", "_ca", "mitmproxy-ca-cert.pem")
		cmd.Env = append(cmd.Env, "HTTP_PROXY="+proxy, "HTTPS_PROXY="+proxy, "http_proxy="+proxy, "https_proxy="+proxy,
			"ARCANE_PROXY="+proxy, "PYTHONIOENCODING=utf-8")
		if _, err := os.Stat(ca); err == nil {
			cmd.Env = append(cmd.Env, "SSL_CERT_FILE="+ca, "REQUESTS_CA_BUNDLE="+ca, "CURL_CA_BUNDLE="+ca)
		}
	}
	var stdout, stderr limitedBuffer
	stdout.max, stderr.max = pocOutputLimit, pocOutputLimit
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	start := time.Now()
	err = cmd.Run()
	run := &db.PoCRun{PoCID: p.ID, RunBy: by, DurationMS: time.Since(start).Milliseconds(),
		Stdout: stdout.String(), Stderr: stderr.String(), ScriptSHA: fmt.Sprintf("%x", sha256.Sum256([]byte(p.Script)))}
	run.TimedOut = errors.Is(cctx.Err(), context.DeadlineExceeded)
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			run.ExitCode = ee.ExitCode()
		} else {
			run.ExitCode = -1
			run.Stderr += "\n" + err.Error()
		}
	}
	run.Reproduced = err == nil && !run.TimedOut
	if err := s.m.pg.AddPoCRun(run); err != nil {
		return nil, err
	}
	return run, nil
}

type limitedBuffer struct {
	bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.Len(); room > 0 {
		if len(p) > room {
			b.Buffer.Write(p[:room])
			b.Buffer.WriteString("\n…[output truncated]")
		} else {
			b.Buffer.Write(p)
		}
	}
	return len(p), nil
}

// ── agent tools ─────────────────────────────────────────────────────────────

func (s *Server) toolSavePoC() actool.CoreTool {
	return wrTool("save_poc",
		"Save a script that reproduces what you proved in this sub-task, so anyone can rerun it later. "+
			"Write a standalone script (Python preferred, stdlib only; bash or powershell also run) that sends the exploit and exits 0 when the result is reproduced, 1 when not. "+
			"It runs through the ARCANE proxy (HTTP(S)_PROXY is set). Print what you check. Link it to the finding it proves. "+
			"Call it after report_finding, or for any result worth keeping (a working bypass, a login sequence). Saving the same title in the same sub-task updates it.",
		objSchema(map[string]any{
			"title":      strParam("What it reproduces, e.g. 'UNION SQLi in /filter leaks Oracle version'"),
			"script":     strParam("The full script"),
			"language":   map[string]any{"type": "string", "enum": []string{"python", "bash", "powershell"}},
			"indicator":  strParam("What a successful run sees, e.g. the leaked string"),
			"finding_id": strParam("Finding it proves (finding_id from report_finding), optional"),
			"notes":      strParam("Setup or caveats, optional"),
		}, "title", "script"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Title, Script, Language, Indicator, Notes string
				FindingID                                 json.RawMessage `json:"finding_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Script) == "" || strings.TrimSpace(a.Title) == "" {
				return actool.Errorf("title and script are required"), nil
			}
			if _, _, _, err := findInterpreter(nz(a.Language, "python")); err != nil && !strings.Contains(err.Error(), "not installed") {
				return actool.Errorf(err.Error()), nil
			}
			ri := agent.RunInfoFrom(ctx)
			p := &db.PoCScript{TaskID: ptrIf(toolTaskID(ctx)), IntentID: ptrIf(ri.IntentID), Title: clip(a.Title, 200),
				Language: nz(a.Language, "python"), Script: a.Script, Indicator: clip(a.Indicator, 300), Notes: clip(a.Notes, 2000),
				Source: "agent", CreatedBy: aiActor(ctx)}
			if fid := parseProfileID(a.FindingID); fid > 0 {
				p.FindingID = &fid
				// A background PoC job has no task of its own: file the script
				// under the finding's task and the sub-task that found it.
				if f, err := s.loadFindingRow(ctx, fid); err == nil {
					if p.TaskID == nil {
						p.TaskID = ptrIf(f.TaskID)
					}
					if p.IntentID == nil && f.NodeID > 0 {
						p.IntentID = ptrIf(s.findingIntent(ctx, f.NodeID))
					}
				}
			}
			var taskForDedup int64
			if p.TaskID != nil {
				taskForDedup = *p.TaskID
			}
			if olds, err := s.m.pg.ListPoCs(taskForDedup, 0, 200); err == nil {
				for _, o := range olds {
					if o.Source == "agent" && strings.EqualFold(o.Title, p.Title) && eqPtr(o.IntentID, p.IntentID) {
						p.ID = o.ID
						break
					}
				}
			}
			if err := s.m.pg.SavePoC(p); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("PoC #%d saved. Run it with run_poc(poc_id=%d) to confirm it reproduces.", p.ID, p.ID)), nil
		})
}

func eqPtr(a, b *int64) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

func (s *Server) toolListPoCs() actool.CoreTool {
	return roTool("list_pocs",
		"List reproduction scripts for a task (default: the current one) or one finding, with their last run status.",
		objSchema(map[string]any{
			"task_id":    intParam("Task; defaults to the current one"),
			"finding_id": intParam("Only scripts for this finding"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID    json.RawMessage `json:"task_id"`
				FindingID json.RawMessage `json:"finding_id"`
			}
			_ = json.Unmarshal(in, &a)
			tid := parseProfileID(a.TaskID)
			if tid <= 0 {
				tid = toolTaskID(ctx)
			}
			fid := parseProfileID(a.FindingID)
			ps, err := s.m.pg.ListPoCs(tid, fid, 100)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(ps) == 0 {
				return actool.Text("No PoC scripts yet."), nil
			}
			var b strings.Builder
			for _, p := range ps {
				fmt.Fprintf(&b, "#%d [%s] %s (%s, %s)", p.ID, p.Status, p.Title, p.Language, p.Source)
				if p.FindingID != nil {
					fmt.Fprintf(&b, " finding %d", *p.FindingID)
				}
				if p.Indicator != "" {
					fmt.Fprintf(&b, " · expects %q", clip(p.Indicator, 80))
				}
				b.WriteString("\n")
			}
			return actool.Text(b.String()), nil
		})
}

func (s *Server) toolRunPoC() actool.CoreTool {
	return wrTool("run_poc",
		"Run a saved PoC script against the live target (through the ARCANE proxy) and record whether it reproduced the result (exit code 0). "+
			"Use it to confirm a finding independently or to retest after a fix.",
		objSchema(map[string]any{"poc_id": intParam("PoC to run")}, "poc_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID json.RawMessage `json:"poc_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := parseProfileID(a.ID)
			if id <= 0 {
				return actool.Errorf("poc_id is required"), nil
			}
			p, err := s.m.pg.GetPoC(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			run, err := s.runPoC(ctx, p, aiActor(ctx))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			verdict := "NOT reproduced"
			if run.Reproduced {
				verdict = "reproduced"
			}
			return actool.Text(fmt.Sprintf("PoC #%d %s (exit %d, %d ms).\nstdout:\n%s\nstderr:\n%s", p.ID, verdict, run.ExitCode, run.DurationMS,
				clip(run.Stdout, 3000), clip(run.Stderr, 1500))), nil
		})
}

func (s *Server) toolGeneratePoC() actool.CoreTool {
	return wrTool("generate_poc",
		"Build a reproduction script for a finding from the traffic that proved it (bound evidence, else recorded traffic matching its PoC URL). "+
			"Replaces the finding's earlier generated script. Then run it with run_poc.",
		objSchema(map[string]any{"finding_id": intParam("Finding (finding_id from report_finding / list_findings)")}, "finding_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID json.RawMessage `json:"finding_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := parseProfileID(a.ID)
			if id <= 0 {
				return actool.Errorf("finding_id is required"), nil
			}
			p, err := s.generatePoC(ctx, id, aiActor(ctx))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("PoC #%d generated (indicator %q). Run it with run_poc(poc_id=%d).", p.ID, p.Indicator, p.ID)), nil
		})
}

// ── HTTP ────────────────────────────────────────────────────────────────────

func (s *Server) pocsAPI(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if r.Method == http.MethodPost {
		var p db.PoCScript
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&p); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if strings.TrimSpace(p.Title) == "" || strings.TrimSpace(p.Script) == "" {
			writeErr(w, 400, "title and script are required")
			return
		}
		if _, _, _, err := findInterpreter(nz(p.Language, "python")); err != nil && !strings.Contains(err.Error(), "not installed") {
			writeErr(w, 400, err.Error())
			return
		}
		if p.ID != 0 {
			old, err := pg.GetPoC(p.ID)
			if err != nil {
				writeErr(w, 404, err.Error())
				return
			}
			p.TaskID, p.IntentID, p.Source, p.CreatedBy = old.TaskID, old.IntentID, old.Source, old.CreatedBy
		} else {
			p.Source, p.CreatedBy = "operator", "operator"
		}
		if err := pg.SavePoC(&p); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		out, _ := pg.GetPoC(p.ID)
		writeJSON(w, 200, map[string]any{"poc": out})
		return
	}
	q := r.URL.Query()
	tid, _ := strconv.ParseInt(q.Get("task"), 10, 64)
	fid, _ := strconv.ParseInt(q.Get("finding"), 10, 64)
	ps, err := pg.ListPoCs(tid, fid, 300)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if ps == nil {
		ps = []*db.PoCScript{}
	}
	writeJSON(w, 200, map[string]any{"pocs": ps})
}

func (s *Server) pocAPI(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad id")
		return
	}
	switch r.Method {
	case http.MethodDelete:
		ok, err := pg.DeletePoC(id)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if !ok {
			writeErr(w, 404, "PoC not found")
			return
		}
		writeJSON(w, 200, map[string]any{"deleted": id})
		return
	}
	p, err := pg.GetPoC(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	if r.URL.Query().Get("download") == "1" {
		ext := map[string]string{"python": ".py", "bash": ".sh", "powershell": ".ps1"}[p.Language]
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="poc-%d%s"`, p.ID, nz(ext, ".txt")))
		_, _ = io.WriteString(w, p.Script)
		return
	}
	runs, _ := pg.ListPoCRuns(id, 20)
	if runs == nil {
		runs = []db.PoCRun{}
	}
	writeJSON(w, 200, map[string]any{"poc": p, "runs": runs})
}

func (s *Server) pocRunAPI(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad id")
		return
	}
	p, err := pg.GetPoC(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	run, err := s.runPoC(r.Context(), p, "operator")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"run": run})
}

func (s *Server) pocGenerateAPI(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		FindingID json.RawMessage `json:"finding_id"`
		TaskID    json.RawMessage `json:"task_id"`
		Mode      string          `json:"mode"` // "ai" (default): start the PoC writer; "template": build from traffic now
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<12)).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	var ids []int64
	if fid := parseProfileID(req.FindingID); fid > 0 {
		ids = []int64{fid}
	} else if tid := parseProfileID(req.TaskID); tid > 0 {
		rows, err := pg.QueryContext(r.Context(), `SELECT id FROM findings WHERE task_id=$1 ORDER BY id`, tid)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		for rows.Next() {
			var id int64
			if rows.Scan(&id) == nil {
				ids = append(ids, id)
			}
		}
		rows.Close()
	} else {
		writeErr(w, 400, "finding_id or task_id is required")
		return
	}
	type result struct {
		FindingID int64         `json:"finding_id,string"`
		PoC       *db.PoCScript `json:"poc,omitempty"`
		Job       *db.AgentJob  `json:"job,omitempty"`
		Error     string        `json:"error,omitempty"`
	}
	out := []result{}
	if req.Mode != "template" {
		for _, id := range ids {
			j, he := s.startAgentJob("poc", id, "operator")
			if he != nil {
				out = append(out, result{FindingID: id, Error: he.msg})
				continue
			}
			out = append(out, result{FindingID: id, Job: j})
		}
		writeJSON(w, 200, map[string]any{"results": out})
		return
	}
	for _, id := range ids {
		p, err := s.generatePoC(r.Context(), id, "operator")
		if err != nil {
			out = append(out, result{FindingID: id, Error: err.Error()})
			continue
		}
		out = append(out, result{FindingID: id, PoC: p})
	}
	writeJSON(w, 200, map[string]any{"results": out})
}

// trafficPageForURL narrows a traffic page query to one URL's host.
func trafficPageForURL(raw string) (q traffic.PageQuery) {
	q.RespMin, q.RespMax, q.Sort, q.Order = -1, -1, "ts", "desc"
	if u, err := url.Parse(raw); err == nil {
		q.Host = u.Hostname()
	}
	return q
}

// isFramingFinding reports a clickjacking finding: its proof is a page that
// may be framed, not a request to replay.
func isFramingFinding(f *findingRow) bool {
	t := strings.ToLower(f.Title + " " + f.Summary + " " + f.Evidence)
	return strings.Contains(t, "clickjack") || strings.Contains(t, "ui redress") ||
		(strings.Contains(t, "iframe") && strings.Contains(t, "x-frame-options"))
}

var evidencePathRe = regexp.MustCompile(`(?:^|[\s"'(\x60])(/[A-Za-z0-9_\-][A-Za-z0-9_\-./]*)`)

// framingTarget is the page the finding says was framed: an absolute URL in
// its evidence, else a path ("/my-account") on the task's target, else the
// target itself.
func (s *Server) framingTarget(f *findingRow) string {
	text := f.PoC + "\n" + f.Evidence + "\n" + f.Summary
	if u := pocAbsURLRe.FindString(text); u != "" && !strings.Contains(u, "exploit-") {
		return strings.TrimRight(u, ".,;)")
	}
	t, ok := s.m.Task(strconv.FormatInt(f.TaskID, 10))
	if !ok || t == nil {
		return ""
	}
	base := targetURLInRe.FindString(t.Description + " " + t.Goal)
	if base == "" {
		return ""
	}
	if m := evidencePathRe.FindStringSubmatch(text); m != nil && !strings.HasPrefix(m[1], "//") {
		return base + strings.TrimRight(m[1], ".,;)")
	}
	return base + "/"
}

func buildFramingPoCScript(f *findingRow, target string) string {
	var b strings.Builder
	fmt.Fprintf(&b, `#!/usr/bin/env python3
"""PoC: %s

Finding #%d, task #%d. Generated by ARCANE on %s.
A clickjacking finding is reproduced when the target page can be framed by
another site: its response sets neither X-Frame-Options (DENY / SAMEORIGIN)
nor a Content-Security-Policy frame-ancestors directive.

Usage:  python poc.py [--proxy http://127.0.0.1:8788] [--insecure] [--cookie "session=..."] [--html demo.html]
Exit:   0 = reproduced (framable), 1 = not reproduced (framing blocked), 2 = could not run
"""
import argparse
import html
import ssl
import sys
import urllib.error
import urllib.request

TARGET = %s


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--proxy")
    ap.add_argument("--insecure", action="store_true")
    ap.add_argument("--cookie", help="session cookie, for a page behind login")
    ap.add_argument("--html", help="write an overlay demo page (iframe at low opacity over a decoy button)")
    ap.add_argument("--timeout", type=float, default=30)
    a = ap.parse_args()

    ctx = ssl.create_default_context()
    if a.insecure:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    handlers = [urllib.request.HTTPSHandler(context=ctx)]
    if a.proxy:
        handlers.append(urllib.request.ProxyHandler({"http": a.proxy, "https": a.proxy}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(TARGET, headers={"User-Agent": "Mozilla/5.0 (ARCANE PoC)"})
    if a.cookie:
        req.add_header("Cookie", a.cookie)
    try:
        with opener.open(req, timeout=a.timeout) as resp:
            status, headers, final = resp.status, resp.headers, resp.geturl()
    except urllib.error.HTTPError as e:
        status, headers, final = e.code, e.headers, TARGET
    except Exception as e:
        print(f"GET {TARGET} -> error: {e}")
        return 2

    xfo = (headers.get("X-Frame-Options") or "").strip()
    csp = " ".join(headers.get_all("Content-Security-Policy") or [])
    fa = [d.strip() for d in csp.split(";") if d.strip().lower().startswith("frame-ancestors")]
    print(f"GET {TARGET} -> {status} (final {final})")
    print(f"  X-Frame-Options: {xfo or '(none)'}")
    print(f"  CSP frame-ancestors: {fa[0] if fa else '(none)'}")

    if a.html:
        with open(a.html, "w", encoding="utf-8") as fh:
            fh.write(f"""<!doctype html><title>Clickjacking PoC</title>
<style>iframe{{position:relative;width:1000px;height:700px;opacity:0.0001;z-index:2}}
div{{position:absolute;top:500px;left:60px;z-index:1}}</style>
<div><button>Click me</button></div>
<iframe src="{html.escape(final, quote=True)}"></iframe>
""")
        print(f"  overlay demo written to {a.html} (raise the iframe opacity to line the decoy up)")

    blocked_xfo = xfo.lower() in ("deny", "sameorigin") or xfo.lower().startswith("allow-from")
    blocked_csp = bool(fa) and "*" not in fa[0]
    if blocked_xfo or blocked_csp:
        print("NOT REPRODUCED: the page refuses to be framed")
        return 1
    print("REPRODUCED: nothing stops another site framing this page")
    return 0


if __name__ == "__main__":
    sys.exit(main())
`, strings.ReplaceAll(f.Title, `"""`, `'''`), f.ID, f.TaskID, time.Now().Format("2006-01-02 15:04"), pyQuote(target))
	return b.String()
}
