package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// CVE lookup: from a product and version seen on a target, find published
// CVEs (NVD) whose affected-version ranges include that version, and public
// exploit or proof-of-concept repositories for each (GitHub search).
//
// Privacy: only the product name and version go to NVD, and only CVE ids go
// to GitHub, never a target's hostname or anything from its traffic.
// Safety: exploits are returned as links for the operator to review. Nothing
// is downloaded or run.

type cveItem struct {
	ID        string       `json:"id"`
	Published string       `json:"published"`
	Score     float64      `json:"score"`
	Severity  string       `json:"severity"`
	Vector    string       `json:"vector,omitempty"`
	Summary   string       `json:"summary"`
	Match     string       `json:"match"` // why it applies: the affected range, or "keyword" when NVD lists no ranges
	KEV       bool         `json:"known_exploited,omitempty"`
	Refs      []string     `json:"exploit_refs,omitempty"` // NVD references tagged Exploit
	Exploits  []cveExploit `json:"public_exploits,omitempty"`
}

type cveExploit struct {
	Name        string `json:"name"`
	URL         string `json:"url"`
	Stars       int    `json:"stars"`
	Description string `json:"description,omitempty"`
}

var (
	cveCacheMu   sync.Mutex
	nvdGate      = make(chan struct{}, 1) // NVD allows ~5 requests / 30 s without a key: one at a time
	nvdLast      time.Time
	cveHTTP      = &http.Client{Timeout: 40 * time.Second}
	cveProductRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._+\-/]{0,79}$`)
	cveVersionRe = regexp.MustCompile(`^[A-Za-z0-9._\-+]{1,40}$`)
)

const cveUA = "arcane-cve-lookup"

func (s *Server) cveCacheDir() string { return filepath.Join(s.m.dir, "cve-cache") }

func (s *Server) cveCached(key string, maxAge time.Duration, v any) bool {
	cveCacheMu.Lock()
	defer cveCacheMu.Unlock()
	p := filepath.Join(s.cveCacheDir(), key+".json")
	st, err := os.Stat(p)
	if err != nil || time.Since(st.ModTime()) > maxAge {
		return false
	}
	b, err := os.ReadFile(p)
	return err == nil && json.Unmarshal(b, v) == nil
}

func (s *Server) cveStore(key string, v any) {
	cveCacheMu.Lock()
	defer cveCacheMu.Unlock()
	if b, err := json.Marshal(v); err == nil && os.MkdirAll(s.cveCacheDir(), 0o755) == nil {
		_ = os.WriteFile(filepath.Join(s.cveCacheDir(), key+".json"), b, 0o644)
	}
}

func cacheKey(parts ...string) string {
	k := strings.ToLower(strings.Join(parts, "_"))
	return regexp.MustCompile(`[^a-z0-9._-]+`).ReplaceAllString(k, "-")
}

// nvd fetches one NVD page. Calls are spaced 6 s apart.
func nvdGet(ctx context.Context, q url.Values) (map[string]any, error) {
	select {
	case nvdGate <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	defer func() { nvdLast = time.Now(); <-nvdGate }()
	if wait := 6*time.Second - time.Since(nvdLast); wait > 0 {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://services.nvd.nist.gov/rest/json/cves/2.0?"+q.Encode(), nil)
	req.Header.Set("User-Agent", cveUA)
	if key := os.Getenv("NVD_API_KEY"); key != "" {
		req.Header.Set("apiKey", key)
	}
	resp, err := cveHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("NVD answered HTTP %d", resp.StatusCode)
	}
	var out map[string]any
	return out, json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&out)
}

// cveLookup returns CVEs for product (and version, when given), best first.
func (s *Server) cveLookup(ctx context.Context, product, version string, withExploits bool) ([]cveItem, error) {
	product, version = strings.TrimSpace(product), strings.TrimSpace(version)
	if !cveProductRe.MatchString(product) {
		return nil, fmt.Errorf("give a product name (letters, digits, . _ - + /), e.g. \"apache http server\" or \"jquery\"")
	}
	if version != "" && !cveVersionRe.MatchString(version) {
		return nil, fmt.Errorf("version looks wrong: use something like 2.4.49")
	}
	key := cacheKey("nvd", product, version)
	var items []cveItem
	if !s.cveCached(key, 24*time.Hour, &items) {
		raw, err := nvdGet(ctx, url.Values{"keywordSearch": {strings.TrimSpace(product + " " + version)}, "resultsPerPage": {"200"}})
		if err != nil {
			return nil, err
		}
		items = parseNVD(raw, product, version)
		if version != "" && len(items) == 0 {
			// The version is often missing from descriptions: search the product and match ranges.
			if raw, err = nvdGet(ctx, url.Values{"keywordSearch": {product}, "resultsPerPage": {"500"}}); err == nil {
				items = parseNVD(raw, product, version)
			}
		}
		s.cveStore(key, items)
	}
	if withExploits {
		for i := range items {
			if i >= 10 {
				break
			}
			items[i].Exploits = s.cveExploits(ctx, items[i].ID)
		}
	}
	return items, nil
}

func parseNVD(raw map[string]any, product, version string) []cveItem {
	vulns, _ := raw["vulnerabilities"].([]any)
	prodTok := cpeName(product)
	var out []cveItem
	for _, v := range vulns {
		c, _ := v.(map[string]any)["cve"].(map[string]any)
		if c == nil || c["vulnStatus"] == "Rejected" {
			continue
		}
		it := cveItem{ID: str(c["id"]), Published: strings.SplitN(str(c["published"]), "T", 2)[0]}
		for _, d := range asList(c["descriptions"]) {
			if str(d["lang"]) == "en" {
				it.Summary = clip(str(d["value"]), 600)
			}
		}
		it.Score, it.Severity, it.Vector = cvssOf(c["metrics"])
		it.KEV = c["cisaExploitAdd"] != nil
		for _, r := range asList(c["references"]) {
			tags, _ := r["tags"].([]any)
			for _, tag := range tags {
				if tag == "Exploit" && len(it.Refs) < 5 {
					it.Refs = append(it.Refs, str(r["url"]))
				}
			}
		}
		match, ok := versionMatch(c["configurations"], prodTok, version)
		if !ok {
			continue
		}
		it.Match = match
		out = append(out, it)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].KEV != out[j].KEV {
			return out[i].KEV
		}
		return out[i].Score > out[j].Score
	})
	if len(out) > 60 {
		out = out[:60]
	}
	return out
}

func asList(v any) []map[string]any {
	arr, _ := v.([]any)
	out := make([]map[string]any, 0, len(arr))
	for _, x := range arr {
		if m, ok := x.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func cvssOf(metrics any) (float64, string, string) {
	m, _ := metrics.(map[string]any)
	for _, k := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
		for _, x := range asList(m[k]) {
			d, _ := x["cvssData"].(map[string]any)
			if d == nil {
				continue
			}
			score, _ := d["baseScore"].(float64)
			sev := str(d["baseSeverity"])
			if sev == "" {
				sev = str(x["baseSeverity"])
			}
			return score, strings.ToLower(sev), str(d["vectorString"])
		}
	}
	return 0, "", ""
}

// versionMatch decides whether a CVE's configurations cover the version of
// the product. Without a version every CVE naming the product matches.
func versionMatch(configs any, prodTok, version string) (string, bool) {
	var sawProduct bool
	for _, cfg := range asList(configs) {
		for _, node := range asList(cfg["nodes"]) {
			for _, cm := range asList(node["cpeMatch"]) {
				if v, _ := cm["vulnerable"].(bool); !v {
					continue
				}
				parts := strings.Split(str(cm["criteria"]), ":")
				if len(parts) < 6 || !cpeProductIs(parts[3], parts[4], prodTok) {
					continue
				}
				sawProduct = true
				if version == "" {
					return "product", true
				}
				exact := parts[5]
				si, se := str(cm["versionStartIncluding"]), str(cm["versionStartExcluding"])
				ei, ee := str(cm["versionEndIncluding"]), str(cm["versionEndExcluding"])
				if si == "" && se == "" && ei == "" && ee == "" {
					if exact == version || (exact == "*") {
						if exact == "*" {
							return "all versions", true
						}
						return "version " + exact, true
					}
					continue
				}
				if (si == "" || cmpVersion(version, si) >= 0) && (se == "" || cmpVersion(version, se) > 0) &&
					(ei == "" || cmpVersion(version, ei) <= 0) && (ee == "" || cmpVersion(version, ee) < 0) {
					return rangeText(si, se, ei, ee), true
				}
			}
		}
	}
	if !sawProduct && len(asList(configs)) == 0 && version == "" {
		return "keyword", true // not analysed by NVD yet
	}
	return "", false
}

// cpeName writes a product the way CPE names do: lower case, words joined by _.
func cpeName(product string) string {
	return strings.Join(strings.FieldsFunc(strings.ToLower(product), func(r rune) bool { return r == ' ' || r == '-' || r == '_' }), "_")
}

// cpeProductIs matches a CPE vendor and product against the name asked for:
// "jquery" is jquery:jquery but not jquery_file_upload; "apache http server"
// is apache:http_server.
func cpeProductIs(vendor, product, want string) bool {
	vendor, product = strings.ToLower(vendor), strings.ToLower(product)
	return product == want || vendor+"_"+product == want || (vendor == want && product == want)
}

func rangeText(si, se, ei, ee string) string {
	var p []string
	if si != "" {
		p = append(p, ">= "+si)
	}
	if se != "" {
		p = append(p, "> "+se)
	}
	if ei != "" {
		p = append(p, "<= "+ei)
	}
	if ee != "" {
		p = append(p, "< "+ee)
	}
	return "affected " + strings.Join(p, ", ")
}

var verPartRe = regexp.MustCompile(`\d+|[A-Za-z]+`)

// cmpVersion compares dotted versions numerically part by part (1.10 > 1.9);
// letters sort before numbers so 2.0-rc1 < 2.0.
func cmpVersion(a, b string) int {
	pa, pb := verPartRe.FindAllString(a, -1), verPartRe.FindAllString(b, -1)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		if i >= len(pa) {
			if _, err := strconv.Atoi(pb[i]); err != nil {
				return 1 // b has a pre-release suffix
			}
			return -1
		}
		if i >= len(pb) {
			if _, err := strconv.Atoi(pa[i]); err != nil {
				return -1
			}
			return 1
		}
		na, ea := strconv.Atoi(pa[i])
		nb, eb := strconv.Atoi(pb[i])
		switch {
		case ea == nil && eb == nil:
			if na != nb {
				if na < nb {
					return -1
				}
				return 1
			}
		case ea == nil:
			return 1
		case eb == nil:
			return -1
		default:
			if c := strings.Compare(strings.ToLower(pa[i]), strings.ToLower(pb[i])); c != 0 {
				return c
			}
		}
	}
	return 0
}

var cveIDRe = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// cveExploits lists public repositories that mention the CVE id.
func (s *Server) cveExploits(ctx context.Context, id string) []cveExploit {
	if !cveIDRe.MatchString(id) {
		return nil
	}
	var out []cveExploit
	if s.cveCached(cacheKey("gh", id), 24*time.Hour, &out) {
		return out
	}
	q := url.Values{"q": {id + " in:name,description,readme"}, "sort": {"stars"}, "per_page": {"5"}}
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://api.github.com/search/repositories?"+q.Encode(), nil)
	req.Header.Set("User-Agent", cveUA)
	req.Header.Set("Accept", "application/vnd.github+json")
	if tok := os.Getenv("GITHUB_TOKEN"); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := cveHTTP.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil // rate limited: try later
	}
	var r struct {
		Items []struct {
			FullName    string `json:"full_name"`
			HTMLURL     string `json:"html_url"`
			Stars       int    `json:"stargazers_count"`
			Description string `json:"description"`
		} `json:"items"`
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&r) != nil {
		return nil
	}
	out = []cveExploit{}
	for _, it := range r.Items {
		out = append(out, cveExploit{Name: it.FullName, URL: it.HTMLURL, Stars: it.Stars, Description: clip(it.Description, 200)})
	}
	s.cveStore(cacheKey("gh", id), out)
	return out
}

var cveBindings = []string{"worker", "mainagent", "planner", pilotAgentKey}

func (s *Server) cveTools() []actool.CoreTool { return []actool.CoreTool{s.toolCVELookup()} }

func (s *Server) seedCVETools() {
	agents, _ := json.Marshal(cveBindings)
	for _, t := range s.cveTools() {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.pg.SeedTool(t.Name(), t.Description(), schema, agents); err != nil {
			fmt.Println("[cve] seed:", err)
		}
	}
}

func (s *Server) toolCVELookup() actool.CoreTool {
	return roTool("cve_lookup",
		"Find published CVEs for a product and version you identified on the target (from a Server or X-Powered-By header, a generator tag, a JS library banner, an error page). "+
			"Returns CVEs whose affected range includes the version, worst first, flagged when known exploited, with links to public exploit or PoC repositories. "+
			"Only the product and version leave this machine. Links are for reading: never download and run exploit code; confirm a CVE by testing its behaviour yourself.",
		objSchema(map[string]any{
			"product":  strParam("Product name, e.g. \"jquery\", \"apache http server\", \"wordpress\""),
			"version":  strParam("Version, e.g. 1.8.3 (recommended: without it every CVE of the product is listed)"),
			"exploits": map[string]any{"type": "boolean", "description": "Also look up public exploit repositories for the top CVEs (slower)"},
		}, "product"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Product, Version string
				Exploits         bool
			}
			_ = json.Unmarshal(in, &a)
			cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
			defer cancel()
			items, err := s.cveLookup(cctx, a.Product, a.Version, a.Exploits)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if len(items) == 0 {
				return actool.Text("No CVEs found for " + a.Product + " " + a.Version + " in NVD."), nil
			}
			if len(items) > 15 {
				items = items[:15]
			}
			return jsonResult(map[string]any{"product": a.Product, "version": a.Version, "cves": items,
				"note": "Verify before reporting: a CVE applies only if the vulnerable feature is reachable. Report a confirmed one with report_finding, citing the CVE id."})
		})
}

func (s *Server) cveAPI(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	items, err := s.cveLookup(ctx, q.Get("product"), q.Get("version"), q.Get("exploits") == "1")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"cves": items})
}

func (s *Server) cveExploitsAPI(w http.ResponseWriter, r *http.Request) {
	id := strings.ToUpper(r.PathValue("id"))
	if !cveIDRe.MatchString(id) {
		writeErr(w, 400, "not a CVE id")
		return
	}
	writeJSON(w, 200, map[string]any{"id": id, "exploits": s.cveExploits(r.Context(), id)})
}
