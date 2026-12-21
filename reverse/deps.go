package reverse

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"debug/buildinfo"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
)

// Dependency is a third-party component found inside a file.
type Dependency struct {
	Ecosystem string `json:"ecosystem"` // OSV ecosystem: Go, Maven
	Name      string `json:"name"`
	Version   string `json:"version"`
	Source    string `json:"source"` // where it was found
}

// Dependencies lists the components a file declares: Go module build info
// (including the Go standard library version), Maven pom.properties in JAR/WAR/
// APK files (and one level of nested JARs), and AndroidX/Google *.version files
// in APKs.
func Dependencies(data []byte) []Dependency {
	var out []Dependency
	switch sniff(data) {
	case "ELF", "PE", "Mach-O":
		if bi, err := buildinfo.Read(bytes.NewReader(data)); err == nil {
			if v := strings.TrimPrefix(bi.GoVersion, "go"); v != "" {
				out = append(out, Dependency{"Go", "stdlib", strings.SplitN(v, " ", 2)[0], "Go toolchain"})
			}
			for _, d := range bi.Deps {
				m := d
				if d.Replace != nil {
					m = d.Replace
				}
				if m.Version != "" && m.Version != "(devel)" {
					out = append(out, Dependency{"Go", m.Path, m.Version, "Go build info"})
				}
			}
		}
	case "ZIP":
		out = append(out, zipDeps(data, "", 0)...)
	}
	return dedupDeps(out)
}

func zipDeps(data []byte, prefix string, depth int) []Dependency {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil
	}
	var out []Dependency
	for _, f := range zr.File {
		name := f.Name
		switch {
		case strings.HasPrefix(name, "META-INF/maven/") && strings.HasSuffix(name, "/pom.properties"):
			if b := readZipFile(f, 64<<10); b != nil {
				p := parseProps(b)
				if p["groupId"] != "" && p["artifactId"] != "" && p["version"] != "" {
					out = append(out, Dependency{"Maven", p["groupId"] + ":" + p["artifactId"], p["version"], prefix + name})
				}
			}
		case strings.HasPrefix(name, "META-INF/") && strings.HasSuffix(name, ".version") && strings.Count(name, "/") == 1:
			// AndroidX / Google Play services: META-INF/androidx.core_core.version → "1.9.0"
			base := strings.TrimSuffix(path.Base(name), ".version")
			if i := strings.Index(base, "_"); i > 0 {
				if b := readZipFile(f, 256); b != nil {
					v := strings.TrimSpace(string(b))
					if v != "" && !strings.ContainsAny(v, " \n") {
						out = append(out, Dependency{"Maven", base[:i] + ":" + base[i+1:], v, prefix + name})
					}
				}
			}
		case depth == 0 && strings.HasSuffix(strings.ToLower(name), ".jar") && f.UncompressedSize64 < 64<<20:
			if b := readZipFile(f, 64<<20); b != nil {
				out = append(out, zipDeps(b, prefix+name+"!/", depth+1)...)
			}
		}
	}
	return out
}

func readZipFile(f *zip.File, max int64) []byte {
	rc, err := f.Open()
	if err != nil {
		return nil
	}
	defer rc.Close()
	b, err := io.ReadAll(io.LimitReader(rc, max))
	if err != nil {
		return nil
	}
	return b
}

func parseProps(b []byte) map[string]string {
	m := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m
}

func dedupDeps(in []Dependency) []Dependency {
	seen := map[string]bool{}
	out := []Dependency{}
	for _, d := range in {
		k := d.Ecosystem + "|" + d.Name + "|" + d.Version
		if !seen[k] {
			seen[k] = true
			out = append(out, d)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// Vuln is a known vulnerability affecting a dependency.
type Vuln struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Summary  string   `json:"summary,omitempty"`
	Severity string   `json:"severity,omitempty"` // CVSS vector or database severity label
	Fixed    string   `json:"fixed,omitempty"`    // first fixed version, when known
	URL      string   `json:"url"`
}

// DepVulns pairs a dependency with its known vulnerabilities.
type DepVulns struct {
	Dependency
	Vulns []Vuln `json:"vulns"`
}

// OSVEndpoint is the public OSV API (osv.dev). Overridable for tests.
var OSVEndpoint = "https://api.osv.dev"

// CheckOSV queries OSV for every dependency. It sends only ecosystem, package
// name and version. Detail lookups are capped at maxDetails vulnerabilities.
func CheckOSV(ctx context.Context, client *http.Client, deps []Dependency, maxDetails int) ([]DepVulns, error) {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	out := make([]DepVulns, len(deps))
	for i, d := range deps {
		out[i] = DepVulns{Dependency: d, Vulns: []Vuln{}}
	}
	ids := make([][]string, len(deps))
	for start := 0; start < len(deps); start += 500 {
		end := min(start+500, len(deps))
		type q struct {
			Package struct {
				Name      string `json:"name"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			Version string `json:"version"`
		}
		var body struct {
			Queries []q `json:"queries"`
		}
		for _, d := range deps[start:end] {
			var x q
			x.Package.Name, x.Package.Ecosystem, x.Version = d.Name, d.Ecosystem, d.Version
			body.Queries = append(body.Queries, x)
		}
		var resp struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
			} `json:"results"`
		}
		if err := osvPost(ctx, client, "/v1/querybatch", body, &resp); err != nil {
			return nil, err
		}
		for i, r := range resp.Results {
			for _, v := range r.Vulns {
				ids[start+i] = append(ids[start+i], v.ID)
			}
		}
	}
	// details (summary, aliases, severity, fixed version), with bounded concurrency
	details := map[string]*Vuln{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	n := 0
	for _, l := range ids {
		for _, id := range l {
			mu.Lock()
			_, have := details[id]
			if !have && n < maxDetails {
				details[id] = nil
				n++
				wg.Add(1)
				go func(id string) {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					v := osvDetail(ctx, client, id)
					mu.Lock()
					details[id] = v
					mu.Unlock()
				}(id)
			}
			mu.Unlock()
		}
	}
	wg.Wait()
	for i, l := range ids {
		for _, id := range l {
			v := details[id]
			if v == nil {
				v = &Vuln{ID: id, URL: "https://osv.dev/vulnerability/" + id}
			}
			vv := *v
			vv.Fixed = fixedFor(v, out[i].Name, out[i].Version)
			out[i].Vulns = append(out[i].Vulns, vv)
		}
	}
	return out, nil
}

// fixedVersions is filled by osvDetail: vuln id → package → first fixed version.
var (
	fixedMu       sync.Mutex
	fixedVersions = map[string]map[string][]string{}
)

// fixedFor picks the lowest fixed version above the installed one (several
// release lines can each have their own fix).
func fixedFor(v *Vuln, pkg, have string) string {
	fixedMu.Lock()
	defer fixedMu.Unlock()
	best := ""
	for _, f := range fixedVersions[v.ID][pkg] {
		if compareVersions(f, have) > 0 && (best == "" || compareVersions(f, best) < 0) {
			best = f
		}
	}
	return best
}

// compareVersions compares dotted numeric versions ("v1.2.3", "1.25.8",
// "2.13.4.2"); non-numeric suffixes are ignored.
func compareVersions(a, b string) int {
	pa, pb := versionParts(a), versionParts(b)
	for i := 0; i < max(len(pa), len(pb)); i++ {
		var x, y int
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

func versionParts(v string) []int {
	v = strings.TrimPrefix(strings.TrimPrefix(v, "go"), "v")
	if i := strings.IndexAny(v, "-+ "); i >= 0 {
		v = v[:i]
	}
	var out []int
	for _, p := range strings.Split(v, ".") {
		n := 0
		for _, c := range p {
			if c < '0' || c > '9' {
				break
			}
			n = n*10 + int(c-'0')
		}
		out = append(out, n)
	}
	return out
}

func osvPost(ctx context.Context, client *http.Client, p string, body, into any) error {
	b, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, OSVEndpoint+p, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("OSV request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("OSV returned HTTP %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(into)
}

func osvDetail(ctx context.Context, client *http.Client, id string) *Vuln {
	v := &Vuln{ID: id, URL: "https://osv.dev/vulnerability/" + id}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, OSVEndpoint+"/v1/vulns/"+id, nil)
	if err != nil {
		return v
	}
	resp, err := client.Do(req)
	if err != nil {
		return v
	}
	defer resp.Body.Close()
	var d struct {
		Summary  string   `json:"summary"`
		Details  string   `json:"details"`
		Aliases  []string `json:"aliases"`
		Severity []struct {
			Type  string `json:"type"`
			Score string `json:"score"`
		} `json:"severity"`
		DatabaseSpecific struct {
			Severity string `json:"severity"`
		} `json:"database_specific"`
		Affected []struct {
			Package struct {
				Name string `json:"name"`
			} `json:"package"`
			Ranges []struct {
				Events []map[string]string `json:"events"`
			} `json:"ranges"`
		} `json:"affected"`
	}
	if resp.StatusCode != 200 || json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&d) != nil {
		return v
	}
	v.Summary = d.Summary
	if v.Summary == "" {
		v.Summary = firstSentence(d.Details)
	}
	v.Aliases = d.Aliases
	if d.DatabaseSpecific.Severity != "" {
		v.Severity = d.DatabaseSpecific.Severity
	} else if len(d.Severity) > 0 {
		v.Severity = d.Severity[0].Score
	}
	fixedMu.Lock()
	for _, a := range d.Affected {
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if f := e["fixed"]; f != "" {
					if fixedVersions[id] == nil {
						fixedVersions[id] = map[string][]string{}
					}
					fixedVersions[id][a.Package.Name] = append(fixedVersions[id][a.Package.Name], f)
				}
			}
		}
	}
	fixedMu.Unlock()
	return v
}

func firstSentence(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if i := strings.Index(s, ". "); i > 0 && i < 240 {
		return s[:i+1]
	}
	if len(s) > 240 {
		return s[:240] + "…"
	}
	return s
}
