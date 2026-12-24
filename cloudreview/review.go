// Package cloudreview reads the setup of a cloud account or a Kubernetes
// cluster and reports what is open to the internet, what is allowed too much,
// and how somebody could get from there to the rights of an administrator.
//
// It only reads. Every request passes guard, which refuses all others. It never
// asks for the content of secrets, files or databases.
package cloudreview

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/scan"
)

// Path is a way to the rights of an administrator.
type Path struct {
	Title    string   `json:"title"`
	Severity string   `json:"severity"`
	Steps    []string `json:"steps"`
}

// Data is what a review found out besides its checks.
type Data struct {
	Account string         `json:"account"`
	Counts  map[string]int `json:"counts"` // what was looked at
	Paths   []Path         `json:"paths"`
}

// Review is one run.
type Review struct {
	HTTP *http.Client
	Env  scan.Env
	Data Data

	done, total int
	Requests    int
}

func (r *Review) init(total int) {
	r.total = total
	r.Data.Counts = map[string]int{}
	r.Data.Paths = []Path{}
	if r.HTTP == nil {
		r.HTTP = &http.Client{Timeout: 40 * time.Second}
	}
	// A redirect could carry the credentials to another place.
	h := *r.HTTP
	h.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	r.HTTP = &h
}

func (r *Review) step(note string) {
	r.Env.Progress(min(r.done, r.total), r.total, note)
	r.done++
}

func (r *Review) add(status, sev, key, cat, target, title, summary, fix string, ev ...any) {
	x := scan.Result{Key: key, Title: title, Severity: sev, Status: status, Category: cat, Target: target, Summary: summary, Fix: fix}
	for _, e := range ev {
		s, ok := e.(string)
		if !ok {
			b, _ := json.MarshalIndent(e, "", "  ")
			s = string(b)
		}
		if s != "" && s != "null" {
			x.Evidence = append(x.Evidence, scan.Evidence{Label: "Setting", Text: s})
		}
	}
	r.Env.Report(x)
}

func (r *Review) pass(key, cat, target, title string) {
	r.add(scan.Pass, "info", key, cat, target, title, "", "")
}

func (r *Review) path(sev, key, target, title, fix string, steps ...string) {
	r.Data.Paths = append(r.Data.Paths, Path{title, sev, steps})
	r.add(scan.Fail, sev, key, "Ways to administrator", target, title, "Step by step:\n"+strings.Join(numbered(steps), "\n"), fix)
}

func numbered(l []string) []string {
	out := make([]string, len(l))
	for i, s := range l {
		out[i] = fmt.Sprintf("%d. %s", i+1, s)
	}
	return out
}

// miss notes something that could not be read. Only a cancelled review ends.
func (r *Review) miss(ctx context.Context, what string, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var se *statusError
	why := err.Error()
	if errors.As(err, &se) && (se.code == 401 || se.code == 403) {
		why = "the credentials may not read it. " + why
	}
	r.add(scan.Skipped, "info", "cloud-unread", "Coverage", what, "Could not be read: "+what, scan.Clip(why, 600), "Give the account you use for the review the right to read this, for example with the provider's read-only security role.")
	return nil
}

type statusError struct {
	code int
	body string
}

func (e *statusError) Error() string {
	return fmt.Sprintf("status %d: %s", e.code, strings.Join(strings.Fields(scan.Clip(e.body, 400)), " "))
}

// ── only reading ─────────────────────────────────────────────────────────────

var (
	awsRead   = regexp.MustCompile(`^(Get|List|Describe)[A-Za-z]+$|^GenerateCredentialReport$`)
	hiddenAWS = regexp.MustCompile(`^Get(Object|SecretValue|Parameters?|PasswordData|SessionToken|FederationToken)`)
)

var errNotRead = errors.New("refused: this request could change something")

// guard lets only requests through that read. action is the name of the
// operation where the method does not tell.
func guard(provider, method, path, action string) error {
	switch provider {
	case "aws":
		if awsRead.MatchString(action) && !hiddenAWS.MatchString(action) && (method == "GET" || method == "POST") {
			return nil
		}
	case "gcp":
		if method == "GET" || (method == "POST" && strings.HasSuffix(path, ":getIamPolicy")) {
			return nil
		}
	case "azure", "kubernetes":
		if method == "GET" && !regexp.MustCompile(`(?i)/(secrets|listkeys|exec|attach|proxy|portforward)(/|$)`).MatchString(path) {
			return nil
		}
	case "login": // getting a token
		if method == "POST" {
			return nil
		}
	}
	return errNotRead
}

func (r *Review) do(provider, action string, q *http.Request) ([]byte, error) {
	if err := guard(provider, q.Method, q.URL.Path, action); err != nil {
		return nil, err
	}
	for try := 0; ; try++ {
		r.Requests++
		if q.GetBody != nil {
			q.Body, _ = q.GetBody()
		}
		res, err := r.HTTP.Do(q)
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(res.Body, 64<<20))
		res.Body.Close()
		if err != nil {
			return nil, err
		}
		if (res.StatusCode == 429 || res.StatusCode == 503 || strings.Contains(scan.Clip(string(b), 500), "Throttling")) && try < 4 {
			select {
			case <-q.Context().Done():
				return nil, q.Context().Err()
			case <-time.After(time.Duration(1<<try) * time.Second):
				continue
			}
		}
		if res.StatusCode >= 300 {
			return b, &statusError{res.StatusCode, string(b)}
		}
		return b, nil
	}
}

// getJSON reads address into v, with a bearer token.
func (r *Review) getJSON(ctx context.Context, provider, method, u, token string, v any) error {
	var body io.Reader
	if method == "POST" {
		body = strings.NewReader("{}")
	}
	q, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return err
	}
	q.Header.Set("Accept", "application/json")
	if method == "POST" {
		q.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		q.Header.Set("Authorization", "Bearer "+token)
	}
	b, err := r.do(provider, "", q)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

// ── ports ────────────────────────────────────────────────────────────────────

var risky = map[int]string{21: "FTP", 22: "SSH", 23: "Telnet", 135: "RPC", 445: "SMB", 1433: "SQL Server", 1521: "Oracle", 2049: "NFS", 2375: "Docker", 2379: "etcd", 3306: "MySQL", 3389: "Remote Desktop", 5432: "PostgreSQL", 5601: "Kibana",
	5900: "VNC", 5985: "WinRM", 6379: "Redis", 6443: "Kubernetes", 8020: "Hadoop", 9200: "Elasticsearch", 10250: "Kubelet", 11211: "Memcached", 27017: "MongoDB"}

// open names the risky services between two ports.
func open(from, to int) (names []string) {
	if from <= 0 && to >= 65535 {
		return []string{"every port"}
	}
	var l []int
	for p := range risky {
		if p >= from && p <= to {
			l = append(l, p)
		}
	}
	sort.Ints(l)
	for _, p := range l {
		names = append(names, fmt.Sprintf("%s (%d)", risky[p], p))
	}
	return names
}

func portSeverity(names []string) string {
	for _, n := range names {
		if n != "SSH (22)" && n != "Remote Desktop (3389)" {
			return "high"
		}
	}
	return "medium"
}

func everybody(cidr string) bool { return cidr == "0.0.0.0/0" || cidr == "::/0" }

func some(l []string, n int) string {
	if len(l) <= n {
		return strings.Join(l, ", ")
	}
	return strings.Join(l[:n], ", ") + fmt.Sprintf(" and %d more", len(l)-n)
}

var secretName = regexp.MustCompile(`(?i)(password|passwd|secret|token|api_?key|private_?key|credential|connection_?string)`)

func last(s, sep string) string { return s[strings.LastIndex(s, sep)+1:] }
