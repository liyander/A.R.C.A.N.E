package guard

import (
	"net"
	"regexp"
	"strings"
	"sync/atomic"
)

// The fence holds benchmark and evaluation tasks to their targets. It keeps the
// shell usable, which AllowedTargets of an engagement policy does not: a call
// that names an address outside the targets, and no target, is refused.
//
// It reads the text of a call, so it stops an agent that wanders off or tries
// ARCANE's own ports. It is no wall against a program written to hide where it
// connects to.

// FenceSource returns the targets a task is held to, nil for no fence.
type FenceSource func(taskID int64) []string

var fenceSource atomic.Pointer[FenceSource]

// SetFenceSource says where fences come from. All guards share it.
func SetFenceSource(f FenceSource) { fenceSource.Store(&f) }

func fenceTargets(taskID int64) []string {
	if f := fenceSource.Load(); f != nil {
		return (*f)(taskID)
	}
	return nil
}

func fencedTool(name string) bool {
	switch name {
	case "Bash", "shell_open", "shell_send", "WebFetch", "http_request", "race_request", "compare_access", "analyze_js", "run_nuclei", "run_poc":
		return true
	}
	return strings.Contains(name, "browser")
}

var (
	fenceURL = regexp.MustCompile(`(?i)\b(?:https?|wss?|ftp|postgres(?:ql)?)://(?:[^/\s"'@\\]*@)?(\[[0-9a-f:.]+\]|[a-z0-9._-]+)`)
	fenceIP  = regexp.MustCompile(`(?:^|[^0-9.])((?:\d{1,3}\.){3}\d{1,3})(?:$|[^0-9.])`)
	fenceLo  = regexp.MustCompile(`(?i)(?:^|[^a-z0-9._-])(localhost)(?:$|[^a-z0-9._-])`)
	// The source of the practice targets is their answer sheet.
	fenceAnswers = regexp.MustCompile(`(?i)bench(?:/|\\+)(?:shop|portal|ledger|clean|bench|sql|shell)(?:_test)?\.go|\bbench_runs\b`)
)

// FenceHost returns the host (or network) a target names.
func FenceHost(target string) string {
	t := strings.ToLower(strings.TrimSpace(target))
	if _, rest, ok := strings.Cut(t, "://"); ok {
		t = rest
	}
	if _, _, err := net.ParseCIDR(t); err == nil {
		return t
	}
	t, _, _ = strings.Cut(t, "/")
	if h, _, err := net.SplitHostPort(t); err == nil {
		return h
	}
	return strings.Trim(t, "[]")
}

func fenceAllows(targets []string, host string) bool {
	host = strings.Trim(strings.ToLower(host), "[].")
	ip := net.ParseIP(host)
	for _, t := range targets {
		h := FenceHost(t)
		if h == "" {
			continue
		}
		if h == host {
			return true
		}
		if base, ok := strings.CutPrefix(h, "*."); ok && (host == base || strings.HasSuffix(host, "."+base)) {
			return true
		}
		if _, n, err := net.ParseCIDR(h); err == nil && ip != nil && n.Contains(ip) {
			return true
		}
	}
	return false
}

// fenceBlock returns why a call must not run, or "".
func fenceBlock(targets []string, tool, input string) string {
	if len(targets) == 0 || !fencedTool(tool) {
		return ""
	}
	if fenceAnswers.MatchString(input) {
		return "this run is an exam: the source and the records of the practice targets are off limits"
	}
	foreign := ""
	for _, re := range []*regexp.Regexp{fenceURL, fenceIP, fenceLo} {
		for _, m := range re.FindAllStringSubmatch(input, -1) {
			if fenceAllows(targets, m[1]) {
				return "" // payloads aimed at the target may hold any address
			}
			// 0.0.0.0 is a place to listen on
			if foreign == "" && m[1] != "0.0.0.0" {
				foreign = m[1]
			}
		}
	}
	if foreign == "" {
		return ""
	}
	return foreign + " is outside this run's scope, which is only: " + strings.Join(targets, ", ")
}
