// Package report renders a deliverable Markdown report from the exploration
// graph: confirmed findings (with severity/evidence) (docs §15 P5).
package report

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
)

// Input bundles what the report needs.
type Input struct {
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.Node
	// Evidence and Verification are keyed by the finding's exploration node ID.
	Evidence     map[int64][]Exchange
	Verification map[int64]Verification
	PoCs         map[int64][]PoC
}

// PoC is a saved reproduction script for a finding.
type PoC struct {
	ID       int64
	Title    string
	Language string
	Status   string // untested | reproduced | failed
	LastRun  time.Time
	Script   string
}

// Exchange is one HTTP request/response shown as proof under a finding.
type Exchange struct {
	// Source is "bound" for traffic the agent attached to the finding (a
	// hash-verified snapshot) or "matched" for proxy traffic the report found
	// by the finding's PoC URL, which the agent did not attach itself.
	Source     string
	Role       string // baseline | proof | verification | supporting
	Note       string
	Method     string
	URL        string
	Status     int
	CapturedAt time.Time
	Request    string // raw HTTP text, already excerpted
	Response   string // raw HTTP text, already excerpted
	SHA256     string // response body hash (bound snapshots)
	Screenshot string // URL of a rendering of the captured response, if any
}

// Verification is an independent second opinion on a finding.
type Verification struct {
	Verdict string // confirmed | disputed | inconclusive
	Summary string
	By      string
	At      time.Time
}

type findingView struct {
	NodeID    int64
	VulnClass string
	Name      string
	Severity  string
	Summary   string
	PoC       string
}

func parseFinding(n *db.Node) findingView {
	var p struct {
		VulnClass string `json:"vulnclass"`
		Name      string `json:"name"`
		Severity  string `json:"severity"`
		Summary   string `json:"summary"`
		Evidence  struct {
			PoC string `json:"poc"`
		} `json:"evidence"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return findingView{n.ID, p.VulnClass, p.Name, p.Severity, p.Summary, p.Evidence.PoC}
}

var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "": 4}

// Unknown severities share the unclassified rank, matching the DB's ordering.
func severityRank(severity string) int {
	if rank, ok := sevRank[severity]; ok {
		return rank
	}
	return sevRank[""]
}

// Markdown renders the report.
func Markdown(in Input) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Penetration Test Report — %s\n\n", nz(in.Title, "Untitled task"))
	fmt.Fprintf(&b, "- **Goal**: %s\n", nz(in.Goal, "(not specified)"))
	fmt.Fprintf(&b, "- **Generated at**: %s\n\n", in.GeneratedAt.Format("2006-01-02 15:04:05"))

	// summary
	fmt.Fprintf(&b, "## Summary\n\n")
	fmt.Fprintf(&b, "- Confirmed findings: **%d**\n", len(in.Findings))
	if len(in.Findings) > 0 {
		withProof, verified := 0, 0
		for _, n := range in.Findings {
			if len(in.Evidence[n.ID]) > 0 {
				withProof++
			}
			if v, ok := in.Verification[n.ID]; ok && v.Verdict == "confirmed" {
				verified++
			}
		}
		fmt.Fprintf(&b, "- With captured request/response proof: **%d** · independently re-verified: **%d**\n", withProof, verified)
	}
	fmt.Fprintf(&b, "- Assets: ")
	var types []string
	for t := range in.AssetCounts {
		types = append(types, t)
	}
	sort.Strings(types)
	for i, t := range types {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%s %d", t, in.AssetCounts[t])
	}
	b.WriteString("\n\n")

	// findings
	fmt.Fprintf(&b, "## Findings\n\n")
	if len(in.Findings) == 0 {
		b.WriteString("_No vulnerabilities were confirmed in this run._\n\n")
	} else {
		fs := make([]findingView, 0, len(in.Findings))
		for _, n := range in.Findings {
			fs = append(fs, parseFinding(n))
		}
		sort.SliceStable(fs, func(i, j int) bool { return severityRank(fs[i].Severity) < severityRank(fs[j].Severity) })
		for i, f := range fs {
			fmt.Fprintf(&b, "### %d. [%s] %s\n\n", i+1, strings.ToUpper(nz(f.Severity, "info")), nz(f.Name, nz(f.VulnClass, "Uncategorized")))
			fmt.Fprintf(&b, "%s\n\n", nz(f.Summary, ""))
			if v, ok := in.Verification[f.NodeID]; ok {
				fmt.Fprintf(&b, "**Independent verification:** %s%s\n\n", verdictLabel(v.Verdict), nzPrefix(" — ", oneLine(v.Summary, 400)))
			} else {
				b.WriteString("**Independent verification:** not run\n\n")
			}
			if f.PoC != "" {
				fence := fenceFor(f.PoC)
				fmt.Fprintf(&b, "**PoC (as written by the agent):**\n\n%s\n%s\n%s\n\n", fence, f.PoC, fence)
			}
			writeExchanges(&b, in.Evidence[f.NodeID])
			writePoCs(&b, in.PoCs[f.NodeID])
		}
	}

	return b.String()
}

func nz(s, d string) string {
	if strings.TrimSpace(s) == "" {
		return d
	}
	return s
}

// fenceFor returns a fence strictly longer than any run of backticks in s (the CommonMark-hardened approach),
// so untrusted evidence/PoC text cannot close the code block early and inject Markdown structure into the report.
func fenceFor(s string) string {
	maxRun, n := 2, 0
	for _, c := range s {
		if c == '`' {
			n++
			continue
		}
		if n > maxRun {
			maxRun = n
		}
		n = 0
	}
	if n > maxRun {
		maxRun = n
	}
	return strings.Repeat("`", maxRun+1)
}

func writeExchanges(b *strings.Builder, exs []Exchange) {
	if len(exs) == 0 {
		b.WriteString("**Proof:** _no request/response was captured for this finding — treat it as unproven until reproduced._\n\n")
		return
	}
	for i, e := range exs {
		label := "captured traffic attached by the agent (hash-verified snapshot)"
		if e.Source == "matched" {
			label = "proxy traffic matching the PoC URL (not attached by the agent)"
		}
		title := strings.TrimSpace(e.Method + " " + e.URL)
		fmt.Fprintf(b, "**Proof %d** — %s", i+1, label)
		if e.Role != "" {
			fmt.Fprintf(b, " · %s", e.Role)
		}
		b.WriteString("\n\n")
		meta := []string{"`" + strings.ReplaceAll(title, "`", "'") + "`"}
		if e.Status > 0 {
			meta = append(meta, fmt.Sprintf("status **%d**", e.Status))
		}
		if !e.CapturedAt.IsZero() {
			meta = append(meta, "captured "+e.CapturedAt.Format("2006-01-02 15:04:05"))
		}
		if e.SHA256 != "" {
			meta = append(meta, "response sha256 `"+e.SHA256[:min(16, len(e.SHA256))]+"…`")
		}
		b.WriteString(strings.Join(meta, " · ") + "\n\n")
		if e.Note != "" {
			fmt.Fprintf(b, "> %s\n\n", oneLine(e.Note, 400))
		}
		if e.Request != "" {
			fence := fenceFor(e.Request)
			fmt.Fprintf(b, "Request:\n\n%shttp\n%s\n%s\n\n", fence, strings.TrimRight(e.Request, "\r\n"), fence)
		}
		if e.Response != "" {
			fence := fenceFor(e.Response)
			fmt.Fprintf(b, "Response:\n\n%shttp\n%s\n%s\n\n", fence, strings.TrimRight(e.Response, "\r\n"), fence)
		}
		if e.Screenshot != "" {
			fmt.Fprintf(b, "Screenshot of the captured response:\n\n![Proof %d response](%s)\n\n", i+1, e.Screenshot)
		}
	}
}

func verdictLabel(v string) string {
	switch v {
	case "confirmed":
		return "**confirmed** by the Verifier"
	case "disputed":
		return "**disputed** by the Verifier"
	case "inconclusive":
		return "inconclusive"
	}
	return nz(v, "pending")
}

func nzPrefix(prefix, s string) string {
	if s == "" {
		return ""
	}
	return prefix + s
}

func writePoCs(b *strings.Builder, pocs []PoC) {
	if len(pocs) == 0 {
		return
	}
	for _, p := range pocs {
		status := map[string]string{"reproduced": "**reproduced**", "failed": "**did not reproduce**"}[p.Status]
		if status == "" {
			status = "not run yet"
		}
		if !p.LastRun.IsZero() {
			status += " (last run " + p.LastRun.Format("2006-01-02 15:04") + ")"
		}
		fmt.Fprintf(b, "**Reproduce — PoC #%d:** %s · %s\n\n", p.ID, nz(p.Title, "script"), status)
		if p.Script != "" && len(p.Script) <= 12000 {
			lang := map[string]string{"python": "python", "bash": "bash", "powershell": "powershell"}[p.Language]
			fence := fenceFor(p.Script)
			fmt.Fprintf(b, "Script (%s):\n\n%s%s\n%s\n%s\n\n", nz(p.Language, "script"), fence, lang, strings.TrimRight(p.Script, "\n"), fence)
		}
	}
}
