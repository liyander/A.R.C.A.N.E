package report

import (
	"fmt"
	"html"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
)

// Client report: a deliverable for the people who own the tested system. It
// opens with an executive summary (overall risk, counts, top issues, scope),
// then one section per finding. False positives and ignored findings are left
// out. Markdown is the source; HTML is a standalone, print-ready page (the
// browser's "Save as PDF" produces the PDF).

// ClientReportOptions are the cover details.
type ClientReportOptions struct {
	Title  string
	Client string
	Author string
}

var openStatuses = map[string]bool{"": true, db.FindingPending: true, db.FindingInProgress: true, db.FindingConfirmed: true}

// clientFindings drops findings that are not real issues.
func clientFindings(fs []*db.DBFinding) []*db.DBFinding {
	out := make([]*db.DBFinding, 0, len(fs))
	for _, f := range fs {
		if f.Status == db.FindingFalsePositive || f.Status == db.FindingIgnored {
			continue
		}
		out = append(out, f)
	}
	sortFindingsForExport(out)
	return out
}

func overallRisk(fs []*db.DBFinding) string {
	best := "none"
	for _, f := range fs {
		if !openStatuses[f.Status] {
			continue
		}
		if best == "none" || severityRank(f.Severity) < severityRank(best) {
			best = strings.ToLower(nz(f.Severity, "info"))
		}
	}
	return best
}

var riskText = map[string]string{
	"critical": "Critical. At least one open issue allows serious compromise and should be fixed immediately.",
	"high":     "High. Open issues could lead to significant data exposure or account compromise; fix them as a priority.",
	"medium":   "Medium. Open issues weaken the security of the system and should be scheduled for remediation.",
	"low":      "Low. Only minor issues remain open.",
	"info":     "Informational. No exploitable issues remain open.",
	"none":     "No open issues. Every reported issue has been resolved or none were found.",
}

// ClientReportMarkdown renders the client report as Markdown.
func ClientReportMarkdown(fs []*db.DBFinding, opt ClientReportOptions, now time.Time) string {
	items := clientFindings(fs)
	var b strings.Builder
	fmt.Fprintf(&b, "# %s\n\n", nz(opt.Title, "Security Assessment Report"))
	if opt.Client != "" {
		fmt.Fprintf(&b, "**Prepared for:** %s  \n", opt.Client)
	}
	if opt.Author != "" {
		fmt.Fprintf(&b, "**Prepared by:** %s  \n", opt.Author)
	}
	fmt.Fprintf(&b, "**Date:** %s\n\n", now.Format("2 January 2006"))

	b.WriteString("## Executive summary\n\n")
	risk := overallRisk(items)
	fmt.Fprintf(&b, "**Overall risk: %s**\n\n", riskText[risk])

	counts := map[string]int{}
	open := map[string]int{}
	for _, f := range items {
		sev := strings.ToLower(nz(f.Severity, "info"))
		counts[sev]++
		if openStatuses[f.Status] {
			open[sev]++
		}
	}
	b.WriteString("| Severity | Reported | Still open |\n| --- | --- | --- |\n")
	for _, s := range []string{"critical", "high", "medium", "low", "info"} {
		if s == "info" && counts[s] == 0 {
			continue
		}
		fmt.Fprintf(&b, "| %s | %d | %d |\n", titleCase(s), counts[s], open[s])
	}
	b.WriteString("\n")

	if len(items) > 0 {
		b.WriteString("**Most important issues:**\n\n")
		for i, f := range items {
			if i == 5 {
				break
			}
			fmt.Fprintf(&b, "%d. **%s** (%s): %s\n", i+1, findingTitle(f), titleCase(nz(f.Severity, "info")), oneLine(nz(f.Summary, "see details below"), 220))
		}
		b.WriteString("\n")
	}

	scopes := map[string]bool{}
	for _, f := range items {
		if d := strings.TrimSpace(f.TaskDescription); d != "" {
			scopes[oneLine(d, 160)] = true
		}
	}
	if len(scopes) > 0 {
		b.WriteString("## Scope\n\n")
		keys := make([]string, 0, len(scopes))
		for k := range scopes {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "- %s\n", k)
		}
		b.WriteString("\n")
	}

	b.WriteString("## Findings overview\n\n")
	if len(items) == 0 {
		b.WriteString("No issues were found in the assessed scope.\n\n")
	} else {
		b.WriteString("| # | Issue | Severity | Status |\n| --- | --- | --- | --- |\n")
		for i, f := range items {
			fmt.Fprintf(&b, "| %d | %s | %s | %s |\n", i+1, strings.ReplaceAll(findingTitle(f), "|", "/"), titleCase(nz(f.Severity, "info")), statusLabel(f.Status))
		}
		b.WriteString("\n## Detailed findings\n\n")
	}
	for i, f := range items {
		fmt.Fprintf(&b, "### %d. %s\n\n", i+1, findingTitle(f))
		fmt.Fprintf(&b, "**Severity:** %s · **Status:** %s", titleCase(nz(f.Severity, "info")), statusLabel(f.Status))
		if f.VulnClass != "" {
			fmt.Fprintf(&b, " · **Class:** %s", f.VulnClass)
		}
		b.WriteString("\n\n")
		if s := strings.TrimSpace(f.Summary); s != "" {
			b.WriteString(s + "\n\n")
		}
		if r := strings.TrimSpace(f.Report); r != "" {
			b.WriteString(demoteHeadings(r) + "\n\n")
		} else if e := strings.TrimSpace(f.Evidence); e != "" {
			fence := fenceFor(e)
			b.WriteString("**Evidence**\n\n" + fence + "\n" + e + "\n" + fence + "\n\n")
		}
	}
	return b.String()
}

func titleCase(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func statusLabel(s string) string {
	switch s {
	case "", db.FindingPending, db.FindingInProgress:
		return "Open"
	case db.FindingConfirmed:
		return "Open (confirmed)"
	case db.FindingFixed, db.FindingResolved:
		return "Resolved"
	}
	return titleCase(strings.ReplaceAll(s, "_", " "))
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

var headingRe = regexp.MustCompile(`(?m)^(#{1,4}) `)

// demoteHeadings pushes a finding report's headings below the finding title.
func demoteHeadings(md string) string {
	return headingRe.ReplaceAllStringFunc(md, func(h string) string {
		n := strings.Count(h, "#") + 3
		if n > 6 {
			n = 6
		}
		return strings.Repeat("#", n) + " "
	})
}

// ── Markdown → HTML ──────────────────────────────────────────────────────────

// ClientReportHTML renders the client report as one standalone HTML page.
func ClientReportHTML(fs []*db.DBFinding, opt ClientReportOptions, now time.Time) string {
	body := MarkdownToHTML(ClientReportMarkdown(fs, opt, now))
	return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>` + html.EscapeString(nz(opt.Title, "Security Assessment Report")) + `</title>
<style>
:root{--ink:#1d2433;--muted:#5b6475;--line:#dfe3ea;--accent:#2f5bd3}
*{box-sizing:border-box}
body{font:15px/1.6 -apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:var(--ink);max-width:860px;margin:40px auto;padding:0 28px}
h1{font-size:30px;line-height:1.2;margin:0 0 18px;padding-bottom:14px;border-bottom:3px solid var(--accent)}
h2{font-size:21px;margin:38px 0 12px;padding-bottom:6px;border-bottom:1px solid var(--line)}
h3{font-size:17px;margin:30px 0 8px;break-after:avoid}
h4,h5,h6{font-size:15px;margin:20px 0 6px}
table{border-collapse:collapse;width:100%;margin:10px 0 18px;font-size:14px}
th,td{border:1px solid var(--line);padding:6px 10px;text-align:left;vertical-align:top}
th{background:#f4f6fa}
pre{background:#f6f8fb;border:1px solid var(--line);border-radius:6px;padding:12px;overflow-x:auto;font-size:12.5px;line-height:1.45;white-space:pre-wrap;word-break:break-word}
code{font-family:ui-monospace,"Cascadia Mono",Consolas,monospace;font-size:.92em}
p code,li code,td code{background:#f1f3f7;padding:1px 4px;border-radius:4px}
@media print{body{margin:0;max-width:none}h2{break-before:auto}pre,table{break-inside:avoid}a{color:inherit}}
</style></head><body>
` + body + `
</body></html>
`
}

var (
	reBold   = regexp.MustCompile(`\*\*([^*]+)\*\*`)
	reItalic = regexp.MustCompile(`(^|[\s(])_([^_]+)_`)
	reCode   = regexp.MustCompile("`([^`]+)`")
	reLink   = regexp.MustCompile(`\[([^\]]+)\]\((https?://[^)\s]+)\)`)
	reOL     = regexp.MustCompile(`^\d+\.\s+`)
)

// inline renders inline Markdown after escaping HTML, so report text can never
// inject markup.
func inline(s string) string {
	var codes []string
	s = reCode.ReplaceAllStringFunc(s, func(m string) string {
		codes = append(codes, "<code>"+html.EscapeString(m[1:len(m)-1])+"</code>")
		return fmt.Sprintf("\x00%d\x00", len(codes)-1)
	})
	s = html.EscapeString(s)
	s = reLink.ReplaceAllString(s, `<a href="$2">$1</a>`)
	s = reBold.ReplaceAllString(s, "<strong>$1</strong>")
	s = reItalic.ReplaceAllString(s, "$1<em>$2</em>")
	s = strings.ReplaceAll(s, "  \n", "<br>")
	for i, c := range codes {
		s = strings.Replace(s, fmt.Sprintf("\x00%d\x00", i), c, 1)
	}
	return s
}

// MarkdownToHTML converts the Markdown subset used in reports: headings, fenced
// code, tables, ordered and unordered lists, paragraphs, bold, italic, code, links.
func MarkdownToHTML(md string) string {
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	var b strings.Builder
	var para []string
	flush := func() {
		if len(para) > 0 {
			b.WriteString("<p>" + inline(strings.Join(para, "\n")) + "</p>\n")
			para = nil
		}
	}
	for i := 0; i < len(lines); i++ {
		ln := lines[i]
		t := strings.TrimSpace(ln)
		switch {
		case strings.HasPrefix(t, "```") || strings.HasPrefix(t, "~~~"):
			flush()
			fence := t[:3]
			for _, c := range t[3:] {
				if string(c) != fence[:1] {
					break
				}
				fence += fence[:1]
			}
			var code []string
			for i++; i < len(lines) && !strings.HasPrefix(strings.TrimSpace(lines[i]), fence); i++ {
				code = append(code, lines[i])
			}
			b.WriteString("<pre><code>" + html.EscapeString(strings.Join(code, "\n")) + "</code></pre>\n")
		case t == "":
			flush()
		case strings.HasPrefix(t, "#"):
			flush()
			n := len(t) - len(strings.TrimLeft(t, "#"))
			if n > 6 || len(t) <= n || t[n] != ' ' {
				para = append(para, ln)
				continue
			}
			fmt.Fprintf(&b, "<h%d>%s</h%d>\n", n, inline(strings.TrimSpace(t[n:])), n)
		case strings.HasPrefix(t, "|") && i+1 < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i+1]), "|") && strings.Contains(lines[i+1], "---"):
			flush()
			cells := func(row string) []string {
				row = strings.Trim(strings.TrimSpace(row), "|")
				parts := strings.Split(row, "|")
				for k := range parts {
					parts[k] = strings.TrimSpace(parts[k])
				}
				return parts
			}
			b.WriteString("<table><thead><tr>")
			for _, c := range cells(t) {
				b.WriteString("<th>" + inline(c) + "</th>")
			}
			b.WriteString("</tr></thead><tbody>\n")
			for i += 2; i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), "|"); i++ {
				b.WriteString("<tr>")
				for _, c := range cells(lines[i]) {
					b.WriteString("<td>" + inline(c) + "</td>")
				}
				b.WriteString("</tr>\n")
			}
			i--
			b.WriteString("</tbody></table>\n")
		case strings.HasPrefix(t, "- ") || strings.HasPrefix(t, "* ") || reOL.MatchString(t):
			flush()
			ordered := reOL.MatchString(t)
			tag := "ul"
			if ordered {
				tag = "ol"
			}
			b.WriteString("<" + tag + ">\n")
			for ; i < len(lines); i++ {
				u := strings.TrimSpace(lines[i])
				var item string
				switch {
				case ordered && reOL.MatchString(u):
					item = reOL.ReplaceAllString(u, "")
				case !ordered && (strings.HasPrefix(u, "- ") || strings.HasPrefix(u, "* ")):
					item = u[2:]
				default:
					item = ""
				}
				if item == "" {
					break
				}
				b.WriteString("<li>" + inline(item) + "</li>\n")
			}
			i--
			b.WriteString("</" + tag + ">\n")
		default:
			para = append(para, ln)
		}
	}
	flush()
	return b.String()
}
