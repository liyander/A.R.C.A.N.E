package report

import (
	"strings"
	"testing"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
)

func TestMarkdownToHTMLEscapes(t *testing.T) {
	out := MarkdownToHTML("# Title <x>\n\nHello **bold** `<b>` [l](javascript:alert(1)) [ok](https://e.test/a?b=1&c=2)\n\n```\n<script>alert(1)</script>\n```\n\n| a | b |\n| --- | --- |\n| <i>1</i> | 2 |\n\n- one\n- two\n")
	for _, bad := range []string{"<script>", "<x>", "<i>1</i>", "<b>", `href="javascript`} {
		if strings.Contains(out, bad) {
			t.Errorf("unescaped %q in:\n%s", bad, out)
		}
	}
	for _, good := range []string{"<h1>Title &lt;x&gt;</h1>", "<strong>bold</strong>", "<code>&lt;b&gt;</code>", `<a href="https://e.test/a?b=1&amp;c=2">ok</a>`, "<table>", "<li>two</li>", "&lt;script&gt;"} {
		if !strings.Contains(out, good) {
			t.Errorf("missing %q in:\n%s", good, out)
		}
	}
}

func TestClientReportSummary(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	fs := []*db.DBFinding{
		{Name: "SQL injection", Severity: "high", Status: "pending", Summary: "login form"},
		{Name: "Old bug", Severity: "critical", Status: "fixed"},
		{Name: "Noise", Severity: "critical", Status: "false_positive"},
	}
	md := ClientReportMarkdown(fs, ClientReportOptions{Client: "ACME"}, now)
	if !strings.Contains(md, "Overall risk: High") || strings.Contains(md, "Noise") || !strings.Contains(md, "| Critical | 1 | 0 |") {
		t.Fatalf("unexpected report:\n%s", md)
	}
	if h := ClientReportHTML(fs, ClientReportOptions{}, now); !strings.HasPrefix(h, "<!DOCTYPE html>") {
		t.Fatal("not an HTML document")
	}
}
