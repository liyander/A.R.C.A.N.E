package report

import (
	"strings"
	"testing"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
)

func TestMarkdownShowsProofVerificationAndMissingProof(t *testing.T) {
	proven := &db.Node{ID: 7, Payload: []byte(`{"vulnclass":"sqli","name":"UNION SQLi in category","severity":"high","summary":"version leaked","evidence":{"poc":"GET /filter?category=x' UNION SELECT banner,NULL FROM v$version--"}}`)}
	bare := &db.Node{ID: 8, Payload: []byte(`{"vulnclass":"xss","name":"Reflected XSS","severity":"medium","summary":"claimed"}`)}
	md := Markdown(Input{
		Title: "lab", GeneratedAt: time.Unix(0, 0),
		Findings: []*db.Node{proven, bare},
		Evidence: map[int64][]Exchange{7: {{
			Source: "matched", Method: "GET", URL: "https://lab.example.test/filter?category=x", Status: 200,
			Request:    "GET /filter?category=x HTTP/1.1\nHost: lab.example.test",
			Response:   "HTTP/1.1 200 OK\n\n<th>Oracle Database 11g</th>",
			Screenshot: "/api/evidence/screens/" + strings.Repeat("a", 64) + ".png",
		}}},
		Verification: map[int64]Verification{7: {Verdict: "confirmed", Summary: "replayed; banner returned"}},
	})
	for _, want := range []string{
		"independently re-verified: **1**",
		"**confirmed** by the Verifier — replayed; banner returned",
		"proxy traffic matching the PoC URL (not attached by the agent)",
		"<th>Oracle Database 11g</th>",
		"![Proof 1 response](/api/evidence/screens/",
		"status **200**",
		"_no request/response was captured for this finding — treat it as unproven until reproduced._",
		"**Independent verification:** not run",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report missing %q\n---\n%s", want, md)
		}
	}
}

// A response containing a fence cannot break out of its code block.
func TestMarkdownProofFenceHardened(t *testing.T) {
	n := &db.Node{ID: 1, Payload: []byte(`{"name":"x","severity":"low"}`)}
	md := Markdown(Input{Findings: []*db.Node{n}, Evidence: map[int64][]Exchange{1: {{Source: "bound", Response: "HTTP/1.1 200 OK\n\n```\n# injected heading"}}}})
	if strings.Contains(md, "\n# injected heading\n```\n") && !strings.Contains(md, "````http") {
		t.Fatalf("fence not hardened:\n%s", md)
	}
}
