package db

import "testing"

func TestNormalizeScope(t *testing.T) {
	for in, want := range map[string]string{"https://API.Example.com:8443/x?y": "api.example.com", "*.example.com": "example.com", "10.0.0.1:80": "10.0.0.1", " example.com. ": "example.com"} {
		if got := NormalizeScope(in); got != want {
			t.Errorf("NormalizeScope(%q)=%q want %q", in, got, want)
		}
	}
}

func TestRecallTerms(t *testing.T) {
	got := RecallTerms("Test the GraphQL endpoint at https://api.shop.example/graphql for IDOR in the orders query", 10)
	want := map[string]bool{"graphql": true, "idor": true, "orders": true, "query": true}
	for _, w := range got {
		if w == "the" || w == "test" || w == "endpoint" || w == "for" {
			t.Errorf("stop word kept: %q", w)
		}
		delete(want, w)
	}
	if len(want) > 0 {
		t.Errorf("missing terms %v in %v", want, got)
	}
}
