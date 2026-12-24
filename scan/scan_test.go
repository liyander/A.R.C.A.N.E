package scan

import "testing"

func TestHider(t *testing.T) {
	h := NewHider("Bearer eyJabcdefghijk.x.y", "sid=0123456789ab; theme=dark", "abc")
	for in, want := range map[string]string{
		"Authorization: Bearer eyJabcdefghijk.x.y": "Authorization: [hidden]",
		"token eyJabcdefghijk.x.y seen":            "token [hidden] seen",
		"cookie 0123456789ab":                      "cookie [hidden]",
		"abc dark":                                 "abc dark",
	} {
		if got := h.Text(in); got != want {
			t.Errorf("%q: %q", in, got)
		}
	}
	r := h.Result(Result{Evidence: []Evidence{{"a\x00", "x\x00\xff 0123456789ab"}}})
	if r.Evidence[0].Text != "x? [hidden]" {
		t.Errorf("%q", r.Evidence[0].Text)
	}
	if Clip("aé", 2) != "a…" || Plural(1, "policy") != "1 policy" || Plural(2, "policy") != "2 policies" || Plural(2, "key") != "2 keys" {
		t.Error("clip or plural")
	}
}
