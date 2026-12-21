package server

import (
	"net/http"
	"testing"
)

func TestExtractValue(t *testing.T) {
	resp := &http.Response{Header: http.Header{"X-Token": {"abc"}}}
	body := []byte(`{"data":{"tokens":["t0","t1"]},"csrf":"<input name=csrf value=\"zz9\">"}`)
	cases := map[macroExtract]string{
		{From: "header", Key: "X-Token"}:          "abc",
		{From: "json", Key: "data.tokens.1"}:      "t1",
		{From: "regex", Key: `value=\\"(\w+)\\"`}: "zz9",
		{From: "json", Key: "missing.x"}:          "",
	}
	for ex, want := range cases {
		if got := extractValue(resp, body, ex); got != want {
			t.Errorf("%+v: got %q want %q", ex, got, want)
		}
	}
}
