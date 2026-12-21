package server

import "testing"

func TestConsoleAddr(t *testing.T) {
	defer SetConsoleAddr("")
	for in, want := range map[string]string{"": "127.0.0.1:2705", ":2705": "127.0.0.1:2705", "0.0.0.0:9000": "127.0.0.1:9000", "127.0.0.1:2705": "127.0.0.1:2705"} {
		SetConsoleAddr(in)
		if got := consoleAddr(); got != want {
			t.Errorf("%q: got %q want %q", in, got, want)
		}
	}
}

func TestTryCloudflareURL(t *testing.T) {
	line := `2026-12-21T10:00:00Z INF |  https://quiet-river-1234.trycloudflare.com                                   |`
	if got := tryCloudflareRe.FindString(line); got != "https://quiet-river-1234.trycloudflare.com" {
		t.Fatalf("got %q", got)
	}
	if tryCloudflareRe.FindString("https://evil.com/?x=.trycloudflare.com") != "" {
		t.Fatal("matched a non-tunnel URL")
	}
}
