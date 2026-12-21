package server

import (
	"context"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDecodedPathQueryMatchesEncodedPayload(t *testing.T) {
	a, _ := url.Parse("https://lab.example.test/filter?category=Gifts'+UNION+SELECT+banner,NULL+FROM+v$version--")
	b, _ := url.Parse("https://lab.example.test/filter?category=Gifts%27%20UNION%20SELECT%20banner,NULL%20FROM%20v%24version--")
	if decodedPathQuery(a) != decodedPathQuery(b) {
		t.Fatalf("%q != %q", decodedPathQuery(a), decodedPathQuery(b))
	}
	c, _ := url.Parse("https://lab.example.test/filter?category=Gifts")
	if decodedPathQuery(a) == decodedPathQuery(c) {
		t.Fatal("different payloads matched")
	}
}

func TestExcerptHTTPCentresOnNeedle(t *testing.T) {
	body := strings.Repeat("<p>filler</p>", 800) + "<th>Oracle Database 11g Express Edition Release 11.2.0.2.0</th>" + strings.Repeat("<p>tail</p>", 400)
	out := excerptHTTP("HTTP/1.1 200 OK\nContent-Type: text/html", body, proofNeedles(`leaked banner "Oracle Database 11g Express Edition"`), 1500)
	if !strings.Contains(out, "Oracle Database 11g Express Edition Release") {
		t.Fatalf("excerpt missed the leaked value:\n%s", out)
	}
	if !strings.HasPrefix(out, "HTTP/1.1 200 OK") || !strings.Contains(out, "bytes before]") {
		t.Fatalf("excerpt lost head or position marker:\n%.300s", out)
	}
	if len(out) > 1700 {
		t.Fatalf("excerpt too long: %d", len(out))
	}
	short := excerptHTTP("HTTP/1.1 302 Found", "", nil, 1000)
	if short != "HTTP/1.1 302 Found" {
		t.Fatalf("empty body: %q", short)
	}
}

func TestSplitRaw(t *testing.T) {
	h, b := splitRaw("GET / HTTP/1.1\r\nHost: x\r\n\r\nbody=1")
	if h != "GET / HTTP/1.1\nHost: x" || b != "body=1" {
		t.Fatalf("%q %q", h, b)
	}
}

func TestProofScreenshotRendersCapturedHTML(t *testing.T) {
	if findBrowser() == "" {
		t.Skip("no Chrome/Edge installed")
	}
	dir := t.TempDir()
	s := &Server{m: &Manager{dir: dir}}
	link := s.proofScreenshot(context.Background(), "https://lab.example.test/filter?x=1",
		"<html><head><title>t</title></head><body><h1>Oracle Database 11g</h1></body></html>")
	if !strings.HasPrefix(link, "/api/evidence/screens/") {
		t.Fatalf("no screenshot: %q", link)
	}
	name := strings.TrimPrefix(link, "/api/evidence/screens/")
	st, err := os.Stat(filepath.Join(dir, "evidence", "screens", name))
	if err != nil || st.Size() < 1000 {
		t.Fatalf("png missing or empty: %v", err)
	}
	// Same input → cached, same link.
	if again := s.proofScreenshot(context.Background(), "https://lab.example.test/filter?x=1",
		"<html><head><title>t</title></head><body><h1>Oracle Database 11g</h1></body></html>"); again != link {
		t.Fatalf("cache miss: %q vs %q", again, link)
	}
}
