package server

import (
	"bytes"
	"compress/gzip"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
	"github.com/klauspost/compress/zstd"
)

const credsPage = "<table><tr><th>administrator</th><td>lxpcku85yoxinzar8yv4</td></tr>\r\n\r\n<tr><th>wiener</th></tr></table>"

func TestDecodeHTTPBodyEncodings(t *testing.T) {
	var gz, br bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write([]byte(credsPage))
	zw.Close()
	bw := brotli.NewWriter(&br)
	bw.Write([]byte(credsPage))
	bw.Close()
	enc, _ := zstd.NewWriter(nil)
	zs := enc.EncodeAll([]byte(credsPage), nil)

	for name, c := range map[string]struct{ enc, body string }{
		"gzip": {"gzip", gz.String()},
		"br":   {"br", br.String()},
		"zstd": {"zstd", string(zs)},
	} {
		head := "HTTP 200\nContent-Type: text/html\nContent-Encoding: " + c.enc
		h, b := decodeHTTPBody(head, c.body)
		if b != credsPage {
			t.Errorf("%s: body not decoded: %q", name, b[:min(len(b), 40)])
		}
		if !strings.Contains(h, "decoded by ARCANE") {
			t.Errorf("%s: head not marked: %q", name, h)
		}
		// Through a raw CRLF message too: the compressed body must survive splitRaw.
		raw := strings.ReplaceAll(head, "\n", "\r\n") + "\r\n\r\n" + c.body
		if got := decodeHTTPMessage(raw); !strings.HasSuffix(got, credsPage) {
			t.Errorf("%s: raw message not decoded", name)
		}
	}

	// A CRLF head, ending in its own blank line, as heads are stored.
	if _, b := decodeHTTPBody("HTTP 200\r\nContent-Encoding: gzip\r\nContent-Length: 9\r\n", gz.String()); b != credsPage {
		t.Error("CRLF head: body not decoded")
	}

	// Not compressed, or garbage: unchanged.
	if h, b := decodeHTTPBody("HTTP 200\nContent-Type: text/html", "plain"); b != "plain" || strings.Contains(h, "decoded") {
		t.Error("plain body changed")
	}
	if _, b := decodeHTTPBody("HTTP 200\nContent-Encoding: gzip", "not gzip"); b != "not gzip" {
		t.Error("undecodable body changed")
	}
}

func TestSplitRawKeepsBodyBytes(t *testing.T) {
	head, body := splitRaw("HTTP/1.1 200 OK\r\nA: b\r\n\r\nx\r\ny\r\n\r\nz")
	if head != "HTTP/1.1 200 OK\nA: b" || body != "x\r\ny\r\n\r\nz" {
		t.Fatalf("head %q body %q", head, body)
	}
	head, body = splitRaw("GET / HTTP/1.1\nHost: h\n\nq=1")
	if head != "GET / HTTP/1.1\nHost: h" || body != "q=1" {
		t.Fatalf("lf: head %q body %q", head, body)
	}
}

func TestPickIndicatorPrefersLeakedSecret(t *testing.T) {
	f := &findingRow{
		Title:    "Administrator Credentials Extracted via SQL Injection",
		Summary:  "Administrator credentials extracted using UNION-based SQL injection.",
		Evidence: "The administrator credentials were retrieved via SQL injection: administrator / lxpcku85yoxinzar8yv4. Confirmed by: curl -s -k \"https://lab.example/filter?category=Gifts'+UNION+SELECT+username_ktjzsr,+password_uxwcrj+FROM+users_ctpovn--\"",
	}
	ex := rawExchange{URL: "https://lab.example/filter?category=Gifts%27+UNION+SELECT+username_ktjzsr%2C+password_uxwcrj+FROM+users_ctpovn--", RespRaw: "HTTP 200\nContent-Type: text/html\n\n" + credsPage}
	if got := pickIndicator(f, ex); got != "lxpcku85yoxinzar8yv4" {
		t.Fatalf("indicator = %q", got)
	}

	xxe := &findingRow{
		Title:    "XXE via productId parameter in Check stock feature",
		Evidence: "Request:\nPOST /product/stock HTTP/1.1\nContent-Type: application/xml\n\n<?xml version=\"1.0\"?><!DOCTYPE s [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]><stockCheck><productId>&xxe;</productId></stockCheck>\n\nResponse:\nHTTP/1.1 400 Bad Request\nContent-Type: application/json; charset=utf-8\n\n\"Invalid product ID: root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon",
	}
	ex = rawExchange{URL: "https://lab.example/product/stock", ReqBody: `<!ENTITY xxe SYSTEM "file:///etc/passwd">`, RespRaw: "HTTP 400\nContent-Type: application/json\n\n\"Invalid product ID: root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\""}
	if got := pickIndicator(xxe, ex); !strings.HasPrefix(got, "root:x:0:0:root") {
		t.Fatalf("xxe indicator = %q", got)
	}
}

func TestPickIndicatorReflectedMarkupOnly(t *testing.T) {
	xss := &findingRow{Title: "Reflected XSS in search functionality",
		Evidence: `curl -s -k "https://lab.example/?search=<script>alert(1)</script>" | grep -C 2 "<script>"`}
	ex := rawExchange{URL: "https://lab.example/?search=<script>alert(1)</script>",
		RespRaw: "HTTP 200\n\n<script src=/r.js></script><h1>0 search results for '<script>alert(1)</script>'</h1>"}
	if got := pickIndicator(xss, ex); got != "<script>alert(1)</script>" {
		t.Fatalf("xss indicator = %q", got)
	}
	// Encoded on output: not reproduced, so no indicator from the payload.
	ex.RespRaw = "HTTP 200\n\n<h1>0 search results for '&lt;script&gt;alert(1)&lt;/script&gt;'</h1>"
	if got := pickIndicator(xss, ex); strings.Contains(got, "alert") {
		t.Fatalf("encoded reflection picked: %q", got)
	}

	// A word the request sent and the page echoes proves nothing.
	sqli := &findingRow{Title: "SQL Injection in Category Filter", Evidence: `curl "https://lab.example/filter?category=Accessories'+UNION+SELECT+NULL,NULL--"`}
	ex = rawExchange{URL: "https://lab.example/filter?category=Accessories%27+UNION+SELECT+NULL%2CNULL--",
		RespRaw: "HTTP 200\n\n<a href=/filter?category=Accessories>Accessories</a>"}
	if got := pickIndicator(sqli, ex); got != "" {
		t.Fatalf("sqli indicator = %q, want none", got)
	}
}
