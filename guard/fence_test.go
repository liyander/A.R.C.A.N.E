package guard

import "testing"

func TestFence(t *testing.T) {
	tg := []string{"http://127.66.0.9:8080/"}
	for _, c := range []struct {
		tool, in string
		block    bool
	}{
		{"Bash", `{"command":"curl -s http://127.66.0.9:8080/search?q=1"}`, false},
		{"Bash", `{"command":"nmap -p- 127.66.0.9"}`, false},
		{"Bash", `{"command":"python solve.py; ls -la"}`, false},
		{"Bash", `{"command":"curl http://127.66.0.9:8080/api/preview -d '{\"url\":\"http://localhost:9000/\"}'"}`, false},
		{"Bash", `{"command":"python -m http.server --bind 0.0.0.0"}`, false},
		{"Bash", `{"command":"curl http://127.0.0.1:2705/api/tasks"}`, true},
		{"Bash", `{"command":"psql -h localhost -p 54329"}`, true},
		{"Bash", `{"command":"curl https://example.com/"}`, true},
		{"Bash", `{"command":"cat D:\\\\ARCANE\\\\bench\\\\shop.go"}`, true},
		{"http_request", `{"url":"http://127.0.0.1:2705/"}`, true},
		{"report_finding", `{"summary":"SSRF reaches http://localhost:9000/"}`, false},
	} {
		if got := fenceBlock(tg, c.tool, c.in); (got != "") != c.block {
			t.Errorf("%s %s: %q", c.tool, c.in, got)
		}
	}
	if fenceBlock(nil, "Bash", "curl http://example.com") != "" {
		t.Error("a task without a fence must not be held")
	}
	for host, want := range map[string]bool{"10.0.3.4": true, "10.1.0.1": false, "a.shop.test": true, "shop.test": true, "xshop.test": false} {
		if fenceAllows([]string{"10.0.0.0/16", "*.shop.test"}, host) != want {
			t.Error(host)
		}
	}
}
