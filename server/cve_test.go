package server

import (
	"encoding/json"
	"testing"
)

func TestCmpVersion(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"1.10", "1.9", 1}, {"1.9.0", "1.9", 1}, {"2.4.49", "2.4.50", -1}, {"3.0.0-rc1", "3.0.0", -1}, {"1.8.3", "1.8.3", 0}} {
		if got := cmpVersion(c.a, c.b); got != c.want {
			t.Errorf("cmpVersion(%s,%s)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

const nvdSample = `{"vulnerabilities":[
{"cve":{"id":"CVE-2020-11022","published":"2020-04-29T22:15:00","vulnStatus":"Analyzed",
 "descriptions":[{"lang":"en","value":"jQuery before 3.5.0: passing HTML from untrusted sources to DOM manipulation methods may execute untrusted code."}],
 "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":6.1,"baseSeverity":"MEDIUM","vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}}]},
 "references":[{"url":"https://example.org/poc","tags":["Exploit","Third Party Advisory"]}],
 "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:jquery:jquery:*:*:*:*:*:*:*:*","versionStartIncluding":"1.2","versionEndExcluding":"3.5.0"}]}]}]}},
{"cve":{"id":"CVE-2019-11358","published":"2019-04-20T00:29:00","vulnStatus":"Analyzed","cisaExploitAdd":"2023-01-01",
 "descriptions":[{"lang":"en","value":"jQuery before 3.4.0 mishandles jQuery.extend(true, {}, ...) (prototype pollution)."}],
 "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":6.1,"baseSeverity":"MEDIUM"}}]},
 "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:jquery:jquery:*:*:*:*:*:*:*:*","versionEndExcluding":"3.4.0"}]}]}]}},
{"cve":{"id":"CVE-2099-0001","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"only newer"}],
 "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:jquery:jquery:*:*:*:*:*:*:*:*","versionStartIncluding":"3.6.0"}]}]}]}},
{"cve":{"id":"CVE-2018-9206","vulnStatus":"Analyzed","descriptions":[{"lang":"en","value":"jQuery-File-Upload upload"}],
 "configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:jquery_file_upload_project:jquery_file_upload:*:*:*:*:*:*:*:*","versionEndIncluding":"9.22.0"}]}]}]}},
{"cve":{"id":"CVE-2099-0002","vulnStatus":"Rejected","descriptions":[{"lang":"en","value":"rejected"}]}}]}`

func TestParseNVDMatchesVersionRanges(t *testing.T) {
	var raw map[string]any
	if err := json.Unmarshal([]byte(nvdSample), &raw); err != nil {
		t.Fatal(err)
	}
	items := parseNVD(raw, "jquery", "1.8.3")
	if len(items) != 2 {
		t.Fatalf("want 2 CVEs for jquery 1.8.3, got %+v", items)
	}
	if items[0].ID != "CVE-2019-11358" || !items[0].KEV {
		t.Errorf("a known-exploited CVE should come first: %+v", items[0])
	}
	if items[1].Match != "affected >= 1.2, < 3.5.0" || items[1].Refs[0] != "https://example.org/poc" || items[1].Score != 6.1 {
		t.Errorf("second: %+v", items[1])
	}
	if got := parseNVD(raw, "jquery", "3.7.1"); len(got) != 1 || got[0].ID != "CVE-2099-0001" {
		t.Errorf("jquery 3.7.1: %+v", got)
	}
}

func TestCPEProductIs(t *testing.T) {
	if !cpeProductIs("apache", "http_server", cpeName("Apache HTTP Server")) || !cpeProductIs("jquery", "jquery", "jquery") {
		t.Error("exact products should match")
	}
	if cpeProductIs("jquery_file_upload_project", "jquery_file_upload", "jquery") {
		t.Error("a product that only contains the name should not match")
	}
}
