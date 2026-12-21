package reverse

import (
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Surface is the network attack surface a file reveals: URLs and API paths,
// hosts, and (for Android) deep links and exported entry points.
type Surface struct {
	URLs      []string `json:"urls"`
	Hosts     []string `json:"hosts"`
	APIPaths  []string `json:"api_paths"`
	DeepLinks []string `json:"deep_links"`
	Exported  []string `json:"exported_components"`
}

var (
	surfaceURL  = regexp.MustCompile(`(?i)\b(?:https?|wss?)://[a-z0-9][a-z0-9.\-]*[a-z0-9](?::\d{2,5})?(?:/[A-Za-z0-9._~%!$&'()*+,;=:@/\-]*)?(?:\?[A-Za-z0-9._~%!$&'()*+,;=:@/?\-]*)?`)
	surfacePath = regexp.MustCompile(`^/(?:api|v[0-9]+|graphql|rest|rpc|auth|oauth2?|login|user|users|admin|account|internal|mobile|app)(?:/[A-Za-z0-9._{}:\-]+)*/?$`)
)

// noiseHosts are documentation, schema and certificate hosts that appear in
// almost every binary and are never part of an app's own surface.
var noiseHosts = []string{"schemas.android.com", "www.w3.org", "w3.org", "schemas.xmlsoap.org", "ns.adobe.com", "xml.org", "apache.org",
	"www.apache.org", "go.dev", "golang.org", "github.com/golang", "pkg.go.dev", "example.com", "example.org", "localhost", "json-schema.org",
	"crl.", "ocsp.", "pki.", "digicert.com", "verisign.com", "globalsign", "letsencrypt.org", "microsoft.com/pki", "purl.org", "xmlpull.org",
	"java.sun.com", "openxmlformats.org", "unicode.org", "mozilla.org/MPL", "opensource.org", "creativecommons.org", "gnu.org"}

func noisy(host, full string) bool {
	for _, n := range noiseHosts {
		if strings.HasPrefix(host, n) || strings.HasSuffix(host, "."+n) || host == n || strings.Contains(full, n) && strings.Contains(n, "/") {
			return true
		}
		if strings.HasSuffix(n, ".") && strings.HasPrefix(host, n) {
			return true
		}
	}
	return false
}

// ExtractSurface collects the surface from a report and the file's strings.
func ExtractSurface(r *Report, strs []String, limit int) *Surface {
	s := &Surface{}
	urls, hosts, paths := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, st := range strs {
		v := st.Value
		for _, m := range surfaceURL.FindAllString(v, 16) {
			m = strings.TrimRight(m, ".,;:)'\"")
			u, err := url.Parse(m)
			if err != nil || u.Hostname() == "" {
				continue
			}
			h := strings.ToLower(u.Hostname())
			if noisy(h, m) || !strings.Contains(h, ".") && net.ParseIP(h) == nil {
				continue
			}
			urls[m] = true
			hosts[h] = true
		}
		if len(v) < 120 && surfacePath.MatchString(v) {
			paths[v] = true
		}
	}
	if r != nil && r.APK != nil {
		for _, c := range r.APK.Components {
			if c.Exported {
				s.Exported = append(s.Exported, c.Type+" "+c.Name)
			}
			for _, sc := range c.Schemes {
				s.DeepLinks = append(s.DeepLinks, sc)
				if u, err := url.Parse(sc); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" {
					hosts[strings.ToLower(u.Hostname())] = true
				}
			}
		}
	}
	s.URLs, s.Hosts, s.APIPaths = sortedKeys(urls, limit), sortedKeys(hosts, limit), sortedKeys(paths, limit)
	sort.Strings(s.DeepLinks)
	if s.DeepLinks == nil {
		s.DeepLinks = []string{}
	}
	if s.Exported == nil {
		s.Exported = []string{}
	}
	return s
}

func sortedKeys(m map[string]bool, limit int) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}
