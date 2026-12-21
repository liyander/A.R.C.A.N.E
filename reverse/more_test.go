package reverse

import (
	"os"
	"strings"
	"testing"
)

func selfBinary(t *testing.T) []byte {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	data, err := os.ReadFile(exe)
	if err != nil {
		t.Skip(err)
	}
	return data
}

func TestXrefsFindCallers(t *testing.T) {
	data := selfBinary(t)
	x, err := BuildXrefs(data)
	if err != nil {
		t.Skip("xrefs unsupported here:", err)
	}
	if x.Count() == 0 {
		t.Fatal("no references indexed")
	}
	// This test calls BuildXrefs directly, so it must show up as a caller.
	r, err := x.To("github.com/liyander/A.R.C.A.N.E/reverse.BuildXrefs", 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range r.Callers {
		if strings.Contains(c, "TestXrefsFindCallers") {
			found = true
		}
	}
	if r.Total == 0 || !found {
		t.Fatalf("expected the test among callers, got %v (total %d)", r.Callers, r.Total)
	}
}

func TestDiffIdentical(t *testing.T) {
	data := selfBinary(t)
	d, err := DiffBinaries(data, data, 10)
	if err != nil {
		t.Fatal(err)
	}
	if d.Changed+d.Added+d.Removed != 0 || d.Same == 0 {
		t.Fatalf("identical files differ: %+v", d)
	}
}

func TestDependenciesGo(t *testing.T) {
	deps := Dependencies(selfBinary(t))
	ok := false
	for _, d := range deps {
		if d.Name == "stdlib" && d.Ecosystem == "Go" && d.Version != "" {
			ok = true
		}
	}
	if !ok {
		t.Fatalf("Go stdlib version not found in %v", deps)
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"1.25.8", "1.25.6", 1}, {"v1.2.3", "1.2.3", 0}, {"1.24.13", "1.25.6", -1}, {"2.13.4.2", "2.13.4", 1}, {"go1.22", "1.22.0", 0}} {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compareVersions(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestFindSecretsAndMask(t *testing.T) {
	s := FindSecrets(`{"token":"x","api_key": "abcd1234efgh5678"} key=AKIAIOSFODNN7EXAMPLE`, 10)
	kinds := map[string]bool{}
	for _, m := range s {
		kinds[m.Kind] = true
		if strings.Contains(m.Masked, "IOSFODNN7EXA") {
			t.Errorf("not masked: %q", m.Masked)
		}
	}
	if !kinds["AWS access key"] || !kinds["Credential assignment"] {
		t.Fatalf("kinds = %v", kinds)
	}
}

func TestExtractSurface(t *testing.T) {
	strs := []String{{Value: "base=https://api.shop.test/v2/orders?id=1"}, {Value: "/api/v1/users"}, {Value: "http://schemas.android.com/apk/res/android"}}
	s := ExtractSurface(nil, strs, 0)
	if len(s.Hosts) != 1 || s.Hosts[0] != "api.shop.test" || len(s.APIPaths) != 1 {
		t.Fatalf("surface = %+v", s)
	}
}
