package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestProxyEnvCurlHomeOnWindows(t *testing.T) {
	ca := filepath.Join(t.TempDir(), "ca.pem")
	env := strings.Join(proxyEnv("http://127.0.0.1:8788", ca), "\n")
	if runtime.GOOS != "windows" {
		if strings.Contains(env, "CURL_HOME=") {
			t.Fatal("CURL_HOME set off Windows")
		}
		return
	}
	if !strings.Contains(env, "CURL_HOME=") {
		t.Skip("curlrc already written for another CA in this process")
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(ca), "curlhome", ".curlrc"))
	if err != nil || !strings.Contains(string(b), "ssl-no-revoke") || !strings.Contains(string(b), filepath.ToSlash(ca)) {
		t.Fatalf("curlrc: %v %q", err, b)
	}
}
