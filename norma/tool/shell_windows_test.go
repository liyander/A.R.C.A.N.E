package tool

import (
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// On Windows the Bash tool must accept bash: Git bash when installed, and in the
// PowerShell fallback `curl` must be the real curl.exe, not Invoke-WebRequest.
func TestShellCmdRunsBashOnWindows(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows only")
	}
	shell, flags := shellCmd()
	if windowsBash() == "" {
		t.Skip("Git for Windows bash not installed")
	}
	if strings.Contains(strings.ToLower(shell), `\system32\`) {
		t.Fatalf("picked the WSL launcher: %s", shell)
	}
	out, err := exec.Command(shell, append(flags, `x=2; echo $((x+1)) | head -n 1`)...).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "3" {
		t.Fatalf("bash syntax failed: %v %q", err, out)
	}
}

func TestPowerShellFallbackUsesRealCurl(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("windows only")
	}
	if _, err := exec.LookPath("curl.exe"); err != nil {
		t.Skip("curl.exe not present")
	}
	flags := []string{"-NoProfile", "-NonInteractive", "-Command",
		"Remove-Item Alias:curl,Alias:wget -Force -ErrorAction SilentlyContinue;"}
	out, err := exec.Command("powershell", append(flags, "curl --version")...).CombinedOutput()
	if err != nil || !strings.HasPrefix(strings.TrimSpace(string(out)), "curl ") {
		t.Fatalf("curl still aliased: %v %q", err, out)
	}
}
