package server

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Remote access: a Cloudflare quick tunnel (cloudflared) gives the console a
// public https://*.trycloudflare.com address, so the operator can follow runs
// from a phone. The console's own login still guards it. A second tunnel can
// expose the callback server too, which makes oob_new_url and exploit_server
// pages reachable for remote targets and victims while it runs.
//
// cloudflared must be installed by the operator; nothing is downloaded here.

type tunnel struct {
	cmd     *exec.Cmd
	cancel  context.CancelFunc
	url     string
	started time.Time
	err     string
}

var remote struct {
	sync.Mutex
	console   *tunnel
	callbacks *tunnel
}

// oobPublicOverride is the callback tunnel's address while it runs; it takes
// the place of the oob_public_base setting without changing it.
var oobPublicOverride struct {
	sync.RWMutex
	base string
}

var tryCloudflareRe = regexp.MustCompile(`https://[a-z0-9-]+\.trycloudflare\.com`)

func findCloudflared(dataDir string) string {
	if p, err := exec.LookPath("cloudflared"); err == nil {
		return p
	}
	cands := []string{filepath.Join(dataDir, "bin", "cloudflared.exe"), filepath.Join(dataDir, "bin", "cloudflared")}
	for _, env := range []string{"ProgramFiles", "ProgramFiles(x86)"} {
		if d := os.Getenv(env); d != "" {
			cands = append(cands, filepath.Join(d, "cloudflared", "cloudflared.exe"))
		}
	}
	for _, c := range cands {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	return ""
}

func startTunnel(bin, target string) (*tunnel, error) {
	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, "tunnel", "--no-autoupdate", "--url", target)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	cmd.Stdout = io.Discard
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, err
	}
	t := &tunnel{cmd: cmd, cancel: cancel, started: time.Now()}
	found := make(chan string, 1)
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			if u := tryCloudflareRe.FindString(sc.Text()); u != "" {
				select {
				case found <- u:
				default:
				}
			}
		}
	}()
	go func() {
		err := cmd.Wait()
		remote.Lock()
		if err != nil && t.err == "" {
			t.err = err.Error()
		}
		t.url = ""
		remote.Unlock()
	}()
	select {
	case u := <-found:
		t.url = u
		return t, nil
	case <-time.After(45 * time.Second):
		cancel()
		return nil, errors.New("cloudflared did not report a tunnel address within 45 s: check its output or your connection")
	}
}

func (t *tunnel) stop() {
	if t != nil && t.cancel != nil {
		t.cancel()
	}
}

func tunnelInfo(t *tunnel) map[string]any {
	if t == nil || t.url == "" {
		return map[string]any{"running": false}
	}
	return map[string]any{"running": true, "url": t.url, "started": t.started}
}

func (s *Server) remoteStatus() map[string]any {
	remote.Lock()
	defer remote.Unlock()
	return map[string]any{"installed": findCloudflared(s.m.dir) != "", "console": tunnelInfo(remote.console),
		"callbacks": tunnelInfo(remote.callbacks), "install_hint": "winget install --id Cloudflare.cloudflared"}
}

func (s *Server) remoteAccessAPI(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.remoteStatus())
}

func (s *Server) remoteAccessStartAPI(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Callbacks bool `json:"callbacks"` // also expose the callback / exploit server
	}
	_ = json.NewDecoder(r.Body).Decode(&in) // empty body: console only
	bin := findCloudflared(s.m.dir)
	if bin == "" {
		writeErr(w, 400, "cloudflared is not installed: run  winget install --id Cloudflare.cloudflared  then try again")
		return
	}
	remote.Lock()
	running := remote.console != nil && remote.console.url != ""
	remote.Unlock()
	if !running {
		t, err := startTunnel(bin, "http://"+consoleAddr())
		if err != nil {
			writeErr(w, 502, err.Error())
			return
		}
		remote.Lock()
		remote.console = t
		remote.Unlock()
		log.Printf("[remote] console tunnel up: %s", t.url)
		s.auditAgent(r.Context(), "remote access on", t.url, "Cloudflare quick tunnel")
	}
	if in.Callbacks {
		remote.Lock()
		cbRunning := remote.callbacks != nil && remote.callbacks.url != ""
		remote.Unlock()
		if !cbRunning {
			addr := s.setting(settingOOBListen, defaultOOBListen)
			if addr == "off" {
				writeErr(w, 400, "the callback server is off (Settings → Callbacks)")
				return
			}
			if strings.HasPrefix(addr, ":") {
				addr = "127.0.0.1" + addr
			}
			t, err := startTunnel(bin, "http://"+addr)
			if err != nil {
				writeErr(w, 502, err.Error())
				return
			}
			remote.Lock()
			remote.callbacks = t
			remote.Unlock()
			oobPublicOverride.Lock()
			oobPublicOverride.base = t.url
			oobPublicOverride.Unlock()
			log.Printf("[remote] callback tunnel up: %s", t.url)
		}
	}
	writeJSON(w, 200, s.remoteStatus())
}

func (s *Server) remoteAccessStopAPI(w http.ResponseWriter, r *http.Request) {
	stopRemoteAccess()
	s.auditAgent(r.Context(), "remote access off", "", "")
	writeJSON(w, 200, s.remoteStatus())
}

var consoleListen struct {
	sync.RWMutex
	addr string
}

// SetConsoleAddr tells the server its own listen address (for the tunnel).
func SetConsoleAddr(addr string) {
	consoleListen.Lock()
	consoleListen.addr = addr
	consoleListen.Unlock()
}

func consoleAddr() string {
	consoleListen.RLock()
	defer consoleListen.RUnlock()
	a := consoleListen.addr
	if a == "" {
		return "127.0.0.1:2705"
	}
	if strings.HasPrefix(a, ":") || strings.HasPrefix(a, "0.0.0.0:") {
		return "127.0.0.1:" + a[strings.LastIndex(a, ":")+1:]
	}
	return a
}

// StopRemoteAccess closes both tunnels; called on shutdown.
func StopRemoteAccess() { stopRemoteAccess() }

// stopRemoteAccess closes both tunnels.
func stopRemoteAccess() {
	remote.Lock()
	remote.console.stop()
	remote.callbacks.stop()
	remote.console, remote.callbacks = nil, nil
	remote.Unlock()
	oobPublicOverride.Lock()
	oobPublicOverride.base = ""
	oobPublicOverride.Unlock()
}
