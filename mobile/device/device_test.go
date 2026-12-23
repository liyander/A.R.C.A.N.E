package device

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/liyander/A.R.C.A.N.E/mobile"
)

// ---- manifest ----

func TestManifestPinsEveryHost(t *testing.T) {
	hosts := []string{"windows/amd64", "linux/amd64", "darwin/amd64", "darwin/arm64"}
	sums := regexp.MustCompile(`^(sha1:[0-9a-f]{40}|sha256:[0-9a-f]{64})$`)
	ids := map[string]bool{}
	for _, c := range components {
		ids[c.ID] = true
		for _, h := range hosts {
			p, ok := c.Pins[h]
			if !ok {
				t.Errorf("%s has no download for %s", c.ID, h)
				continue
			}
			if !strings.HasPrefix(p.URL, "https://") || p.Size <= 0 || p.Unpacked < p.Size || !sums.MatchString(p.Sum) || p.Dest == "" || p.Check == "" {
				t.Errorf("%s for %s is not fully pinned: %+v", c.ID, h, p)
			}
			if strings.HasPrefix(p.URL, googleRepo) != (c.License == sdkLicense) {
				t.Errorf("%s: Google's packages, and only they, carry the SDK license", c.ID)
			}
		}
	}
	for _, id := range []string{"emulator", "platform_tools", "system_image", "frida", "jre", "jadx"} {
		if !ids[id] {
			t.Errorf("component %s is missing", id)
		}
	}
	if !strings.Contains(imageDir("darwin/arm64"), "arm64-v8a") || !strings.Contains(imageDir("linux/amd64"), "x86_64") {
		t.Error("the image must match the host's processor")
	}
	if s := newSetup(t.TempDir(), "linux/arm64", t.Logf).status(); s.State != "unsupported" || s.Error == "" {
		t.Errorf("linux/arm64: %+v", s)
	}
}

// ---- archives ----

func TestEntryPathRefusesEscapes(t *testing.T) {
	for _, bad := range []string{"../x", "a/../../x", "/etc/passwd", `..\x`, `a\..\..\x`, `C:\x`, "C:/x", "a/../b", "a\x00b", "sdk/..", "x/../../y"} {
		if p, _, err := entryPath(bad, 0); err == nil {
			t.Errorf("%q was accepted as %q", bad, p)
		}
		if p, skip, err := entryPath("top/"+bad, 1); err == nil && !skip && strings.Contains(p, "..") {
			t.Errorf("%q escaped after stripping: %q", bad, p)
		}
	}
	for in, want := range map[string]string{"emulator/lib/a.so": "lib/a.so", "emulator/": "", "emulator": "", "emulator/./x": "x"} {
		p, skip, err := entryPath(in, 1)
		if err != nil || p != want || skip != (want == "") {
			t.Errorf("%q: %q %v %v", in, p, skip, err)
		}
	}
	for target, ok := range map[string]bool{"b": true, "../c/b": true, "../../b": false, "/etc/passwd": false, `C:\x`: false, "": false} {
		if linkOK("a/l", target) != ok {
			t.Errorf("link to %q: want %v", target, ok)
		}
	}
}

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for n, c := range files {
		w, err := z.Create(n)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.WriteString(w, c)
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestUnpackNeverWritesOutside(t *testing.T) {
	base := t.TempDir()
	src := filepath.Join(base, "evil.zip")
	if err := os.WriteFile(src, zipOf(t, map[string]string{"top/ok": "1", "top/../../evil": "x"}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := unpack(context.Background(), src, filepath.Join(base, "in", "out"), pin{Kind: kindZip, Strip: 1}); err == nil {
		t.Error("a zip-slip archive was accepted")
	}
	var tb bytes.Buffer
	gz := gzip.NewWriter(&tb)
	tw := tar.NewWriter(gz)
	_ = tw.WriteHeader(&tar.Header{Name: "top/l", Typeflag: tar.TypeSymlink, Linkname: "../../.."})
	_ = tw.WriteHeader(&tar.Header{Name: "top/l/evil", Typeflag: tar.TypeReg, Size: 1, Mode: 0o644})
	_, _ = tw.Write([]byte("x"))
	_ = tw.Close()
	_ = gz.Close()
	src = filepath.Join(base, "evil.tgz")
	if err := os.WriteFile(src, tb.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := unpack(context.Background(), src, filepath.Join(base, "in", "out2"), pin{Kind: kindTarGz, Strip: 1}); err == nil {
		t.Error("a link out of the archive was accepted")
	}
	err := filepath.WalkDir(base, func(p string, _ os.DirEntry, err error) error {
		if filepath.Base(p) == "evil" {
			t.Errorf("written outside: %s", p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// ---- download ----

// serve replaces the pinned component list with one small archive.
func fakeComponent(t *testing.T, body []byte, license string) {
	t.Helper()
	sum := sha256.Sum256(body)
	old := components
	t.Cleanup(func() { components = old })
	components = []component{{ID: "emulator", Name: "Fake", Version: "1", License: license, Required: true, Pins: map[string]pin{
		"test/host": {URL: "https://example.invalid/fake.zip", Size: int64(len(body)), Sum: "sha256:" + hex.EncodeToString(sum[:]),
			Unpacked: int64(len(body)) * 2, Kind: kindZip, Strip: 1, Dest: "sdk/fake", Check: "bin/run"}}}}
}

func waitSetup(t *testing.T, s *setup) mobile.SetupStatus {
	t.Helper()
	for i := 0; i < 400; i++ {
		if st := s.status(); st.State != "installing" {
			return st
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("setup did not finish")
	return mobile.SetupStatus{}
}

func TestSetupResumesVerifiesAndInstalls(t *testing.T) {
	filler := make([]byte, 300<<10)
	_, _ = rand.Read(filler)
	body := zipOf(t, map[string]string{"top/bin/run": "program", "top/data": string(filler)})
	fakeComponent(t, body, sdkLicense)
	var requests atomic.Int32
	var ranged atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if requests.Add(1) == 1 { // break off in the middle
			w.Header().Set("Content-Length", "400000")
			_, _ = w.Write(body[:100<<10])
			return
		}
		if r.Header.Get("Range") != "" {
			ranged.Store(true)
		}
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(body))
	}))
	defer srv.Close()
	s := newSetup(t.TempDir(), "test/host", t.Logf)
	s.rewrite = func(string) string { return srv.URL }
	if st := s.status(); st.State != "missing" || st.NeedBytes != int64(len(body))*3 {
		t.Fatalf("before: %+v", st)
	}
	if err := s.start(context.Background(), false); !errors.Is(err, ErrLicense) {
		t.Fatalf("started without accepting the license: %v", err)
	}
	if requests.Load() != 0 {
		t.Fatal("downloaded before the license was accepted")
	}
	if err := s.start(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	if st := waitSetup(t, s); st.State != "ready" || st.Components[0].State != "ready" || st.NeedBytes != 0 {
		t.Fatalf("after: %+v", st)
	}
	if !ranged.Load() {
		t.Error("the broken download started over instead of carrying on")
	}
	if b, _ := os.ReadFile(filepath.Join(s.dir, "sdk", "fake", "bin", "run")); string(b) != "program" {
		t.Errorf("unpacked %q", b)
	}
	if left, _ := os.ReadDir(filepath.Join(s.dir, "downloads")); len(left) != 0 {
		t.Errorf("left in downloads: %v", left)
	}
}

func TestSetupRefusesWrongContent(t *testing.T) {
	body := zipOf(t, map[string]string{"top/bin/run": "program"})
	fakeComponent(t, body, "")
	bad := append([]byte(nil), body...)
	bad[40] ^= 1
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(bad))
	}))
	defer srv.Close()
	s := newSetup(t.TempDir(), "test/host", t.Logf)
	s.rewrite = func(string) string { return srv.URL }
	if err := s.start(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	st := waitSetup(t, s)
	if st.State != "error" || st.Components[0].State != "error" || !strings.Contains(st.Error, "checksum") {
		t.Fatalf("%+v", st)
	}
	if _, err := os.Stat(filepath.Join(s.dir, "sdk", "fake")); err == nil {
		t.Error("an unverified archive was unpacked")
	}
}

// ---- only our own device ----

func TestOnlyOwnDevice(t *testing.T) {
	for _, addr := range []string{"192.168.1.20:5555", "localhost:5555", "10.0.0.1:5601", "usb", ""} {
		if _, err := dialADB(context.Background(), addr, nil); err == nil || !strings.Contains(err.Error(), "refusing") {
			t.Errorf("%q: %v", addr, err)
		}
	}
	for props, ok := range map[string]bool{"arcane": true, "arcane\narcane\n": true, "": false, "Pixel_4": false, "arcane\nPixel_4": false} {
		if ownDevice(props) != ok {
			t.Errorf("%q: want %v", props, ok)
		}
	}
	c, g, err := pickPorts(func(int) bool { return true })
	if err != nil || c <= 5585 || g != c+2 {
		t.Errorf("ports %d %d %v", c, g, err)
	}
	c, _, err = pickPorts(func(p int) bool { return p != 5601 })
	if err != nil || c <= 5601 {
		t.Errorf("a used port was picked: %d %v", c, err)
	}
	if _, _, err := pickPorts(func(int) bool { return false }); err == nil {
		t.Error("no free port was not reported")
	}
}

func TestChildEnvironmentIsPrivate(t *testing.T) {
	t.Setenv("ANDROID_HOME", "/home/user/Android/Sdk")
	t.Setenv("ANDROID_ADB_SERVER_PORT", "5037")
	t.Setenv("JAVA_HOME", "/usr/lib/jvm/x")
	m := &Manager{dir: filepath.Join(t.TempDir(), "mobile")}
	seen := map[string]string{}
	for _, e := range m.childEnv() {
		k, v, _ := strings.Cut(e, "=")
		if old, dup := seen[k]; dup {
			t.Errorf("%s is set twice: %q and %q", k, old, v)
		}
		seen[k] = v
		if strings.Contains(v, "Android/Sdk") {
			t.Errorf("the operator's SDK leaks in: %s", e)
		}
	}
	for _, k := range []string{"ANDROID_SDK_ROOT", "ANDROID_HOME", "ANDROID_USER_HOME", "ANDROID_AVD_HOME", "ANDROID_EMULATOR_HOME"} {
		if !strings.HasPrefix(seen[k], m.dir) {
			t.Errorf("%s=%q is outside ARCANE's folder", k, seen[k])
		}
	}
	if seen["ANDROID_ADB_SERVER_PORT"] == "5037" || seen["ANDROID_ADB_SERVER_PORT"] == "" || seen["JAVA_HOME"] != "" {
		t.Errorf("environment: %v", seen)
	}
}

// ---- control ----

func TestControlRules(t *testing.T) {
	var c control
	c.init(func() {})
	if c.check(mobile.ActorAgent) != nil {
		t.Fatal("the agent starts with control")
	}
	if c.check(mobile.ActorOperator) != nil || c.get().Holder != mobile.ActorOperator {
		t.Fatal("the first operator input takes control")
	}
	if !errors.Is(c.check(mobile.ActorAgent), mobile.ErrOperatorControl) {
		t.Fatal("agent input must be refused while the operator has control")
	}
	if !errors.Is(c.check("something else"), mobile.ErrOperatorControl) {
		t.Fatal("unknown actors count as the agent")
	}
	c.set(mobile.ActorAgent, "")
	if c.check(mobile.ActorAgent) != nil {
		t.Fatal("the agent has control again")
	}
}

func TestRequestOperator(t *testing.T) {
	var c control
	c.init(func() {})
	ask := func(ctx context.Context, wait time.Duration) (chan bool, chan error) {
		done, errs := make(chan bool, 1), make(chan error, 1)
		go func() { ok, err := c.request(ctx, "Sign in", wait); done <- ok; errs <- err }()
		for i := 0; !c.get().Requested && i < 200; i++ {
			time.Sleep(5 * time.Millisecond)
		}
		return done, errs
	}
	// handed back
	done, errs := ask(context.Background(), time.Minute)
	if g := c.get(); !g.Requested || g.Reason != "Sign in" || !errors.Is(c.check(mobile.ActorAgent), mobile.ErrOperatorControl) {
		t.Fatalf("while waiting: %+v", g)
	}
	_ = c.check(mobile.ActorOperator)
	c.set(mobile.ActorOperator, "")
	if g := c.get(); !g.Requested || g.Reason != "Sign in" {
		t.Fatalf("taking control must keep the request: %+v", g)
	}
	c.set(mobile.ActorAgent, "")
	if !<-done || <-errs != nil || c.get().Requested || c.get().Holder != mobile.ActorAgent {
		t.Fatalf("after handing back: %+v", c.get())
	}
	// nobody came
	done, errs = ask(context.Background(), 60*time.Millisecond)
	if <-done || <-errs != nil || c.get().Holder != mobile.ActorAgent || c.get().Requested {
		t.Fatalf("after the wait: %+v", c.get())
	}
	// the operator is in the middle of it when the wait ends
	done, _ = ask(context.Background(), 100*time.Millisecond)
	_ = c.check(mobile.ActorOperator)
	if <-done || c.get().Holder != mobile.ActorOperator {
		t.Fatalf("a working operator keeps control: %+v", c.get())
	}
	// cancelled, and one of two waiting agents giving up leaves the other waiting
	c.set(mobile.ActorAgent, "")
	ctx, cancel := context.WithCancel(context.Background())
	first, firstErr := ask(ctx, time.Minute)
	second, _ := ask(context.Background(), time.Minute)
	time.Sleep(20 * time.Millisecond)
	cancel()
	if <-first || !errors.Is(<-firstErr, context.Canceled) || !c.get().Requested {
		t.Fatalf("one of two waiting: %+v", c.get())
	}
	c.set(mobile.ActorAgent, "")
	if !<-second {
		t.Fatal("the second agent was not released")
	}
}

func TestInputNeedsADevice(t *testing.T) {
	m := New(Options{Dir: t.TempDir(), Logf: t.Logf})
	defer m.Close()
	if err := m.Input(context.Background(), mobile.ActorAgent, mobile.Input{Type: "tap"}); !errors.Is(err, mobile.ErrNotInstalled) {
		t.Errorf("%v", err)
	}
	if err := m.Boot(context.Background()); !errors.Is(err, mobile.ErrNotInstalled) {
		t.Errorf("%v", err)
	}
	if st := m.Status(); st.State != mobile.StateNotInstalled || st.Width == 0 {
		t.Errorf("%+v", st)
	}
	if err := m.Stop(context.Background()); err != nil {
		t.Errorf("stopping a stopped device: %v", err)
	}
}

func TestValidInput(t *testing.T) {
	nan := 0.0
	nan /= nan
	for _, bad := range []mobile.Input{{Type: "tap", X: 1.1}, {Type: "tap", X: nan}, {Type: "swipe", Y2: -0.1}, {Type: "key", Key: "reboot; rm"},
		{Type: "tap", MS: 60000}, {Type: "text", Text: "a\x00"}, {Type: "text", Text: "\xff"}, {Type: "text", Text: strings.Repeat("a", maxTyped+1)}, {Type: "exec"}} {
		if validInput(bad) == nil {
			t.Errorf("accepted %+v", bad)
		}
	}
	for _, ok := range []mobile.Input{{Type: "tap", X: 1, Y: 0}, {Type: "text", Text: "pä$$ 'w\"o`rd 日本"}, {Type: "key", Key: "back"}, {Type: "rotate"}} {
		if err := validInput(ok); err != nil {
			t.Errorf("%+v: %v", ok, err)
		}
	}
}

func TestPanelCoordinates(t *testing.T) {
	g := guestInfo{w: 720, h: 1480}
	for rot, want := range [][2]int{{72, 296}, {575, 148}, {647, 1183}, {144, 1331}} {
		g.rotation = rot
		x, y := g.panel(0.1, 0.2)
		if abs(x-want[0]) > 1 || abs(y-want[1]) > 1 {
			t.Errorf("rotation %d: %d,%d, want %v", rot, x, y, want)
		}
		// the picture and the finger must agree
		w, h := g.size()
		px, py := panelPoint(int(0.1*float64(w-1)), int(0.2*float64(h-1)), g.w-1, g.h-1, rot)
		if abs(px-x) > 1 || abs(py-y) > 1 {
			t.Errorf("rotation %d: view shows %d,%d where the finger goes to %d,%d", rot, px, py, x, y)
		}
	}
}

func abs(n int) int { return max(n, -n) }

// ---- parsers ----

func TestParseTree(t *testing.T) {
	nodes, err := parseTree(`{"c":"android.widget.FrameLayout","f":"n","b":[0,0,720,1480]}
{"c":"android.widget.EditText","t":"•••","i":"a:id/pw","p":"a","h":"Password","f":"cepnf","b":[10,20,300,80]}
{"c":"android.widget.EditText","t":"secret","f":"ep","b":[10,90,300,150]}
{"c":"android.widget.Button","t":"Log \"in\"\n","f":"cn","b":[10,200,300,260]}
{"c":"android.widget.Button","t":"gone","f":"cn","b":[10,200,10,260]}
`)
	if err != nil || len(nodes) != 3 {
		t.Fatalf("%v %+v", err, nodes)
	}
	if n := nodes[0]; n.Ref != 1 || !n.Password || !n.Editable || !n.Focused || n.Hint != "Password" || n.X2 != 300 {
		t.Errorf("%+v", n)
	}
	if nodes[1].Text != "••••••" {
		t.Errorf("a password got through: %q", nodes[1].Text)
	}
	if nodes[2].Text != "Log \"in\"\n" || nodes[2].Ref != 3 {
		t.Errorf("%+v", nodes[2])
	}
}

func TestParseUIXML(t *testing.T) {
	nodes, err := parseUIXML(`<?xml version='1.0' encoding='UTF-8' standalone='yes' ?><hierarchy rotation="0"><node index="0" text="" class="android.widget.FrameLayout" clickable="false" bounds="[0,0][720,1480]"><node text="hunter2" class="android.widget.EditText" password="true" enabled="true" bounds="[1,2][30,40]" /><node text="A &amp; B" class="android.widget.Button" clickable="true" bounds="[5,6][70,80]" /></node></hierarchy>`)
	if err != nil || len(nodes) != 2 || nodes[0].Text != "•••••••" || nodes[1].Text != "A & B" || nodes[1].Y2 != 80 {
		t.Fatalf("%v %+v", err, nodes)
	}
	if _, err := parseUIXML("ERROR: could not get idle state."); err == nil {
		t.Error("no error for a failed dump")
	}
}

func TestParseLogcat(t *testing.T) {
	in := `--------- beginning of main
1608710400.123 10123  4321  4333 I ActivityMain: hello: world
 1608710401.500 u0_a124  4400  4400 E Other   : boom
1608710402.000  1000   500   501 W System  : Hello again
garbage
`
	all := parseLogcat(in, -1, mobile.LogcatOptions{Max: 10})
	if len(all) != 3 || all[0].Tag != "ActivityMain" || all[0].Message != "hello: world" || all[0].PID != 4321 || all[0].Time.UnixMilli() != 1608710400123 {
		t.Fatalf("%+v", all)
	}
	if l := parseLogcat(in, 10124, mobile.LogcatOptions{Max: 10}); len(l) != 1 || l[0].Level != "E" || l[0].Message != "boom" {
		t.Errorf("by app: %+v", l)
	}
	if l := parseLogcat(in, -1, mobile.LogcatOptions{Max: 1, Grep: "HELLO"}); len(l) != 1 || l[0].Tag != "System" {
		t.Errorf("newest match: %+v", l)
	}
	if l := parseLogcat(in, -1, mobile.LogcatOptions{Max: 10, Since: time.Unix(1608710402, 0)}); len(l) != 1 {
		t.Errorf("since: %+v", l)
	}
}

func TestParseStat(t *testing.T) {
	files := parseStat("41c0 3452 1608710400 drwx------ /data/data/a/my files\n8180 12 1608710401 -rw------- /data/data/a/it's\nodd\n")
	if len(files) != 2 || !files[0].Dir || files[0].Path != "/data/data/a/my files" || files[1].Dir || files[1].Size != 12 || files[1].Path != "/data/data/a/it's\nodd" {
		t.Fatalf("%+v", files)
	}
}

func TestSecureFocus(t *testing.T) {
	dump := `  Window #0 Window{aaa u0 NavigationBar0}:
    mAttrs={(0,0)(fillx96) sim={adjust=pan} ty=NAVIGATION_BAR fmt=TRANSLUCENT
      fl=NOT_FOCUSABLE HARDWARE_ACCELERATED}
  Window #1 Window{bbb u0 com.bank/com.bank.Login}:
    mAttrs={(0,0)(fillxfill) sim={adjust=resize} ty=BASE_APPLICATION wanim=0x10302fe
      fl=LAYOUT_IN_SCREEN SECURE HARDWARE_ACCELERATED
      pfl=FORCE_DRAW_STATUS_BAR_BACKGROUND}
  Window #2 Window{ccc u0 com.other/.Main}:
    mAttrs={(0,0)(fillxfill) ty=BASE_APPLICATION
      fl=LAYOUT_IN_SCREEN}
  mCurrentFocus=Window{%s u0 x}`
	for id, want := range map[string]bool{"bbb": true, "ccc": false, "aaa": false} {
		if got, err := secureFocus(strings.Replace(dump, "%s", id, 1)); err != nil || got != want {
			t.Errorf("%s: %v %v", id, got, err)
		}
	}
	if _, err := secureFocus("mCurrentFocus=null"); err == nil {
		t.Error("no window must be an error")
	}
}

func TestSmallParsers(t *testing.T) {
	if w, h := parseWMSize("Physical size: 720x1480\nOverride size: 1080x1920"); w != 1080 || h != 1920 {
		t.Error(w, h)
	}
	if r, w, h, f, err := parseState("1 1480 720 com.a/.B"); err != nil || r != 1 || w != 1480 || h != 720 || f != "com.a/.B" {
		t.Error(r, w, h, f, err)
	}
	if _, _, _, _, err := parseState("x"); err == nil {
		t.Error("garbled state accepted")
	}
	if got := devtoolsSockets("0000: 2 0 10000 1 1 123 @webview_devtools_remote_77\n0: 3 @webview_devtools_remote_77\n0: 2 @chrome_devtools_remote\n0: 2 /dev/socket/x\n"); strings.Join(got, " ") != "localabstract:webview_devtools_remote_77 localabstract:chrome_devtools_remote" {
		t.Error(got)
	}
	if s := sessionID("Success: created install session [1234567]"); s != "1234567" {
		t.Error(s)
	}
	if err := installError("Success", nil); err != nil {
		t.Error(err)
	}
	if err := installError("Failure [INSTALL_FAILED_NO_MATCHING_ABIS: x]", nil); err == nil || !strings.Contains(err.Error(), "native code") {
		t.Error(err)
	}
	if e := errorLines("INFO | ok\nERROR        | Not enough disk space\n"); e != "Not enough disk space" {
		t.Error(e)
	}
	if n := parseVMStat("Mach Virtual Memory Statistics: (page size of 16384 bytes)\nPages free:   100.\nPages inactive:  50.\nPages speculative: 10.\nPages purgeable: 5.\n"); n != 165*16384 {
		t.Error(n)
	}
	for _, bad := range []string{"", "a", "com.a;id", "com.a b", "-f", "com.a/.B", "com..a"} {
		if validPackage(bad) == nil {
			t.Errorf("package %q accepted", bad)
		}
	}
	for name, ok := range map[string]bool{"clean": true, "logged-in": true, "account-a": true, "account-b": true, "../x": false, "a/b": false, "": false, "A": false, quickboot: false, "default_boot": false, "-x": false} {
		if (validSnapshot(name) == nil) != ok {
			t.Errorf("snapshot %q: want %v", name, ok)
		}
	}
	if q := quote("a'; rm -rf / #"); q != `'a'\''; rm -rf / #'` {
		t.Error(q)
	}
	for _, p := range []string{"relative", "", "/a\x00"} {
		if _, err := devicePath(p); err == nil {
			t.Errorf("path %q accepted", p)
		}
	}
}

func TestProxyAddressAndCertificate(t *testing.T) {
	for in, want := range map[string]string{"127.0.0.1:8788": "10.0.2.2:8788", "http://127.0.0.1:18788": "10.0.2.2:18788", ":8788": "10.0.2.2:8788", "localhost:1": "10.0.2.2:1"} {
		if got, _, err := deviceProxy(in); err != nil || got != want {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "8788", "proxy.example.com:8080", "127.0.0.1:x", "127.0.0.1:0", "127.0.0.1:1;reboot"} {
		if got, _, err := deviceProxy(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mitmproxy", Organization: []string{"mitmproxy"}},
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	name, content, err := caFile(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if err != nil || !regexp.MustCompile(`^[0-9a-f]{8}\.0$`).MatchString(name) || !bytes.Contains(content, []byte("BEGIN CERTIFICATE")) {
		t.Errorf("%q %v", name, err)
	}
	if _, _, err := caFile([]byte("nothing")); err == nil {
		t.Error("no certificate accepted")
	}
}

// ---- the wire ----

// fakeADB answers like a device: one connection, shell v2 echoing the command.
func fakeADB(t *testing.T, avd string) string {
	t.Helper()
	l, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			nc, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer nc.Close()
				d := &adbConn{c: nc}
				packet := func(id byte, s string) []byte { return append([]byte{id, byte(len(s)), 0, 0, 0}, s...) }
				stdin := map[uint32][]byte{}
				answer := map[uint32][][]byte{}
				next := func(id uint32) {
					if q := answer[id]; len(q) > 0 {
						_ = d.send(adbWRTE, id+100, id, q[0])
						answer[id] = q[1:]
						if len(q) == 1 {
							_ = d.send(adbCLSE, id+100, id, nil)
						}
					}
				}
				for {
					cmd, a0, _, data, err := d.recv()
					if err != nil {
						return
					}
					switch cmd {
					case adbCNXN:
						_ = d.send(adbCNXN, adbVersion, 4096, []byte("device::features=shell_v2"))
					case adbOPEN:
						service := strings.TrimRight(string(data), "\x00")
						if !strings.HasPrefix(service, "shell,v2,raw:") {
							_ = d.send(adbCLSE, 0, a0, nil)
							continue
						}
						_ = d.send(adbOKAY, a0+100, a0, nil)
						text := strings.TrimPrefix(service, "shell,v2,raw:")
						if strings.HasPrefix(text, "getprop ro.boot.qemu") {
							text = avd
						}
						answer[a0] = [][]byte{packet(shellStdout, text), packet(shellStderr, "warn"), packet(shellExit, "\x03")}
						if text == "cat" {
							answer[a0] = nil
							stdin[a0] = []byte{}
							continue
						}
						next(a0)
					case adbOKAY:
						next(a0)
					case adbWRTE:
						_ = d.send(adbOKAY, a0+100, a0, nil)
						if in, ok := stdin[a0]; ok {
							in = append(in, data...)
							stdin[a0] = in
							if n := len(in); n >= 5 && in[n-5] == shellCloseIn { // last packet
								var got []byte
								for i := 0; i+5 <= n && in[i] == shellStdin; {
									size := int(in[i+1]) | int(in[i+2])<<8 | int(in[i+3])<<16
									got = append(got, in[i+5:i+5+size]...)
									i += 5 + size
								}
								sum := sha256.Sum256(got)
								answer[a0] = [][]byte{packet(shellStdout, hex.EncodeToString(sum[:])), packet(shellExit, "\x00")}
								next(a0)
							}
						}
					}
				}
			}()
		}
	}()
	return l.Addr().String()
}

func TestADBShell(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c, err := dialADB(ctx, fakeADB(t, "arcane"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.close()
	for i := 0; i < 20; i++ {
		var so, se bytes.Buffer
		code, err := c.run(ctx, "id -u", nil, &so, &se)
		if err != nil || code != 3 || so.String() != "id -u" || se.String() != "warn" {
			t.Fatalf("%d %v %q %q", code, err, so.String(), se.String())
		}
	}
	data := make([]byte, 200<<10)
	_, _ = rand.Read(data)
	sum := sha256.Sum256(data)
	var so bytes.Buffer
	if code, err := c.run(ctx, "cat", bytes.NewReader(data), &so, io.Discard); err != nil || code != 0 || so.String() != hex.EncodeToString(sum[:]) {
		t.Fatalf("stdin: %d %v %q", code, err, so.String())
	}
	if _, err := c.open(ctx, "localabstract:nothing"); err == nil {
		t.Error("a refused service opened")
	}
	c.close()
	if _, err := c.run(ctx, "id", nil, io.Discard, io.Discard); err == nil {
		t.Error("a closed connection still works")
	}
}

func TestConnRefusesForeignDevice(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for avd, ok := range map[string]bool{"arcane": true, "Pixel_4_API_30": false} {
		ctx, cancel := context.WithCancel(context.Background())
		in := &instance{ctx: ctx, cancel: cancel, adbAddr: fakeADB(t, avd), key: key}
		if _, err := in.conn(ctx); (err == nil) != ok {
			t.Errorf("%s: %v", avd, err)
		}
		cancel()
	}
	if k := adbPublicKey(&key.PublicKey); !bytes.HasSuffix(k, []byte(" arcane@arcane")) || len(k) < 700 {
		t.Errorf("public key: %d bytes", len(k))
	}
}

func TestProtobuf(t *testing.T) {
	var f pbuf
	f.int(3, 480)
	f.int(4, 2)
	var b pbuf
	b.bytes(1, f)
	b.bytes(4, make([]byte, 480*2*4))
	b.uint(6, uint64(time.Now().UnixMicro()))
	img, err := parseImage(b)
	if err != nil || img.w != 480 || img.h != 2 || time.Since(img.at) > time.Second {
		t.Fatalf("%v %+v", err, img)
	}
	if _, err := img.rgba(); err != nil {
		t.Error(err)
	}
	for _, bad := range [][]byte{{0x08}, {0x12, 0x05, 1}, {0x0f}, {0x09, 1}} {
		if pbEach(bad, func(int, uint64, []byte) {}) == nil {
			t.Errorf("% x accepted", bad)
		}
	}
}

// A command whose output nobody reads yet must not hold up the others.
func TestADBUnreadStreamDoesNotBlock(t *testing.T) {
	ours, peer := net.Pipe()
	defer peer.Close()
	go io.Copy(io.Discard, peer) //nolint:errcheck
	c := &adbConn{c: ours, maxData: 4096, streams: map[uint32]*adbStream{}, done: make(chan struct{})}
	defer c.close()
	go c.loop()
	add := func(id uint32) *adbStream {
		s := &adbStream{c: c, id: id, opened: make(chan struct{}), ack: make(chan struct{}, 1), more: make(chan struct{}, 1), closed: make(chan struct{})}
		c.mu.Lock()
		c.streams[id] = s
		c.mu.Unlock()
		return s
	}
	a, b := add(1), add(2)
	from := &adbConn{c: peer}
	done := make(chan error, 1)
	go func() {
		for _, p := range []string{"one ", "two ", "three"} {
			if err := from.send(adbWRTE, 9, 1, []byte(p)); err != nil {
				done <- err
				return
			}
		}
		_ = from.send(adbCLSE, 9, 1, nil)
		done <- from.send(adbOKAY, 8, 2, nil)
	}()
	select {
	case <-b.opened:
	case <-time.After(3 * time.Second):
		t.Fatal("the second stream was held up by the first")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(a)
	if err != nil || string(got) != "one two three" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestFitRAM(t *testing.T) {
	for _, c := range []struct {
		want, last, freeMB, ram int
		note, fails             bool
	}{
		{0, 0, 0, 2048, false, false},       // free memory unknown
		{0, 0, 8000, 2048, false, false},    // plenty
		{0, 0, 2700, 1536, false, false},    // enough for the small size
		{0, 2048, 2700, 2048, true, false},  // the saved state is worth more than comfort
		{0, 2048, 2300, 1536, true, false},  // no longer
		{0, 1536, 3500, 1536, false, false}, // do not flip back and forth
		{0, 1536, 6000, 2048, false, false},
		{0, 2048, 1400, 0, false, true},
		{2048, 1536, 2300, 2048, true, false}, // the operator's choice stands
		{4096, 0, 3000, 0, false, true},
	} {
		ram, note, err := fitRAM(c.want, c.last, uint64(c.freeMB)<<20)
		if ram != c.ram || (note != "") != c.note || (err != nil) != c.fails {
			t.Errorf("want %d, last %d, %d MB free: %d MB, note %q, %v", c.want, c.last, c.freeMB, ram, note, err)
		}
	}
}
