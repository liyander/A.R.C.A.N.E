package static

import (
	"archive/zip"
	"bytes"
	"context"
	"errors"
	"math/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/liyander/A.R.C.A.N.E/mobile"
	"github.com/liyander/A.R.C.A.N.E/mobile/attacker"
)

// fixture is the APK of ARCANE's own test app: a real, signed package.
func fixture(t testing.TB) (string, []byte) {
	t.Helper()
	apk, err := attacker.New(t.TempDir()).Build(mobile.AttackSpec{Name: "fixture", Steps: []mobile.AttackStep{{Kind: "start_activity", Package: "com.example.target", Class: "com.example.target.Main"}}})
	if err != nil {
		t.Fatal(err)
	}
	f := filepath.Join(t.TempDir(), "fixture.apk")
	if err := os.WriteFile(f, apk, 0o644); err != nil {
		t.Fatal(err)
	}
	return f, apk
}

func TestAnalyzeOwnApp(t *testing.T) {
	debugPanics = true
	defer func() { debugPanics = false }()
	ctx := context.Background()
	file, _ := fixture(t)
	an := New(Options{Dir: t.TempDir()})
	r, err := an.Analyze(ctx, file)
	if err != nil {
		t.Fatal(err)
	}
	if r.Package != mobile.AttackerPackage || len(r.SHA256) != 64 || r.TargetSDK == 0 {
		t.Fatalf("%+v", r)
	}
	if s := strings.Join(r.Signing, "|"); !strings.Contains(s, "v2") || !strings.Contains(s, "certificate: ") {
		t.Fatalf("signature not read: %q", r.Signing)
	}
	if r.Decompiled || r.Score < 0 || r.Score > 100 {
		t.Fatalf("%+v", r)
	}
	for _, i := range r.Issues {
		if i.Title == "" || i.Verify == "" || strings.Contains(i.Verify, "{pkg}") || len(i.Evidence) == 0 {
			t.Errorf("incomplete issue %+v", i)
		}
	}

	cs, err := an.Classes(ctx, file, "", 0)
	if err != nil || len(cs) == 0 {
		t.Fatal(cs, err)
	}
	code, lang, err := an.Source(ctx, file, cs[0])
	if err != nil || lang != "smali" || !strings.HasPrefix(code, ".class ") {
		t.Fatalf("%q %q %v", lang, clip(code, 60), err)
	}
	if _, _, err := an.Source(ctx, file, "no.such.Thing"); err == nil {
		t.Fatal("an unknown class has no source")
	}
	hits, err := an.Search(ctx, file, `startActivity`, 5)
	if err != nil || len(hits) == 0 || len(hits) > 5 || hits[0].Method == "" {
		t.Fatalf("%+v %v", hits, err)
	}
	if _, err := an.Search(ctx, file, `(`, 5); err == nil {
		t.Fatal("a broken expression is an error")
	}
	calls, err := an.Callers(ctx, file, "android.app.Activity.startActivity", 10)
	if err != nil {
		t.Fatal(err)
	}
	more, err := an.Callers(ctx, file, "android.content.Context.startActivity", 10)
	if err != nil || len(calls)+len(more) == 0 {
		t.Fatalf("no callers of startActivity: %v", err)
	}
	if err := an.Decompile(ctx, file); err == nil {
		t.Fatal("decompiling needs the managed tools")
	}
}

func TestRejectsOtherFiles(t *testing.T) {
	an := New(Options{Dir: t.TempDir()})
	var z bytes.Buffer
	w := zip.NewWriter(&z)
	f, _ := w.Create("readme.txt")
	_, _ = f.Write([]byte("hello"))
	w.Close()
	for name, data := range map[string][]byte{"text": []byte("not an app"), "empty": nil, "zip": z.Bytes()} {
		p := filepath.Join(t.TempDir(), "x.apk")
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := an.Analyze(context.Background(), p); !errors.Is(err, ErrNotAPK) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Apps under test are hostile input: damage anywhere must end in a report or an
// error, never in a crash or a hang.
func TestDamagedPackages(t *testing.T) {
	_, apk := fixture(t)
	zr, err := zip.NewReader(bytes.NewReader(apk), int64(len(apk)))
	if err != nil {
		t.Fatal(err)
	}
	members := map[string][]byte{}
	for _, f := range zr.File {
		s, err := readEntry(f, 64<<20)
		if err != nil {
			t.Fatal(err)
		}
		members[f.Name] = []byte(s)
	}
	an := New(Options{Dir: t.TempDir(), Logf: func(string, ...any) {}})
	rnd := rand.New(rand.NewSource(1))
	dir := t.TempDir()
	for i := 0; i < 150; i++ {
		var out bytes.Buffer
		w := zip.NewWriter(&out)
		for n, data := range members {
			d := append([]byte(nil), data...)
			if n == "classes.dex" || n == "AndroidManifest.xml" && i%3 == 0 || n == "resources.arsc" {
				for k := 0; k < 1+rnd.Intn(12) && len(d) > 0; k++ {
					d[rnd.Intn(len(d))] = byte(rnd.Intn(256))
				}
				if i%7 == 0 {
					d = d[:rnd.Intn(len(d))]
				}
			}
			f, _ := w.Create(n)
			_, _ = f.Write(d)
		}
		w.Close()
		p := filepath.Join(dir, "damaged.apk")
		if err := os.WriteFile(p, out.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := an.Analyze(context.Background(), p); err != nil && strings.Contains(err.Error(), "could not be analyzed") {
			t.Errorf("round %d: %v", i, err)
		}
	}
}

func TestSplitPackages(t *testing.T) {
	_, apk := fixture(t)
	var z bytes.Buffer
	w := zip.NewWriter(&z)
	for _, n := range []string{"../../evil.apk", "base.apk", "split_config.arm64_v8a.apk", "split_config.x86_64.apk"} {
		f, _ := w.Create(n)
		_, _ = f.Write(apk)
	}
	w.Close()
	file := filepath.Join(t.TempDir(), "app.xapk")
	if err := os.WriteFile(file, z.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "out")
	got, err := ExtractAPKs(context.Background(), file, dir, "x86_64")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(got[0]) != "base.apk" {
		t.Fatal("the base APK comes first:", got)
	}
	for _, g := range got {
		if filepath.Dir(g) != dir {
			t.Fatal("written outside the folder:", g)
		}
		if strings.Contains(g, "arm64") {
			t.Fatal("a split for another processor was kept:", g)
		}
	}
	if _, err := New(Options{Dir: t.TempDir()}).Analyze(context.Background(), file); err != nil {
		t.Fatal(err)
	}
}

func TestFindSecretsInText(t *testing.T) {
	key := "AKIA" + "Q3EGRZ7PLMXW2N4T"
	if got := findSecrets("region us-east-1 " + key); len(got) != 1 || got[0].rule != "secret-cloud-key" {
		t.Fatalf("%+v", got)
	}
	if got := findSecrets("AKIAIOSFODNN7EXAMPLE"); len(got) != 0 {
		t.Fatalf("a documentation key is no finding: %+v", got)
	}
	for s, want := range map[string]bool{"hunter2!xQ9": true, "password": false, "com.app.KEY": false, "user_password_hint": false, "Enter your password": false, "Biweekly": false} {
		if plausibleSecret(s) != want {
			t.Errorf("plausibleSecret(%q) != %v", s, want)
		}
	}
}

// Names and values that a careful app uses and that are no weakness.
func TestInnocentNames(t *testing.T) {
	for s, want := range map[string]bool{"password": true, "userPassword": true, "api_key": true, "_encryptedMasterKey": false, "encryptedPassword": false, "password_reminder_freq": false} {
		if secretName(s) != want {
			t.Errorf("secretName(%q) != %v", s, want)
		}
	}
	for s, want := range map[string]bool{"SHA256": true, "MD5": true, "HmacSHA1": true, "vendorsecretkey": false, "admin123": false} {
		if algorithmName.MatchString(s) != want {
			t.Errorf("algorithmName(%q) != %v", s, want)
		}
	}
	if !blank(&val{k: vArr, s: "\x00\x00"}) || blank(&val{k: vArr, s: "key"}) {
		t.Error("blank must tell an empty array from a constant key")
	}
}

func TestDecompilerSeesNoSecrets(t *testing.T) {
	t.Setenv("ANTHROPIC_API_KEY", "x")
	t.Setenv("ARCANE_PG_DSN", "x")
	for _, e := range childEnv(t.TempDir()) {
		if strings.HasPrefix(e, "ANTHROPIC") || strings.HasPrefix(e, "ARCANE") {
			t.Fatal(e)
		}
	}
}
