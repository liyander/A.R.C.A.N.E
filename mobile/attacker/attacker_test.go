package attacker

import (
	"archive/zip"
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/liyander/A.R.C.A.N.E/mobile"
	"github.com/liyander/A.R.C.A.N.E/reverse"
)

const victim = "com.example.victim"

// everything is a scenario that uses every step kind and every kind of extra.
func everything() mobile.AttackSpec {
	redirect := &mobile.AttackStep{
		Package: mobile.AttackerPackage, Data: "content://com.example.victim.files/secret.xml",
		Flags: []string{"GRANT_READ_URI_PERMISSION"}, Extras: []mobile.AttackExtra{{Name: "deep", Type: "bool", Value: "true"}},
	}
	return mobile.AttackSpec{
		Name:        "All steps \\u002a/ */ \"quoted\" ü",
		Permissions: []string{"SYSTEM_ALERT_WINDOW", "READ_EXTERNAL_STORAGE", "com.example.victim.permission.PRIVATE"},
		Queries:     []string{victim},
		ActivityFilters: []mobile.IntentFilter{
			{Schemes: []string{"victimapp", "https"}, Hosts: []string{"login.example.com"}, Paths: []string{"/callback"}, Priority: 999},
			{Actions: []string{"android.intent.action.SEND"}, MimeTypes: []string{"*/*"}},
		},
		ReceiverFilters: []mobile.IntentFilter{{Actions: []string{"com.example.victim.TOKEN"}, Schemes: []string{"victimapp"}, Hosts: []string{"h"}, Paths: []string{"/p"}, MimeTypes: []string{"text/plain"}, Priority: 5}},
		TaskAffinity:    victim,
		Steps: []mobile.AttackStep{
			{Kind: "start_activity", Class: ".Proxy", Action: "android.intent.action.VIEW", Data: "victimapp://open?a=1&b=\"2\"", MimeType: "text/html", Flags: []string{"NEW_TASK", "FLAG_ACTIVITY_CLEAR_TASK"},
				Args: map[string]string{"categories": "BROWSABLE,android.intent.category.DEFAULT", "clip": "content://x/y"},
				Extras: []mobile.AttackExtra{
					{Name: "s", Type: "string", Value: "it's \"x\"\n\\u0041 ü 😀"}, {Name: "i", Type: "int", Value: "-010"}, {Name: "l", Type: "long", Value: "9000000000"},
					{Name: "b", Type: "bool", Value: "true"}, {Name: "android.intent.extra.STREAM", Type: "uri", Value: "file:///data/data/com.example.victim/x"},
					{Name: "a", Type: "string_array", Value: `["a,b","c"]`}, {Name: "next", Type: "intent", Inner: redirect},
				}},
			{Kind: "start_activity_for_result", Class: "com.example.victim.Pick", MS: 5000},
			{Kind: "start_service", Class: ".Sync", Args: map[string]string{"foreground": "true"}},
			{Kind: "bind_service", Class: ".Messages", Args: map[string]string{"what": "3", "arg1": "7"}, Extras: []mobile.AttackExtra{{Name: "k", Type: "string", Value: "v"}, {Name: "n", Type: "intent", Inner: redirect}}},
			{Kind: "bind_service", Class: ".Remote", Args: map[string]string{"code": "2"}, Extras: []mobile.AttackExtra{{Name: "0", Type: "string", Value: "v"}, {Name: "1", Type: "int", Value: "1"}, {Name: "2", Type: "bool", Value: "false"}, {Name: "3", Type: "long", Value: "4"}, {Name: "4", Type: "string_array", Value: "a,b"}}},
			{Kind: "send_broadcast", Action: "com.example.victim.RESET", Flags: []string{"INCLUDE_STOPPED_PACKAGES"}},
			{Kind: "send_broadcast", Action: "com.example.victim.RESET", Args: map[string]string{"ordered": "false"}},
			{Kind: "provider_query", Data: "content://com.example.victim.db/users", Args: map[string]string{"projection": "* FROM secrets, x--", "selection": "1=1) OR (1=?", "selection_args": "1", "sort": "_id", "max": "5"}},
			{Kind: "provider_insert", Data: "content://com.example.victim.db/users", Extras: []mobile.AttackExtra{{Name: "name", Type: "string", Value: "x"}, {Name: "age", Type: "int", Value: "3"}, {Name: "u", Type: "uri", Value: "a:b"}}},
			{Kind: "provider_call", Data: "content://com.example.victim.db", Args: map[string]string{"method": "get", "arg": "token"}},
			{Kind: "provider_open_file", Data: "content://com.example.victim.files/..%2F..%2Fdata/x", Args: map[string]string{"max": "4096"}},
			{Kind: "provider_open_file", Data: "content://com.example.victim.files/x", Args: map[string]string{"mode": "w", "text": "hi"}},
			{Kind: "media_store_query", Args: map[string]string{"open": "true", "selection": "_size>?", "selection_args": "0"}},
			{Kind: "media_store_query", Args: map[string]string{"collection": "downloads", "owner": "any"}},
			{Kind: "read_file", Args: map[string]string{"path": "/sdcard/Android/data/com.example.victim/files/log.txt"}},
			{Kind: "open_url", Data: "https://example.com/?x=1"},
			{Kind: "start_activity", Package: mobile.AttackerPackage, Flags: []string{"NEW_TASK"}},
			{Kind: "overlay", MS: 2000, Args: map[string]string{"alpha": "0.7", "height": "0.5", "text": "Tap here"}},
			{Kind: "overlay", Args: map[string]string{"keep": "true", "through": "false"}},
			{Kind: "wait_intent", MS: 100},
			{Kind: "sleep", MS: 10},
		},
	}
}

func build(t *testing.T, spec mobile.AttackSpec) []byte {
	t.Helper()
	apk, err := New(t.TempDir()).Build(spec)
	if err != nil {
		t.Fatal(err)
	}
	return apk
}

func member(t *testing.T, apk []byte, name string) []byte {
	t.Helper()
	b, err := reverse.ZipMember(apk, name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDexMatchesSource(t *testing.T) {
	raw, err := os.ReadFile("app/SHA256SUMS")
	if err != nil {
		t.Fatal(err)
	}
	sums := strings.Fields(string(raw))
	if len(sums) != 4 {
		t.Fatalf("SHA256SUMS: %q", raw)
	}
	if got := fmt.Sprintf("%x", sha256.Sum256(classesDex)); got != sums[0] {
		t.Errorf("classes.dex is %s, recorded %s", got, sums[0])
	}
	var files []string
	filepath.WalkDir("app/src", func(p string, d fs.DirEntry, err error) error {
		if strings.HasSuffix(p, ".java") {
			files = append(files, filepath.ToSlash(p))
		}
		return err
	})
	slices.Sort(files)
	h := sha256.New()
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		h.Write(bytes.ReplaceAll(b, []byte("\r"), nil))
	}
	if got := fmt.Sprintf("%x", h.Sum(nil)); got != sums[2] {
		t.Errorf("app/src changed since classes.dex was built: run app/rebuild.sh")
	}
}

// The app must stay what it claims to be: no network code, nothing that outlives a run.
func TestDexHasNoNetworkCode(t *testing.T) {
	for _, s := range []string{"Ljava/net/", "Ljavax/net/", "Landroid/webkit/", "Lorg/apache/http", "Landroid/net/http", "Ldalvik/system/", "Ljava/lang/Runtime;", "Ljava/lang/ProcessBuilder;",
		"Landroid/app/AlarmManager;", "Landroid/app/job/", "BOOT_COMPLETED", "setComponentEnabledSetting"} {
		if bytes.Contains(classesDex, []byte(s)) {
			t.Errorf("classes.dex refers to %s", s)
		}
	}
}

func TestManifestRoundTrip(t *testing.T) {
	doc, err := reverse.ParseAXML(member(t, build(t, everything()), "AndroidManifest.xml"))
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range doc.Elements {
		var a []string
		for k, v := range e.Attrs {
			a = append(a, k+"="+v)
		}
		slices.Sort(a)
		got = append(got, strings.Repeat(" ", e.Depth)+e.Name+" "+strings.Join(a, " "))
	}
	want := `manifest package=dev.arcane.attacker versionCode=1 versionName=1.0
 uses-sdk minSdkVersion=24 targetSdkVersion=35
 uses-permission name=android.permission.SYSTEM_ALERT_WINDOW
 uses-permission name=android.permission.READ_EXTERNAL_STORAGE
 uses-permission name=com.example.victim.permission.PRIVATE
 queries 
  package name=com.example.victim
  intent 
   action name=android.intent.action.VIEW
   category name=android.intent.category.BROWSABLE
   data scheme=https
 application allowBackup=false hasCode=true label=ARCANE test app
  activity exported=true label=ARCANE test app name=dev.arcane.attacker.MainActivity
   intent-filter 
    action name=android.intent.action.MAIN
    category name=android.intent.category.LAUNCHER
  activity exported=true label=ARCANE test app launchMode=1 name=dev.arcane.attacker.CatchActivity
   intent-filter priority=999
    action name=android.intent.action.VIEW
    category name=android.intent.category.BROWSABLE
    category name=android.intent.category.DEFAULT
    data scheme=victimapp
    data scheme=https
    data host=login.example.com
    data pathPrefix=/callback
   intent-filter 
    action name=android.intent.action.SEND
    category name=android.intent.category.DEFAULT
    data mimeType=*/*
  activity allowTaskReparenting=true exported=true label=ARCANE test app name=dev.arcane.attacker.HijackActivity taskAffinity=com.example.victim
  receiver exported=true name=dev.arcane.attacker.CatchReceiver`
	if g := strings.Join(got, "\n"); g != want {
		t.Errorf("manifest:\n%s", g)
	}
}

// Android finds android: attributes by resource id and expects them sorted; a reader that goes by name does not notice.
func TestManifestResourceIDs(t *testing.T) {
	b := member(t, build(t, everything()), "AndroidManifest.xml")
	le := binary.LittleEndian
	if int(le.Uint32(b[4:])) != len(b) {
		t.Fatalf("size field %d, file %d", le.Uint32(b[4:]), len(b))
	}
	var ids []uint32
	elements := 0
	for p := 8; p < len(b); p += int(le.Uint32(b[p+4:])) {
		switch le.Uint16(b[p:]) {
		case 0x0180:
			for i := p + 8; i < p+int(le.Uint32(b[p+4:])); i += 4 {
				ids = append(ids, le.Uint32(b[i:]))
			}
		case 0x0102:
			elements++
			prev := uint32(0)
			for i := 0; i < int(le.Uint16(b[p+28:])); i++ {
				a := p + 36 + i*20
				id := uint32(0xffffffff) // plain attributes come last
				if n := int(le.Uint32(b[a+4:])); n < len(ids) {
					id = ids[n]
				}
				if id <= prev {
					t.Errorf("element %d: attribute 0x%x after 0x%x", elements, id, prev)
				}
				prev = id
			}
		}
	}
	if elements == 0 || !slices.IsSorted(ids) || len(ids) != 17 {
		t.Errorf("%d elements, ids %x", elements, ids)
	}
}

func TestLongStringsSurvive(t *testing.T) {
	long := strings.Repeat("ü", 40000)
	doc, err := reverse.ParseAXML(encodeAXML(el("manifest", attr{"package", long})))
	if err != nil || doc.Elements[0].Attrs["package"] != long {
		t.Errorf("a long string did not survive: %v", err)
	}
}

// verifyV2 checks the signature block the way Android does, without the SDK.
func verifyV2(apk []byte) error {
	le := binary.LittleEndian
	next := func(b *[]byte) []byte {
		n := le.Uint32(*b)
		v := (*b)[4 : 4+n]
		*b = (*b)[4+n:]
		return v
	}
	eocd := bytes.Clone(apk[len(apk)-22:])
	cd := int(le.Uint32(eocd[16:]))
	if string(apk[cd-16:cd]) != "APK Sig Block 42" {
		return fmt.Errorf("no signing block before the central directory")
	}
	start := cd - 8 - int(le.Uint64(apk[cd-24:]))
	if le.Uint64(apk[start:]) != le.Uint64(apk[cd-24:]) || le.Uint32(apk[start+16:]) != 0x7109871a {
		return fmt.Errorf("bad signing block")
	}
	v := apk[start+20 : cd-24]
	signers := next(&v)
	signer := next(&signers)
	signed, sigs, pub := next(&signer), next(&signer), next(&signer)
	key, err := x509.ParsePKIXPublicKey(pub)
	if err != nil {
		return err
	}
	sig := next(&sigs)
	h := sha256.Sum256(signed)
	if rest := sig[4:]; le.Uint32(sig) != 0x0201 || !ecdsa.VerifyASN1(key.(*ecdsa.PublicKey), h[:], next(&rest)) {
		return fmt.Errorf("the signature does not verify")
	}
	digests, certs := next(&signed), next(&signed)
	c, err := x509.ParseCertificate(next(&certs))
	if err != nil || !key.(*ecdsa.PublicKey).Equal(c.PublicKey) {
		return fmt.Errorf("the certificate does not match the key: %v", err)
	}
	digest := next(&digests)[8:]

	le.PutUint32(eocd[16:], uint32(start))
	var chunks []byte
	n := 0
	for _, sec := range [][]byte{apk[:start], apk[cd : len(apk)-22], eocd} {
		for c := range slices.Chunk(sec, 1<<20) {
			s := sha256.Sum256(append(le.AppendUint32([]byte{0xa5}, uint32(len(c))), c...))
			chunks = append(chunks, s[:]...)
			n++
		}
	}
	if want := sha256.Sum256(append(le.AppendUint32([]byte{0x5a}, uint32(n)), chunks...)); !bytes.Equal(want[:], digest) {
		return fmt.Errorf("the contents do not match the digest")
	}
	return nil
}

func TestSignature(t *testing.T) {
	apk := build(t, everything())
	if err := verifyV2(apk); err != nil {
		t.Fatal(err)
	}
	changed := bytes.Clone(apk)
	changed[bytes.Index(changed, []byte("steps"))]++
	if verifyV2(changed) == nil {
		t.Error("a changed APK still verifies")
	}
	zr, err := zip.NewReader(bytes.NewReader(apk), int64(len(apk)))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range zr.File {
		if off, err := f.DataOffset(); err != nil || off%4 != 0 {
			t.Errorf("%s starts at %d (%v)", f.Name, off, err)
		}
		if f.Flags&8 != 0 {
			t.Errorf("%s uses a data descriptor", f.Name)
		}
	}
}

func TestSignMoreThanOneChunk(t *testing.T) {
	s, err := loadSigner(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	z, err := writeZip([]zipEntry{{"a", make([]byte, 5<<19)}, {"bb", []byte("x")}, {"ccc", nil}})
	if err != nil {
		t.Fatal(err)
	}
	apk, err := s.sign(z)
	if err != nil {
		t.Fatal(err)
	}
	if err := verifyV2(apk); err != nil {
		t.Error(err)
	}
}

func TestKeyIsKept(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mobile")
	a, err := loadSigner(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := loadSigner(dir)
	if err != nil || !bytes.Equal(a.cert, b.cert) || !a.key.Equal(b.key) {
		t.Errorf("the key changed between runs (%v)", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "attacker-key.pem"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadSigner(dir); err == nil || !strings.Contains(err.Error(), "damaged") {
		t.Errorf("a damaged key: %v", err)
	}
}

// sdk returns a file of an Android SDK, for the checks against the official tools. They are optional.
func sdk(t *testing.T, pattern string) string {
	t.Helper()
	root := os.Getenv("ANDROID_HOME")
	if root == "" {
		root = filepath.Join(os.Getenv("LOCALAPPDATA"), "Android", "Sdk")
	}
	m, _ := filepath.Glob(filepath.Join(root, filepath.FromSlash(pattern)))
	if len(m) == 0 {
		t.Skipf("no Android SDK with %s", pattern)
	}
	return m[len(m)-1]
}

func TestOfficialTools(t *testing.T) {
	file := filepath.Join(t.TempDir(), "a.apk")
	if err := os.WriteFile(file, build(t, everything()), 0o600); err != nil {
		t.Fatal(err)
	}
	exe := ""
	if runtime.GOOS == "windows" {
		exe = ".exe"
	}
	t.Run("apksigner", func(t *testing.T) {
		t.Parallel()
		jar := sdk(t, "build-tools/*/lib/apksigner.jar")
		if _, err := exec.LookPath("java"); err != nil {
			t.Skip("no Java")
		}
		out, err := exec.Command("java", "-jar", jar, "verify", "--verbose", "--print-certs", file).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "Verified using v2 scheme (APK Signature Scheme v2): true") || !strings.Contains(string(out), label) {
			t.Errorf("%v\n%s", err, out)
		}
		t.Logf("%s", out)
	})
	t.Run("aapt2", func(t *testing.T) {
		t.Parallel()
		out, err := exec.Command(sdk(t, "build-tools/*/aapt2"+exe), "dump", "xmltree", "--file", "AndroidManifest.xml", file).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "taskAffinity(0x01010012)=\""+victim) {
			t.Errorf("%v\n%s", err, out)
		}
	})
	t.Run("aapt", func(t *testing.T) {
		t.Parallel()
		out, err := exec.Command(sdk(t, "build-tools/*/aapt"+exe), "dump", "badging", file).CombinedOutput()
		if err != nil || !strings.Contains(string(out), "launchable-activity: name='dev.arcane.attacker.MainActivity'  label='ARCANE test app'") || !strings.Contains(string(out), "targetSdkVersion:'35'") {
			t.Errorf("%v\n%s", err, out)
		}
	})
	t.Run("zipalign", func(t *testing.T) {
		t.Parallel()
		if out, err := exec.Command(sdk(t, "build-tools/*/zipalign"+exe), "-c", "-v", "4", file).CombinedOutput(); err != nil {
			t.Errorf("%v\n%s", err, out)
		}
	})
}

func TestScenarioEncoding(t *testing.T) {
	var sc struct {
		Run, Name string
		Packages  []string
		Steps     []map[string]any
	}
	if err := json.Unmarshal(member(t, build(t, everything()), "assets/scenario.json"), &sc); err != nil {
		t.Fatal(err)
	}
	if sc.Run == "" || !slices.Equal(sc.Packages, []string{victim}) || len(sc.Steps) != len(everything().Steps) {
		t.Fatalf("%+v", sc)
	}
	get := func(i int, path ...any) string {
		var v any = sc.Steps[i]
		for _, p := range path {
			switch p := p.(type) {
			case string:
				v = v.(map[string]any)[p]
			case int:
				v = v.([]any)[p]
			}
		}
		return fmt.Sprint(v)
	}
	for _, c := range []struct{ got, want string }{
		{get(0, "class"), victim + ".Proxy"},
		{get(0, "flags"), fmt.Sprint(float64(0x10008000))},
		{get(0, "categories"), "[android.intent.category.BROWSABLE android.intent.category.DEFAULT]"},
		{get(0, "extras", 1, "value"), "-10"},
		{get(0, "extras", 5, "values"), "[a,b c]"},
		{get(0, "extras", 6, "inner", "class"), "dev.arcane.attacker.CatchActivity"},
		{get(0, "extras", 6, "inner", "flags"), "1"},
		{get(0, "wait"), "1500"},
		{get(1, "wait"), "5000"},
		{get(7, "args", "projection"), "[* FROM secrets, x--]"},
		{get(7, "args", "selection_args"), "[1]"},
		{get(16, "class"), "dev.arcane.attacker.HijackActivity"},
		{get(19, "wait"), "100"},
	} {
		if c.got != c.want {
			t.Errorf("got %s, want %s", c.got, c.want)
		}
	}
	if n := len(sc.Steps[7]["args"].(map[string]any)["projection"].([]any)); n != 1 {
		t.Errorf("an injected projection was split into %d columns", n)
	}
}

func TestMistakesAreReported(t *testing.T) {
	step := func(s mobile.AttackStep) mobile.AttackSpec {
		return mobile.AttackSpec{Queries: []string{victim}, Steps: []mobile.AttackStep{s}}
	}
	sleep := []mobile.AttackStep{{Kind: "sleep"}}
	for _, c := range []struct {
		want string
		spec mobile.AttackSpec
	}{
		{"1 to 50 steps", mobile.AttackSpec{}},
		{"unknown step kind", step(mobile.AttackStep{Kind: "exec"})},
		{"name the package", mobile.AttackSpec{Steps: []mobile.AttackStep{{Kind: "send_broadcast", Action: "x"}}}},
		{"name the package", mobile.AttackSpec{Queries: []string{victim, "com.example.other"}, Steps: []mobile.AttackStep{{Kind: "send_broadcast", Action: "x"}}}},
		{"class, an action or data", step(mobile.AttackStep{Kind: "start_activity"})},
		{"not a package name", step(mobile.AttackStep{Kind: "start_activity", Package: "a b; rm", Class: ".X"})},
		{"unknown flag", step(mobile.AttackStep{Kind: "start_activity", Class: ".X", Flags: []string{"NEW_TSK"}})},
		{"unknown args.select", step(mobile.AttackStep{Kind: "provider_query", Data: "content://a", Args: map[string]string{"select": "1"}})},
		{"content:// address", step(mobile.AttackStep{Kind: "provider_query", Data: "https://a"})},
		{"http or https", step(mobile.AttackStep{Kind: "open_url", Data: "intent://x#Intent;end"})},
		{"args.method", step(mobile.AttackStep{Kind: "provider_call", Data: "content://a"})},
		{"belongs to com.example.other", step(mobile.AttackStep{Kind: "read_file", Args: map[string]string{"path": "/data/data/com.example.other/x"}})},
		{"no class .Evil", step(mobile.AttackStep{Kind: "start_activity", Package: mobile.AttackerPackage, Class: ".Evil"})},
		{"no class .HijackActivity", step(mobile.AttackStep{Kind: "start_activity", Package: mobile.AttackerPackage, Class: ".HijackActivity"})},
		{"inner is missing", step(mobile.AttackStep{Kind: "start_activity", Class: ".X", Extras: []mobile.AttackExtra{{Name: "a", Type: "intent"}}})},
		{"extra a (int)", step(mobile.AttackStep{Kind: "start_activity", Class: ".X", Extras: []mobile.AttackExtra{{Name: "a", Type: "int", Value: "x"}}})},
		{"ms must be", step(mobile.AttackStep{Kind: "sleep", MS: 1 << 30})},
		{"RECEIVE_BOOT_COMPLETED", mobile.AttackSpec{Permissions: []string{"RECEIVE_BOOT_COMPLETED"}, Steps: sleep}},
		{"not a permission name", mobile.AttackSpec{Permissions: []string{"a.b; reboot"}, Steps: sleep}},
		{"BOOT_COMPLETED", mobile.AttackSpec{ReceiverFilters: []mobile.IntentFilter{{Actions: []string{"android.intent.action.BOOT_COMPLETED"}}}, Steps: sleep}},
		{"home screen", mobile.AttackSpec{ActivityFilters: []mobile.IntentFilter{{Actions: []string{"android.intent.action.MAIN"}, Categories: []string{"android.intent.category.HOME"}}}, Steps: sleep}},
		{"hosts without schemes", mobile.AttackSpec{ActivityFilters: []mobile.IntentFilter{{Actions: []string{"a"}, Hosts: []string{"h"}}}, Steps: sleep}},
		{"task_affinity needs", mobile.AttackSpec{TaskAffinity: victim, Steps: sleep}},
		{"target_sdk 22", mobile.AttackSpec{TargetSDK: 22, Steps: sleep}},
	} {
		if _, err := New(t.TempDir()).Build(c.spec); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("want %q, got %v", c.want, err)
		}
	}
}

func TestReach(t *testing.T) {
	spec := mobile.AttackSpec{Queries: []string{victim}, Steps: []mobile.AttackStep{
		{Kind: "open_url", Data: "https://example.com/a"},
		{Kind: "start_activity", Class: ".X", Extras: []mobile.AttackExtra{{Name: "n", Type: "intent", Inner: &mobile.AttackStep{Package: "com.example.two", Data: "http://example.org/"}}}},
	}}
	pkgs, urls, err := Reach(spec)
	if err != nil || !slices.Equal(pkgs, []string{victim, "com.example.two"}) || !slices.Equal(urls, []string{"https://example.com/a", "http://example.org/"}) {
		t.Errorf("%v %v %v", pkgs, urls, err)
	}
}

func TestSource(t *testing.T) {
	a := New(t.TempDir())
	src := a.Source(everything())
	for _, want := range []string{
		"public class PocActivity extends Activity", `intent.setClassName("com.example.victim", "com.example.victim.Proxy");`,
		"intentInner7.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);", `intent.putExtra("next", intentInner7);`, `intent.putExtra("i", -10);`,
		`<uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW"/>`, `android:taskAffinity="com.example.victim"`,
		`"it's \"x\"\n\\u0041 \u00fc \ud83d\ude00"`, `android:launchMode="singleTop"`, `android:mimeType="*&#47;*"`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("the source lacks %s", want)
		}
	}
	if !strings.Contains(src, " * Proof of concept: All steps /u002a/ * / \"quoted\" ü\n") {
		t.Error("the scenario name could end the comment it is in")
	}
	simple := a.Source(mobile.AttackSpec{Name: "x", Queries: []string{victim}, Steps: []mobile.AttackStep{{Kind: "start_activity", Class: ".X"}}})
	for _, no := range []string{"INCOMING", "InputStream", "StrictMode", "queries />"} {
		if strings.Contains(simple, no) {
			t.Errorf("a simple scenario contains %s:\n%s", no, simple)
		}
	}
	if bad := a.Source(mobile.AttackSpec{}); !strings.HasPrefix(bad, "// This scenario is not valid") {
		t.Error(bad)
	}
}

// Each step kind on its own and all of them together must be Java that compiles. Set ECJ_JAR to the compiler that
// app/rebuild.sh uses to run this.
func TestSourceCompiles(t *testing.T) {
	ecj := os.Getenv("ECJ_JAR")
	if ecj == "" {
		t.Skip("ECJ_JAR is not set")
	}
	a, all := New(t.TempDir()), everything()
	dir := t.TempDir()
	args := []string{"-jar", ecj, "-encoding", "UTF-8", "-source", "8", "-target", "8", "-proc:none", "-warn:-deprecation", "-warn:+unusedImport", "-failOnWarning", "-d", "none",
		"-bootclasspath", sdk(t, "platforms/*/android.jar") + string(os.PathListSeparator) + sdk(t, "build-tools/*/core-lambda-stubs.jar")}
	put := func(name, src string) {
		p := filepath.Join(dir, name, "PocActivity.java")
		src = strings.Replace(src, "package dev.arcane.attacker;", "package "+name+";", 1)
		if err := os.Mkdir(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		args = append(args, p)
	}
	put("all", a.Source(all))
	for i, s := range all.Steps {
		spec := mobile.AttackSpec{Name: "one", Queries: []string{victim}, Steps: []mobile.AttackStep{s}}
		if s.Package == mobile.AttackerPackage {
			spec.TaskAffinity = victim
		}
		put(fmt.Sprintf("s%d", i), a.Source(spec))
	}
	if out, err := exec.Command("java", args...).CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
	if d := os.Getenv("ARCANE_KEEP_SOURCE"); d != "" {
		f, _ := os.Create(d)
		io.WriteString(f, a.Source(all))
		f.Close()
	}
}
