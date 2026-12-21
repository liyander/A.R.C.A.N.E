package reverse

import (
	"strings"
	"testing"
)

func TestFridaScript(t *testing.T) {
	js, skipped := FridaScript(FridaOptions{
		Package:   "com.app",
		Classes:   []FridaClass{{Name: "com.app.Login", Methods: []string{"check", "bad name"}}, {Name: "x'); evil("}},
		Natives:   []string{"libnative.so!Java_com_app_N_verify", "strlen", "a b"},
		SSLBypass: true, RootBypass: true, TraceCrypto: true,
	})
	for _, want := range []string{"hookClass('com.app.Login', ['check'])", "hookNative('libnative.so', 'Java_com_app_N_verify')",
		"hookNative(null, 'strlen')", "CertificatePinner", "RootBeer", "SecretKeySpec", "frida -U -f com.app"} {
		if !strings.Contains(js, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	if strings.Contains(js, "evil") {
		t.Error("invalid class name reached the script")
	}
	if len(skipped) != 3 {
		t.Errorf("skipped = %v", skipped)
	}
	empty, _ := FridaScript(FridaOptions{})
	if !strings.Contains(empty, "Nothing selected") {
		t.Error("empty options should say so")
	}
}

func TestSuggestFridaTargets(t *testing.T) {
	got := SuggestFridaTargets([]string{"com.lib.HttpThing", "com.app.ui.MainActivity", "com.app.auth.LoginManager", "com.app.a$1"}, "com.app", 10)
	if len(got) != 2 || got[0].Class != "com.app.auth.LoginManager" {
		t.Fatalf("got %+v", got)
	}
}

func TestScanCryptoSource(t *testing.T) {
	src := `class C {
  Cipher c = Cipher.getInstance("AES");
  Cipher d = Cipher.getInstance("AES/GCM/NoPadding");
  Cipher e = Cipher.getInstance("DES/CBC/PKCS5Padding");
  SecretKeySpec k = new SecretKeySpec("0123456789abcdef".getBytes(), "AES");
  IvParameterSpec iv = new IvParameterSpec(new byte[16]);
  MessageDigest m = MessageDigest.getInstance("MD5");
  public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {}
  PBEKeySpec p = new PBEKeySpec(pw, salt, 1000, 256);
  PBEKeySpec q = new PBEKeySpec(pw, salt, 600000, 256);
  private static final String API_KEY = "sk_live_abcdef123456";
}`
	issues := ScanCryptoSource("C.java", src, 0)
	rules := map[string]int{}
	for _, i := range issues {
		rules[i.Rule]++
	}
	for _, want := range []string{"ecb_mode", "weak_cipher", "hardcoded_key", "static_iv", "weak_hash", "trust_all", "low_pbkdf2_iterations", "hardcoded_secret"} {
		if rules[want] == 0 {
			t.Errorf("missing %s in %v", want, rules)
		}
	}
	if rules["ecb_mode"] != 1 || rules["low_pbkdf2_iterations"] != 1 {
		t.Errorf("GCM or 600000 iterations wrongly flagged: %v", rules)
	}
	SortCryptoIssues(issues)
	if issues[0].Severity != "high" {
		t.Error("high issues should sort first")
	}
	for _, i := range issues {
		if i.Rule == "trust_all" && i.Line != 8 {
			t.Errorf("trust_all line = %d", i.Line)
		}
	}
}

func TestScanCryptoStrings(t *testing.T) {
	got := ScanCryptoStrings([]string{"AES/ECB/PKCS5Padding", "hello", "-----BEGIN RSA PRIVATE KEY-----", "AES/ECB/PKCS5Padding"}, 0)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
}

func TestScanCryptoStringsInLines(t *testing.T) {
	got := ScanCryptoStrings([]string{"cipher=AES/ECB/PKCS5Padding", "alg=RC4", "SOURCE4you", "DESIGN"}, 0)
	if len(got) != 2 {
		t.Fatalf("got %+v", got)
	}
}
