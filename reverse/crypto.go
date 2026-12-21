package reverse

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Crypto misuse finder: pattern rules over decompiled source (jadx Java, or
// Ghidra C) and over raw strings when no source is available.

// CryptoIssue is one match.
type CryptoIssue struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"` // high | medium | low | info
	Title    string `json:"title"`
	File     string `json:"file,omitempty"`
	Line     int    `json:"line,omitempty"`
	Snippet  string `json:"snippet"`
	Advice   string `json:"advice"`
}

type cryptoRule struct {
	id, sev, title, advice string
	re                     *regexp.Regexp
	check                  func(m []string) bool // optional extra test on the submatches
}

var sourceRules = []cryptoRule{
	{id: "ecb_mode", sev: "medium", title: "Block cipher in ECB mode",
		re:     regexp.MustCompile(`Cipher\.getInstance\(\s*"((?:AES|DES|DESede|Blowfish)(?:/ECB/[^"]*)?)"`),
		check:  func(m []string) bool { return !strings.Contains(m[1], "/") || strings.Contains(m[1], "/ECB/") },
		advice: "ECB leaks patterns and \"AES\" alone defaults to ECB. Use AES/GCM/NoPadding with a random 12-byte nonce."},
	{id: "weak_cipher", sev: "high", title: "Broken cipher (DES, 3DES, RC4, RC2, Blowfish)",
		re:     regexp.MustCompile(`Cipher\.getInstance\(\s*"((?:DES|DESede|RC4|ARCFOUR|RC2|Blowfish)[^"]*)"`),
		advice: "Replace with AES-GCM or ChaCha20-Poly1305."},
	{id: "weak_hash", sev: "low", title: "MD5 or SHA-1 digest",
		re:     regexp.MustCompile(`MessageDigest\.getInstance\(\s*"(MD5|MD4|MD2|SHA-?1)"`),
		advice: "Fine for checksums; not for passwords, signatures or integrity against an attacker. Use SHA-256, and a KDF (Argon2, scrypt, PBKDF2) for passwords."},
	{id: "hardcoded_key", sev: "high", title: "Hard-coded encryption key",
		re:     regexp.MustCompile(`new\s+SecretKeySpec\(\s*(?:"[^"]+"\s*\.getBytes\([^)]*\)|new\s+byte\[\]\s*\{[^}]+\}|[A-Z_][A-Z0-9_]*\s*\.getBytes\([^)]*\))`),
		advice: "A key in the app is a key everyone has. Derive keys per user or keep them in the Android Keystore."},
	{id: "static_iv", sev: "medium", title: "Constant IV",
		re:     regexp.MustCompile(`new\s+IvParameterSpec\(\s*(?:"[^"]*"\s*\.getBytes\([^)]*\)|new\s+byte\[\]\s*\{[^}]*\}|new\s+byte\[\s*\d+\s*\]\s*\))`),
		advice: "An IV must be random (CBC) or unique (GCM) for every encryption; store it next to the ciphertext."},
	{id: "trust_all", sev: "high", title: "TrustManager that accepts every certificate",
		re:     regexp.MustCompile(`checkServerTrusted\([^)]*\)\s*(?:throws\s+[\w.]+\s*)?\{\s*\}`),
		advice: "Any network attacker can read and change the traffic. Remove the custom TrustManager or pin properly."},
	{id: "allow_all_hostnames", sev: "high", title: "Hostname verification disabled",
		re:     regexp.MustCompile(`(ALLOW_ALL_HOSTNAME_VERIFIER|AllowAllHostnameVerifier|NoopHostnameVerifier|boolean\s+verify\(\s*String\s+\w+\s*,\s*SSLSession\s+\w+\s*\)\s*\{\s*return\s+true;)`),
		advice: "A valid certificate for any domain is accepted. Use the default HostnameVerifier."},
	{id: "webview_ssl_proceed", sev: "high", title: "WebView ignores TLS errors",
		re:     regexp.MustCompile(`onReceivedSslError\([^)]*\)\s*\{[^}]{0,200}?\.proceed\(\)`),
		advice: "Call handler.cancel() instead of proceed()."},
	{id: "low_pbkdf2_iterations", sev: "medium", title: "Low PBKDF2 iteration count",
		re:     regexp.MustCompile(`new\s+PBEKeySpec\([^,]+,[^,]+,\s*(\d+)`),
		check:  func(m []string) bool { n, _ := strconv.Atoi(m[1]); return n > 0 && n < 100000 },
		advice: "Use at least 600,000 iterations for PBKDF2-HMAC-SHA256, or Argon2id."},
	{id: "seeded_securerandom", sev: "medium", title: "SecureRandom with a fixed seed",
		re:     regexp.MustCompile(`(new\s+SecureRandom\(\s*[^)\s][^)]*\)|\.setSeed\(\s*(?:\d+L?|"[^"]*"\.getBytes\([^)]*\)|System\.currentTimeMillis\(\))\s*\))`),
		advice: "A seeded generator is predictable. Use new SecureRandom() without a seed."},
	{id: "insecure_random", sev: "low", title: "java.util.Random near security values",
		re:     regexp.MustCompile(`new\s+Random\(\)[^;\n]{0,80}|(?i:(?:token|nonce|otp|salt|key|session)\w*)\s*=\s*[^;\n]*Math\.random\(\)`),
		advice: "Use SecureRandom for tokens, nonces, salts and keys."},
	{id: "rsa_no_padding", sev: "medium", title: "RSA without OAEP",
		re:     regexp.MustCompile(`Cipher\.getInstance\(\s*"(RSA(?:/(?:ECB|NONE)/(?:PKCS1Padding|NoPadding))?)"`),
		advice: "Use RSA/ECB/OAEPWithSHA-256AndMGF1Padding; raw RSA and PKCS#1 v1.5 are open to padding-oracle attacks."},
	{id: "hardcoded_secret", sev: "medium", title: "Secret-looking string constant",
		re:     regexp.MustCompile(`(?i)\b(?:[a-z_]*(?:secret|passw(?:or)?d|api_?key|private_?key|aes_?key|enc(?:ryption)?_?key|hmac_?key))\w*\s*=\s*"([^"\s]{8,})"`),
		check:  func(m []string) bool { return !strings.Contains(strings.ToLower(m[1]), "example") },
		advice: "Move secrets server-side; anything in the APK can be extracted."},
	{id: "c_weak_cipher", sev: "medium", title: "Weak cipher in native code (OpenSSL)",
		re:     regexp.MustCompile(`\bEVP_(?:des_\w+|rc4\w*|bf_\w+|aes_\d+_ecb)\s*\(`),
		advice: "Use EVP_aes_256_gcm or ChaCha20-Poly1305."},
	{id: "c_no_verify", sev: "high", title: "TLS peer verification disabled in native code",
		re:     regexp.MustCompile(`SSL_CTX_set_verify\([^,]+,\s*(?:SSL_VERIFY_NONE|0)\s*,|CURLOPT_SSL_VERIFYPEER\s*,\s*0`),
		advice: "Enable certificate verification."},
}

// String rules for files with no decompiled source.
var stringRules = []cryptoRule{
	{id: "ecb_mode", sev: "medium", title: "ECB transformation string", re: regexp.MustCompile(`\b(?:AES|DES|DESede)/ECB/\w+`),
		advice: "Confirm in the decompiled code; ECB leaks patterns."},
	{id: "weak_cipher", sev: "medium", title: "Weak cipher name", re: regexp.MustCompile(`(?:^|[=:"'\s])(?:DES|DESede|RC4|ARCFOUR|RC2)(?:/\w+/\w+)?(?:$|["'\s;,])`),
		advice: "Confirm in the decompiled code and replace with AES-GCM."},
	{id: "private_key", sev: "high", title: "Embedded private key", re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`),
		advice: "A private key shipped in the app is public. Rotate it."},
	{id: "allow_all_hostnames", sev: "medium", title: "Hostname-verifier bypass class referenced",
		re: regexp.MustCompile(`AllowAllHostnameVerifier|NoopHostnameVerifier|ALLOW_ALL_HOSTNAME_VERIFIER`), advice: "Confirm in the decompiled code."},
}

// ScanCryptoSource applies the source rules to one file.
func ScanCryptoSource(file, src string, limit int) []CryptoIssue {
	var out []CryptoIssue
	for _, r := range sourceRules {
		for _, loc := range r.re.FindAllStringSubmatchIndex(src, 20) {
			m := make([]string, len(loc)/2)
			for i := range m {
				if loc[2*i] >= 0 {
					m[i] = src[loc[2*i]:loc[2*i+1]]
				}
			}
			if r.check != nil && !r.check(m) {
				continue
			}
			line := strings.Count(src[:loc[0]], "\n") + 1
			snip := strings.TrimSpace(m[0])
			if len(snip) > 200 {
				snip = snip[:200] + "…"
			}
			out = append(out, CryptoIssue{Rule: r.id, Severity: r.sev, Title: r.title, File: file, Line: line, Snippet: snip, Advice: r.advice})
			if limit > 0 && len(out) >= limit {
				return out
			}
		}
	}
	return out
}

// ScanCryptoStrings applies the string rules to extracted strings.
func ScanCryptoStrings(values []string, limit int) []CryptoIssue {
	var out []CryptoIssue
	seen := map[string]bool{}
	for _, v := range values {
		v = strings.TrimSpace(v)
		for _, r := range stringRules {
			if r.re.MatchString(v) && !seen[r.id+v] {
				seen[r.id+v] = true
				snip := v
				if len(snip) > 120 {
					snip = snip[:120] + "…"
				}
				out = append(out, CryptoIssue{Rule: r.id, Severity: r.sev, Title: r.title, Snippet: snip, Advice: r.advice})
				if limit > 0 && len(out) >= limit {
					return out
				}
			}
		}
	}
	return out
}

var sevRank = map[string]int{"high": 0, "medium": 1, "low": 2, "info": 3}

// SortCryptoIssues orders by severity, then file and line.
func SortCryptoIssues(in []CryptoIssue) {
	sort.SliceStable(in, func(i, j int) bool {
		if sevRank[in[i].Severity] != sevRank[in[j].Severity] {
			return sevRank[in[i].Severity] < sevRank[in[j].Severity]
		}
		if in[i].File != in[j].File {
			return in[i].File < in[j].File
		}
		return in[i].Line < in[j].Line
	})
}
