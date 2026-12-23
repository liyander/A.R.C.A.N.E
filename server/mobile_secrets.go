package server

import (
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

// Finding secrets in what an app stores and logs. Values are shown masked: a
// report needs to prove what kind of value sits there, not to repeat it.

var (
	mobJWTRe     = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)
	mobBearerRe  = regexp.MustCompile(`(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{12,}`)
	mobGoogleRe  = regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}\b`)
	mobAWSRe     = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	mobPEMRe     = regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`)
	mobCardRe    = regexp.MustCompile(`\b(?:\d[ -]?){13,19}\b`)
	mobSecretKey = regexp.MustCompile(`(?i)(pass(word|wd|phrase|code)?|pwd|\bpw\b|_pw|secret|token|api[_-]?key|private[_-]?key|session(id)?|auth|credential|refresh|\bpin\b|otp|cvv|bearer|cookie|jwt)`)
	mobAssignRe  = regexp.MustCompile(`(?i)([A-Za-z0-9_.-]*(?:pass(?:word|wd|code)?|pwd|secret|token|api[_-]?key|session(?:id)?|credential|otp|cvv)[A-Za-z0-9_.-]*)["']?\s*[=:]\s*["']?([^\s"',;&}<>]{4,})`)
	mobSDKFileRe = regexp.MustCompile(`(?i)(com\.google\.android\.(gms|datatransport)|com\.google\.firebase|FirebaseHeartBeat|com\.crashlytics|com\.facebook|appsflyer|google_ads|admob|PersistedInstallation|WebViewChromiumPrefs|WebViewProfilePrefs)`)
)

type mobHit struct {
	Kind  string // what it is, in words
	Where string // key, line or table.column
	Value string // masked
	SDK   bool   // written by a library, usually harmless
	Weak  bool   // the name alone suggests it
}

func (x mobHit) String() string {
	s := x.Kind
	if x.Where != "" {
		s += " at " + x.Where
	}
	if x.Value != "" {
		s += ": " + x.Value
	}
	if x.SDK {
		s += " (written by a library, usually harmless)"
	}
	return s
}

// mobMask keeps enough of a value to recognise it.
func mobMask(v string) string {
	n := utf8.RuneCountInString(v)
	if n <= 6 {
		return fmt.Sprintf("(%d characters)", n)
	}
	r := []rune(v)
	keep := 4
	if n > 40 {
		keep = 10
	}
	return fmt.Sprintf("%s… (%d characters)", string(r[:keep]), n)
}

var mobPassKeyRe = regexp.MustCompile(`(?i)(pass|pwd|\bpw\b|_pw|pw_|\bpin\b|_pin|pin_|otp|cvv|credential)`)

// mobMaskKey masks a value for its key: of a password not one letter is shown.
func mobMaskKey(key, v string) string {
	if mobPassKeyRe.MatchString(key) {
		return fmt.Sprintf("(%d characters)", utf8.RuneCountInString(v))
	}
	return mobMask(v)
}

// mobMaskAll masks every secret-looking value inside a text.
func mobMaskAll(text string) string {
	for _, re := range []*regexp.Regexp{mobJWTRe, mobBearerRe} {
		text = re.ReplaceAllStringFunc(text, mobMask)
	}
	return mobAssignRe.ReplaceAllStringFunc(text, func(m string) string {
		g := mobAssignRe.FindStringSubmatch(m)
		if mobPlainWord(g[2]) {
			return m
		}
		return strings.TrimSuffix(m, g[2]) + mobMaskKey(g[1], g[2])
	})
}

// mobPlainWord is true for values that say nothing: flags, numbers, type names.
func mobPlainWord(v string) bool {
	switch strings.ToLower(v) {
	case "true", "false", "null", "none", "nil", "string", "undefined", "empty", "invalid", "required", "expired":
		return true
	}
	return len(v) < 4
}

// mobScanValue looks at one stored value with its key.
func mobScanValue(where, key, value string, secrets []mobSecret) []mobHit {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	sdk := mobSDKFileRe.MatchString(where)
	at := where
	if key != "" {
		at += " [" + key + "]"
	}
	var out []mobHit
	add := func(kind, v string, weak bool) {
		out = append(out, mobHit{Kind: kind, Where: at, Value: mobMaskKey(key, v), SDK: sdk, Weak: weak})
	}
	for _, x := range secrets {
		if strings.Contains(value, x.value) {
			out = append(out, mobHit{Kind: "the test account's password in clear", Where: at, Value: x.name})
		}
	}
	switch {
	case mobPEMRe.MatchString(value):
		add("private key", value, false)
	case mobJWTRe.MatchString(value):
		add("JSON web token", mobJWTRe.FindString(value), false)
	case mobBearerRe.MatchString(value):
		add("bearer token", mobBearerRe.FindString(value), false)
	case mobAWSRe.MatchString(value):
		add("AWS access key id", mobAWSRe.FindString(value), false)
	case mobGoogleRe.MatchString(value):
		add("Google API key", mobGoogleRe.FindString(value), true)
	case len(out) == 0 && key != "" && mobSecretKey.MatchString(key) && !mobPlainWord(value) && !mobAllDigitsShort(value):
		add("value named like a secret", value, true)
	}
	if m := mobCardRe.FindString(value); m != "" && mobLuhn(m) && key != "" && !mobSecretKey.MatchString(key) {
		add("payment card number", m, true)
	}
	return out
}

func mobAllDigitsShort(v string) bool { // timestamps, counters, flags
	for _, r := range v {
		if r < '0' || r > '9' {
			return false
		}
	}
	return len(v) != 4 && len(v) != 6 // a PIN may be 4 or 6 digits
}

func mobLuhn(s string) bool {
	sum, n := 0, 0
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] < '0' || s[i] > '9' {
			continue
		}
		d := int(s[i] - '0')
		if n%2 == 1 {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		n++
	}
	return n >= 13 && n <= 19 && sum%10 == 0
}

// mobScanText looks through free text, such as a log or a file.
func mobScanText(where, text string, secrets []mobSecret) []mobHit {
	var out []mobHit
	seen := map[string]bool{}
	add := func(x mobHit) {
		k := x.Kind + x.Value
		if !seen[k] && len(out) < 30 {
			seen[k] = true
			out = append(out, x)
		}
	}
	for i, line := range strings.Split(text, "\n") {
		if len(line) > 20000 {
			line = line[:20000]
		}
		at := fmt.Sprintf("%s line %d", where, i+1)
		hits := mobScanValue(at, "", line, secrets)
		for _, x := range hits {
			add(x)
		}
		if len(hits) > 0 {
			continue
		}
		for _, g := range mobAssignRe.FindAllStringSubmatch(line, 4) {
			if !mobPlainWord(g[2]) && !mobAllDigitsShort(g[2]) {
				add(mobHit{Kind: "value named like a secret (" + g[1] + ")", Where: at, Value: mobMaskKey(g[1], g[2]), Weak: true, SDK: mobSDKFileRe.MatchString(where)})
			}
		}
	}
	return out
}

// mobJWTClaims decodes a token's payload, so an agent can judge its lifetime.
func mobJWTClaims(tok string) string {
	p := strings.Split(tok, ".")
	if len(p) < 2 {
		return ""
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(p[1], "="))
	if err != nil {
		return ""
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return ""
	}
	b, _ = json.Marshal(m)
	return clip(string(b), 500)
}

// ── shared preferences ───────────────────────────────────────────────────────

type mobPref struct{ Key, Type, Value string }

// mobParsePrefs reads a shared_prefs XML file.
func mobParsePrefs(data []byte) ([]mobPref, error) {
	dec := xml.NewDecoder(strings.NewReader(string(data)))
	dec.Strict = false
	var out []mobPref
	var cur *mobPref
	var text strings.Builder
	var set []string
	root := false
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		switch t := tok.(type) {
		case xml.StartElement:
			if t.Name.Local == "map" && !root {
				root = true
				continue
			}
			name, value := "", ""
			for _, a := range t.Attr {
				switch a.Name.Local {
				case "name":
					name = a.Value
				case "value":
					value = a.Value
				}
			}
			if cur != nil && cur.Type == "set" {
				text.Reset()
				continue
			}
			cur = &mobPref{Key: name, Type: t.Name.Local, Value: value}
			text.Reset()
			set = nil
		case xml.CharData:
			text.Write(t)
		case xml.EndElement:
			if cur == nil {
				continue
			}
			if cur.Type == "set" && t.Name.Local != "set" {
				set = append(set, text.String())
				continue
			}
			if cur.Type == "string" {
				cur.Value = text.String()
			}
			if cur.Type == "set" {
				cur.Value = strings.Join(set, ", ")
			}
			out = append(out, *cur)
			cur = nil
		}
	}
	if !root {
		return nil, fmt.Errorf("this is not a shared preferences file")
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key < out[j].Key })
	return out, nil
}

// mobVariants returns how a value may appear in stored data.
func mobVariants(v string) []string {
	out := []string{v}
	for _, x := range []string{html.EscapeString(v), url.QueryEscape(v), base64.StdEncoding.EncodeToString([]byte(v))} {
		if x != v {
			out = append(out, x)
		}
	}
	return out
}
