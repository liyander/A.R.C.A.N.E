package server

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/liyander/A.R.C.A.N.E/mobile"
)

// The MASVS 2 checklist. Every assessment gets one row per control: untested
// until a tool, an agent or a finding settles it.

type masvsControl struct {
	ID, Group, Title string
	Test             string // what to do on the device
}

var masvsGroups = map[string]string{
	"STORAGE": "Storage", "CRYPTO": "Cryptography", "AUTH": "Authentication", "NETWORK": "Network",
	"PLATFORM": "Platform interaction", "CODE": "Code quality", "RESILIENCE": "Resilience", "PRIVACY": "Privacy",
}

var masvsControls = []masvsControl{
	{"MASVS-STORAGE-1", "STORAGE", "The app securely stores sensitive data", "read the private files, preferences and databases before and after signing in"},
	{"MASVS-STORAGE-2", "STORAGE", "The app prevents leakage of sensitive data", "check logs, shared storage, backups, the keyboard cache, notifications, the clipboard and the recents thumbnail"},
	{"MASVS-CRYPTO-1", "CRYPTO", "The app uses current strong cryptography according to best practice", "watch the crypto calls with a hook: algorithms, modes, random numbers, initialisation vectors"},
	{"MASVS-CRYPTO-2", "CRYPTO", "The app manages its keys according to best practice", "look for hard-coded or predictable keys, and whether the Android Keystore holds them"},
	{"MASVS-AUTH-1", "AUTH", "The app uses secure authentication and authorization protocols", "test the session: how it starts, is renewed and ends, on the confirmed hosts"},
	{"MASVS-AUTH-2", "AUTH", "The app performs local authentication securely", "try to get past the app lock or biometric prompt on every way into the app"},
	{"MASVS-AUTH-3", "AUTH", "The app secures sensitive operations with additional authentication", "check that sensitive actions ask again"},
	{"MASVS-NETWORK-1", "NETWORK", "The app secures all network traffic according to current best practice", "look for cleartext requests and for certificates it should refuse"},
	{"MASVS-NETWORK-2", "NETWORK", "The app pins the identity of the endpoints under the developer's control", "see whether it talks through the recording proxy without unpinning"},
	{"MASVS-PLATFORM-1", "PLATFORM", "The app uses IPC mechanisms securely", "call every exported component, provider and link as an ordinary app would"},
	{"MASVS-PLATFORM-2", "PLATFORM", "The app uses WebViews securely", "list the pages and bridges, and see which outside content reaches them"},
	{"MASVS-PLATFORM-3", "PLATFORM", "The app uses the user interface securely", "check screenshots of sensitive screens, the recents thumbnail, overlays and password fields"},
	{"MASVS-CODE-1", "CODE", "The app requires an up-to-date platform version", "read the minimum and target Android versions"},
	{"MASVS-CODE-2", "CODE", "The app has a mechanism for enforcing app updates", "look for a forced update path"},
	{"MASVS-CODE-3", "CODE", "The app only uses software components without known vulnerabilities", "check the versions of its libraries"},
	{"MASVS-CODE-4", "CODE", "The app validates and sanitizes all untrusted inputs", "send unexpected values through links, intents, files and forms"},
	{"MASVS-RESILIENCE-1", "RESILIENCE", "The app validates the integrity of the platform", "see whether it reacts to a rooted device or emulator"},
	{"MASVS-RESILIENCE-2", "RESILIENCE", "The app implements anti-tampering mechanisms", "see whether it checks its own signature"},
	{"MASVS-RESILIENCE-3", "RESILIENCE", "The app implements anti-static analysis mechanisms", "judge how readable the code is"},
	{"MASVS-RESILIENCE-4", "RESILIENCE", "The app implements anti-dynamic analysis techniques", "see whether it reacts to a hook"},
	{"MASVS-PRIVACY-1", "PRIVACY", "The app minimizes access to sensitive data and resources", "compare its permissions with what it does"},
	{"MASVS-PRIVACY-2", "PRIVACY", "The app prevents identification of the user", "look for device identifiers in storage and traffic"},
	{"MASVS-PRIVACY-3", "PRIVACY", "The app is transparent about data collection and usage", "look for a privacy notice"},
	{"MASVS-PRIVACY-4", "PRIVACY", "The app offers user control over their data", "look for ways to see, export and delete the data"},
}

func masvsByID(id string) (masvsControl, bool) {
	id = strings.ToUpper(strings.TrimSpace(id))
	if id != "" && !strings.HasPrefix(id, "MASVS-") {
		id = "MASVS-" + id
	}
	for _, c := range masvsControls {
		if c.ID == id {
			return c, true
		}
	}
	return masvsControl{}, false
}

// mobCheckRow is one checklist row as the API returns it.
type mobCheckRow struct {
	ID         string  `json:"id"`
	Group      string  `json:"group"`
	Title      string  `json:"title"`
	Status     string  `json:"status"`
	Note       string  `json:"note"`
	FindingIDs []int64 `json:"finding_ids"`
	Evidence   string  `json:"evidence"`
}

// checklist joins the catalogue with what an assessment recorded.
func (h *mobHub) checklist(ctx context.Context, assessmentID int64) ([]mobCheckRow, error) {
	got := map[string]db.MobileCheck{}
	if assessmentID > 0 {
		var err error
		if got, err = h.pg().MobileChecks(ctx, assessmentID); err != nil {
			return nil, err
		}
	}
	out := make([]mobCheckRow, 0, len(masvsControls))
	for _, c := range masvsControls {
		row := mobCheckRow{ID: c.ID, Group: masvsGroups[c.Group], Title: c.Title, Status: "untested", FindingIDs: []int64{}}
		if g, ok := got[c.ID]; ok {
			row.Status, row.Note, row.Evidence = g.Status, g.Note, g.Evidence
			if g.FindingIDs != nil {
				row.FindingIDs = g.FindingIDs
			}
		}
		out = append(out, row)
	}
	return out, nil
}

// setCheck records a result. A pass never hides a failure somebody proved.
func (h *mobHub) setCheck(ctx context.Context, a *db.MobileAssessment, c db.MobileCheck) error {
	if a == nil {
		return nil
	}
	have, err := h.pg().MobileChecks(ctx, a.ID)
	if err != nil {
		return err
	}
	if old, ok := have[c.CheckID]; ok && old.Status == "fail" && c.Status != "fail" && len(old.FindingIDs) > 0 && c.Source != "agent" {
		return nil
	}
	return h.pg().SaveMobileCheck(ctx, a.ID, c)
}

// masvsOf guesses the control a finding belongs to from its words, for findings
// that name none.
func masvsOf(f db.TaskFindingRef) string {
	text := strings.ToUpper(f.Name + " " + f.Class + " " + f.Summary + " " + f.Evidence)
	for _, c := range masvsControls {
		if strings.Contains(text, c.ID) {
			return c.ID
		}
	}
	low := strings.ToLower(f.Name + " " + f.Class + " " + f.Summary)
	for _, m := range []struct{ words, id string }{
		// What went wrong comes before where: a WebView that ignores TLS errors is a
		// network problem, a password kept in clear a storage one.
		{"cleartext storage|clear text storage|stored in clear|shared preferences|sharedpreferences|shared_prefs|insecure storage", "MASVS-STORAGE-1"},
		{"untrusted certificate|certificate validation|tls error|ssl error|ssl pinning|certificate pinning", "MASVS-NETWORK-1"},
		{"debuggable", "MASVS-RESILIENCE-4"},
		{"webview|javascript interface|addjavascriptinterface", "MASVS-PLATFORM-2"},
		{"deep link|deeplink|exported|content provider|broadcast|intent redirect|pendingintent|pending intent|task hijack|ipc", "MASVS-PLATFORM-1"},
		{"tapjack|overlay|flag_secure|screenshot|recents", "MASVS-PLATFORM-3"},
		{"biometric|app lock|pin bypass|local auth", "MASVS-AUTH-2"},
		{"idor|bola|access control|session|logout|token does not expire|authorization", "MASVS-AUTH-1"},
		{"cleartext|certificate|tls|ssl|http traffic", "MASVS-NETWORK-1"},
		{"hard-coded key|hardcoded key|hard-coded secret|hardcoded secret|encryption key", "MASVS-CRYPTO-2"},
		{"cipher|ecb|md5|sha1|random|crypto", "MASVS-CRYPTO-1"},
		{"logcat|log leak|backup|clipboard|external storage|shared storage", "MASVS-STORAGE-2"},
		{"plaintext|plain text|sqlite|storage", "MASVS-STORAGE-1"},
		{"injection|path traversal|traversal|crash|denial of service|deserial", "MASVS-CODE-4"},
		{"root detection|tamper|frida|obfuscat", "MASVS-RESILIENCE-1"},
		{"outdated library|known vulnerab|cve-", "MASVS-CODE-3"},
	} {
		for _, w := range strings.Split(m.words, "|") {
			if strings.Contains(low, w) {
				return m.id
			}
		}
	}
	return ""
}

// issuesBySeverity sorts static issues by severity for briefs and the report.
func issuesBySeverity(in []mobile.Issue) []mobile.Issue {
	out := append([]mobile.Issue(nil), in...)
	sort.SliceStable(out, func(i, j int) bool { return mobSevRank(out[i].Severity) < mobSevRank(out[j].Severity) })
	return out
}

func mobSevRank(s string) int {
	for i, x := range []string{"critical", "high", "medium", "low", "info"} {
		if strings.EqualFold(s, x) {
			return i
		}
	}
	return 5
}

func mobSevCounts() map[string]int {
	return map[string]int{"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
}

func mobJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}
