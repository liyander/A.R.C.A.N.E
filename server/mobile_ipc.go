package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/mobile"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// Calling the app from outside: activities, services, broadcasts, content
// providers and links. Commands run as Android's shell user, not as root: root
// skips the checks an attacker would meet. The shell user still has more rights
// than an ordinary app, so real impact is proven with mobile_attack.

// mobQuote makes one shell word of any text.
func mobQuote(s string) string {
	return "'" + strings.ReplaceAll(strings.ReplaceAll(s, "\x00", ""), "'", `'\''`) + "'"
}

// mobShellQuoteText is how a text looks inside a quoted command.
func mobShellQuoteText(s string) string { return strings.ReplaceAll(s, "'", `'\''`) }

type mobShellOut struct {
	mobile.ShellResult
	asRoot bool // the permission checks were not enforced
}

func (r mobShellOut) text() string { return strings.TrimSpace(r.Stdout + "\n" + r.Stderr) }

// mobLimited bounds a start that waits: -W never returns when the screen closes
// itself at once or the app shows a system question first. "am" is a script, and
// ending it leaves the command it started running, so that one is called directly.
func mobLimited(cmd string) string {
	if rest, ok := strings.CutPrefix(cmd, "am start -W"); ok {
		return "timeout -k 2 12 cmd activity start -W" + rest
	}
	return cmd
}

// asShell runs a command as the shell user (uid 2000).
func (h *mobHub) asShell(ctx context.Context, d mobile.Device, cmd string) (mobShellOut, error) {
	run := mobLimited(cmd)
	// A backstop for commands that outlive their own limit.
	lctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	r, err := d.Shell(lctx, "su shell "+run)
	if err != nil {
		if lctx.Err() != nil && ctx.Err() == nil {
			err = errors.New("the device did not finish this command within 45 seconds")
		}
		return mobShellOut{}, err
	}
	low := strings.ToLower(r.Stderr + r.Stdout)
	if r.Code != 0 && (strings.Contains(low, "su: not found") || strings.Contains(low, "su: inaccessible") || strings.Contains(low, "su: invalid") || strings.Contains(low, "su: permission denied")) {
		r, err = d.Shell(lctx, run)
		return mobShellOut{ShellResult: r, asRoot: true}, err
	}
	return mobShellOut{ShellResult: r}, nil
}

const mobTimedOut = 124 // exit code of timeout

const mobRootNote = "Note: this ran as root, so permission checks were not enforced. Prove it with mobile_attack before you report it.\n"

func (h *mobHub) toolIPC() actool.CoreTool {
	return h.tool(false, "mobile_ipc",
		"Call the app from outside, as adb would. Actions: activity, service, broadcast {component, intent_action, data, extras}; deeplink {data}; "+
			"query {uri, projection, where, sort}, insert {uri, values}, read {uri}, call {uri, method, arg} for a content provider. "+
			"Reports whether it was allowed, crashed the app or was refused, and gives the adb command for the finding. "+
			"adb has more rights than a real app: confirm impact with mobile_attack.",
		map[string]any{
			"action":        mobEnum("What to call", "activity", "service", "broadcast", "deeplink", "query", "insert", "read", "call"),
			"component":     strParam("Class of the component, e.g. .ExportedActivity"),
			"intent_action": strParam("Intent action, e.g. com.app.ACTION_VIEW"),
			"data":          strParam("deeplink: the link, e.g. myapp://open?id=1. Others: the data URI"),
			"mime":          strParam("MIME type of the data"),
			"extras":        map[string]any{"type": "object", "description": "Intent extras: {\"id\": 5, \"admin\": true, \"url\": \"http://…\"}. The JSON type decides the Android type", "additionalProperties": true},
			"uri":           strParam("Provider URI: content://com.app.provider/users"),
			"projection":    strParam("query: columns, separated by commas"),
			"where":         strParam("query: selection, e.g. id=1"),
			"sort":          strParam("query: sort order"),
			"values":        map[string]any{"type": "object", "description": "insert: column values", "additionalProperties": true},
			"method":        strParam("call: method name"),
			"arg":           strParam("call: its argument"),
		}, []string{"action"},
		func(ctx context.Context, c *mobCall, in json.RawMessage) (string, error) {
			var a mobIPCReq
			if err := json.Unmarshal(in, &a); err != nil {
				return "", err
			}
			if a.URI == "" && strings.HasPrefix(a.Data, "content://") {
				a.URI = a.Data
			}
			cmd, err := c.ipcCommand(&a)
			if err != nil {
				return "", err
			}
			// Only what opens a screen needs the screen.
			var d mobile.Device
			opens := a.Action == "activity" || a.Action == "deeplink"
			if opens {
				var done func()
				if d, done, err = c.screen(ctx); err != nil {
					return "", err
				}
				defer done()
			} else if d, err = h.ready(ctx, c); err != nil {
				return "", err
			}
			since := time.Now()
			r, err := h.asShell(ctx, d, cmd)
			if err != nil {
				return "", err
			}
			h.pause(ctx, h.tm.settle)
			var b strings.Builder
			verdict := mobIPCVerdict(a.Action, r)
			b.WriteString(verdict + "\n")
			if r.asRoot {
				b.WriteString(mobRootNote)
			}
			if out := r.text(); out != "" {
				b.WriteString("Output:\n" + clip(mobMaskAll(out), 5000) + "\n")
			}
			if a.Action == "query" || a.Action == "read" {
				hits := mobScanText(a.URI, r.Stdout, c.secrets)
				for i, x := range hits {
					if i == 0 {
						b.WriteString("Looks sensitive:\n")
					}
					b.WriteString("- " + x.String() + "\n")
				}
			}
			crash := c.crashNote(ctx, d, since)
			if crash != "" {
				b.WriteString(strings.TrimSpace(crash) + "\n")
			} else if sec := c.securityNote(ctx, d, since); sec != "" {
				b.WriteString(sec + "\n")
			}
			b.WriteString("Reproduce: adb shell " + cmd + "\n")
			if opens {
				if out, err := c.see(ctx, d, true); err == nil {
					b.WriteString(out)
				}
			}
			c.event("tool", "%s: %s%s", a.Action, mobOneLine(verdict), strings.ReplaceAll(crash, "\n", " "))
			return b.String(), nil
		})
}

type mobIPCReq struct {
	Action, Component, Data, Mime, URI, Projection, Where, Sort, Method, Arg string
	IntentAction                                                             string `json:"intent_action"`
	Extras, Values                                                           map[string]any
}

var mobLinkRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:.`)

var mobClassRe = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_$]*(\.[A-Za-z_][A-Za-z0-9_$]*)*$`)

// component completes a class name and keeps it inside the app.
func (c *mobCall) component(v string) (string, error) {
	v = strings.TrimSpace(v)
	pkg, cls := c.pkg(), v
	if p, rest, ok := strings.Cut(v, "/"); ok {
		pkg, cls = p, rest
	}
	if pkg != c.pkg() {
		return "", fmt.Errorf("%s is another app. Only %s may be called", pkg, c.pkg())
	}
	if t := strings.TrimPrefix(cls, "."); strings.HasPrefix(t, pkg+".") {
		cls = t // ".com.app.Main" means com.app.Main, not com.app.com.app.Main
	}
	if !mobClassRe.MatchString(strings.TrimPrefix(cls, ".")) {
		return "", fmt.Errorf("%q is not a class name. mobile_static action entry_points lists them", v)
	}
	if !strings.Contains(cls, ".") {
		cls = "." + cls
	}
	return c.pkg() + "/" + cls, nil
}

func (c *mobCall) ipcCommand(a *mobIPCReq) (string, error) {
	switch a.Action {
	case "activity", "service", "broadcast", "deeplink":
		verb := map[string]string{"activity": "start -W", "deeplink": "start -W", "service": "start-service", "broadcast": "broadcast"}[a.Action]
		cmd := "am " + verb
		if a.Action == "deeplink" {
			if a.Data == "" {
				a.Data = a.URI
			}
			if !mobLinkRe.MatchString(strings.TrimSpace(a.Data)) {
				return "", errors.New("give data: the whole link, e.g. myapp://open?id=1. mobile_static action entry_points kind deeplink lists the schemes")
			}
			cmd += " -a android.intent.action.VIEW -c android.intent.category.BROWSABLE"
			a.IntentAction = ""
		}
		if a.Component != "" {
			comp, err := c.component(a.Component)
			if err != nil {
				return "", err
			}
			cmd += " -n " + mobQuote(comp)
		} else {
			if a.IntentAction == "" && a.Data == "" {
				return "", errors.New("give component (the class to call), or intent_action. mobile_static action entry_points lists what is exported")
			}
			cmd += " -p " + mobQuote(c.pkg()) // the intent must not reach another app
		}
		if a.IntentAction != "" {
			cmd += " -a " + mobQuote(a.IntentAction)
		}
		if a.Data != "" {
			cmd += " -d " + mobQuote(a.Data)
		}
		if a.Mime != "" {
			cmd += " -t " + mobQuote(a.Mime)
		}
		ex, err := mobExtraArgs(a.Extras)
		if err != nil {
			return "", err
		}
		return cmd + ex, nil
	case "query", "insert", "read", "call":
		uri, err := c.providerURI(a.URI)
		if err != nil {
			return "", err
		}
		cmd := "content " + a.Action + " --uri " + mobQuote(uri)
		switch a.Action {
		case "query":
			if a.Projection != "" {
				var cols []string
				for _, x := range strings.Split(a.Projection, ",") {
					cols = append(cols, strings.TrimSpace(x))
				}
				cmd += " --projection " + mobQuote(strings.Join(cols, ":"))
			}
			if a.Where != "" {
				cmd += " --where " + mobQuote(a.Where)
			}
			if a.Sort != "" {
				cmd += " --sort " + mobQuote(a.Sort)
			}
		case "insert":
			if len(a.Values) == 0 {
				return "", errors.New("give values: the columns to insert, e.g. {\"name\": \"arcane-test\"}")
			}
			for _, k := range mobSortedKeys(a.Values) {
				t, v := "s", fmt.Sprint(a.Values[k])
				switch x := a.Values[k].(type) {
				case bool:
					t = "b"
				case float64:
					if x == float64(int64(x)) {
						t, v = "l", fmt.Sprintf("%d", int64(x))
					} else {
						t = "d"
					}
				}
				cmd += " --bind " + mobQuote(k+":"+t+":"+v)
			}
		case "call":
			if a.Method == "" {
				return "", errors.New("give method: the provider method to call")
			}
			cmd += " --method " + mobQuote(a.Method)
			if a.Arg != "" {
				cmd += " --arg " + mobQuote(a.Arg)
			}
		}
		return cmd, nil
	}
	return "", errors.New("action must be activity, service, broadcast, deeplink, query, insert, read or call")
}

func mobExtraArgs(ex map[string]any) (string, error) {
	var b strings.Builder
	for _, k := range mobSortedKeys(ex) {
		flag, val := "--es", ""
		switch x := ex[k].(type) {
		case string:
			val = x
		case bool:
			flag, val = "--ez", fmt.Sprint(x)
		case float64:
			switch {
			case x != float64(int64(x)):
				flag, val = "--ef", fmt.Sprint(x)
			case x > 1<<31-1 || x < -(1<<31):
				flag, val = "--el", fmt.Sprintf("%d", int64(x))
			default:
				flag, val = "--ei", fmt.Sprintf("%d", int64(x))
			}
		case []any:
			parts := make([]string, len(x))
			for i, v := range x {
				parts[i] = strings.ReplaceAll(fmt.Sprint(v), ",", `\,`)
			}
			flag, val = "--esa", strings.Join(parts, ",")
		case nil:
			fmt.Fprintf(&b, " --esn %s", mobQuote(k))
			continue
		default:
			return "", fmt.Errorf("extra %q must be text, a number, true, false or a list. For an intent inside an intent use mobile_attack", k)
		}
		fmt.Fprintf(&b, " %s %s %s", flag, mobQuote(k), mobQuote(val))
	}
	return b.String(), nil
}

// providerURI accepts only providers of the app under test.
func (c *mobCall) providerURI(v string) (string, error) {
	v = strings.TrimSpace(v)
	rest, ok := strings.CutPrefix(v, "content://")
	if !ok {
		return "", errors.New("give uri: content://<authority>/<path>. mobile_static action entry_points kind provider lists the authorities")
	}
	auth, _, _ := strings.Cut(rest, "/")
	auth, _, _ = strings.Cut(auth, "?")
	if i := strings.LastIndex(auth, "@"); i >= 0 {
		auth = auth[i+1:]
	}
	if !c.ownAuthority(auth) {
		own := c.authorities()
		return "", fmt.Errorf("%q is not a provider of this app, so it is out of bounds. Its providers: %s", auth, nz(strings.Join(own, ", "), "none known"))
	}
	return v, nil
}

var mobAuthRe = regexp.MustCompile(`[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z0-9_-]+)+`)

// authorities lists the app's provider authorities from the static report.
func (c *mobCall) authorities() []string {
	if c.report == nil {
		return nil
	}
	return mobAuthorities(c.report)
}

func mobAuthorities(r *mobile.StaticReport) []string {
	var out []string
	seen := map[string]bool{}
	add := func(a string) {
		if a != "" && !seen[a] {
			seen[a] = true
			out = append(out, a)
		}
	}
	for _, e := range r.EntryPoints {
		if e.Kind != "provider" {
			continue
		}
		n := len(out)
		for _, x := range append([]string{e.Command}, e.Detail...) {
			for _, part := range strings.Split(x, "content://")[1:] {
				add(mobAuthRe.FindString(part))
			}
		}
		if len(out) > n {
			continue
		}
		for _, x := range e.Detail {
			low := strings.ToLower(x)
			if strings.Contains(low, "authorit") || !strings.Contains(x, " ") {
				_, after, ok := strings.Cut(x, ":")
				if !ok {
					after = x
				}
				for _, m := range mobAuthRe.FindAllString(after, -1) {
					add(m)
				}
			}
		}
	}
	return out
}

func (c *mobCall) ownAuthority(auth string) bool {
	if auth == "" {
		return false
	}
	if auth == c.pkg() || strings.HasPrefix(auth, c.pkg()+".") {
		return true
	}
	for _, a := range c.authorities() {
		if a == auth {
			return true
		}
	}
	return false
}

// mobIPCVerdict puts the outcome of am and content into words.
func mobIPCVerdict(action string, r mobShellOut) string {
	out := r.text()
	low := strings.ToLower(out)
	switch {
	case strings.Contains(out, "SecurityException") || strings.Contains(low, "permission denial"):
		return "REFUSED: Android denied the call. " + mobGrepLine(out, "permission denial", "securityexception")
	case strings.Contains(low, "does not exist") || strings.Contains(low, "unable to resolve intent") || strings.Contains(low, "no activities found") ||
		strings.Contains(low, "error: not found") || strings.Contains(low, "could not find provider") || strings.Contains(low, "unknown url") || strings.Contains(low, "unknown uri"):
		return "NOT FOUND: nothing in the app answers this. " + mobGrepLine(out, "does not exist", "unable to resolve", "not found", "unknown", "could not find")
	case r.Code == mobTimedOut && strings.HasPrefix(strings.TrimSpace(out), "Starting: Intent"):
		return "OPENED: Android started it, but it drew nothing within 12 seconds. Look at the screen."
	case strings.Contains(low, "exception") || strings.Contains(low, "error"):
		return "ERROR: " + mobGrepLine(out, "exception", "error")
	case r.Code != 0:
		return fmt.Sprintf("ERROR: the command ended with code %d.", r.Code)
	}
	switch action {
	case "query":
		if strings.Contains(low, "no result found") {
			return "ALLOWED: the provider answered with no rows."
		}
		return fmt.Sprintf("ALLOWED: the provider returned %d rows.", strings.Count(r.Stdout, "Row: "))
	case "insert":
		return "ALLOWED: the provider accepted the insert."
	case "read":
		return fmt.Sprintf("ALLOWED: the provider returned %d bytes.", len(r.Stdout))
	case "call":
		return "ALLOWED: the provider ran the method."
	case "broadcast":
		return "SENT: Android delivered the broadcast. Check the logs and the storage for what it did."
	case "service":
		return "STARTED: Android accepted the call to the service."
	}
	if strings.Contains(low, "currently running top-most") {
		return "DELIVERED: the screen was already open and received the intent."
	}
	return "OPENED: Android started it."
}

func mobGrepLine(text string, words ...string) string {
	for _, l := range strings.Split(text, "\n") {
		ll := strings.ToLower(l)
		for _, w := range words {
			if strings.Contains(ll, w) {
				return clip(strings.TrimSpace(l), 400)
			}
		}
	}
	return ""
}
