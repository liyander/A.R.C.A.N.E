package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/liyander/A.R.C.A.N.E/db"
	"github.com/liyander/A.R.C.A.N.E/mobile"
	actool "github.com/liyander/A.R.C.A.N.E/norma/tool"
)

// Driving the app's screen. The agent sees a numbered list of elements, acts on
// a number, and gets the new screen back with the changes marked. Elements are
// found again by what they are, not by their number, because the screen may have
// moved on since the agent read it.

const mobMaxElems = 70

// Packages that may stand in front of the app without being the app: permission
// prompts, the share sheet, system dialogs.
var mobSystemPkgs = map[string]string{
	"android":                                   "system dialog",
	"com.android.systemui":                      "system interface",
	"com.android.permissioncontroller":          "permission prompt",
	"com.google.android.permissioncontroller":   "permission prompt",
	"com.android.packageinstaller":              "system dialog",
	"com.google.android.packageinstaller":       "system dialog",
	"com.android.intentresolver":                "app chooser",
	"com.android.documentsui":                   "file chooser",
	"com.google.android.documentsui":            "file chooser",
	"com.google.android.inputmethod.latin":      "keyboard",
	"com.android.inputmethod.latin":             "keyboard",
	"com.google.android.providers.media.module": "photo chooser",
	"com.android.providers.media.module":        "photo chooser",
}

var mobBrowserPkgs = map[string]bool{"com.android.chrome": true, "org.chromium.chrome": true, "org.chromium.webview_shell": true, "com.android.browser": true}

func mobSystemPkg(p string) (string, bool) {
	v := mobSystemPkgs[p]
	return v, v != ""
}

func (h *mobHub) toolScreen() actool.CoreTool {
	return h.tool(false, "mobile_screen",
		"See and use the app's screen. Start with snapshot: it lists the elements as [n]. Then act on a number; every action returns the new screen, with * on what is new. Actions: "+
			"snapshot; tap {ref or text}; type {ref, text, submit}; swipe {direction}; key {key}; back; wait {text, seconds}; "+
			"screenshot (saved as evidence, returns its URL); clip (the last seconds as a GIF, right after a proof); "+
			"state {test} (background, rotate, process_death, recents or secure: what the app does then); release (let other workers use the screen). "+
			"To sign in type {{username}} and {{password}}: ARCANE fills in the test account. Only one worker uses the screen at a time.",
		map[string]any{
			"action":    mobEnum("What to do", "snapshot", "tap", "type", "swipe", "key", "back", "wait", "screenshot", "clip", "state", "release"),
			"ref":       intParam("tap, type: the [n] of an element in the last screen"),
			"text":      strParam("tap: the label to tap when you have no ref. type: what to type. wait: the text to wait for"),
			"submit":    mobBool("type: press Enter afterwards"),
			"account":   mobEnum("type: whose {{username}} and {{password}}: a (default) or b", "a", "b"),
			"direction": mobEnum("swipe: where the finger goes", "up", "down", "left", "right"),
			"key":       mobEnum("key: which one", "back", "home", "recents", "enter", "backspace", "tab", "del", "menu", "power", "volume_up", "volume_down"),
			"seconds":   intParam("wait: at most this long (default 10, at most 60). clip: how much (default 8)"),
			"test":      mobEnum("state: which change", "background", "rotate", "process_death", "recents", "secure"),
			"x":         map[string]any{"type": "number", "description": "tap without an element: 0 (left) to 1 (right). Only for games and drawn screens"},
			"y":         map[string]any{"type": "number", "description": "tap without an element: 0 (top) to 1 (bottom)"},
		}, []string{"action"},
		func(ctx context.Context, c *mobCall, in json.RawMessage) (string, error) {
			var a struct {
				Action, Text, Key, Direction, Account, Test string
				Ref, Seconds                                json.RawMessage
				Submit                                      bool
				X, Y                                        *float64
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return "", err
			}
			if a.Action == "release" {
				h.lease.release(c.who.key)
				return "The screen is free for other workers.", nil
			}
			ref, secs := int(parseProfileID(a.Ref)), int(parseProfileID(a.Seconds))
			d, done, err := c.screen(ctx)
			if err != nil {
				return "", err
			}
			defer done()
			since := time.Now()
			touches := !slices.Contains([]string{"", "snapshot", "wait", "screenshot", "clip"}, a.Action)
			if h.lease.lostTurn(c.who.key) && touches {
				// Another worker had the phone: what this one is aiming at may be gone.
				out, err := c.see(ctx, d, false)
				if err != nil {
					return "", err
				}
				return "Not done: your turn on the screen had ended and another worker used it since. This is the screen now, so decide again (mobile_app launch starts the app anew).\n" + out, nil
			}
			switch a.Action {
			case "", "snapshot":
				return c.see(ctx, d, false)
			case "wait":
				return c.waitFor(ctx, d, a.Text, secs)
			case "screenshot":
				return c.takeShot(ctx, d)
			case "clip":
				if secs <= 0 {
					secs = 8
				}
				u := h.clip(ctx, d, time.Duration(min(secs, 30))*time.Second)
				if u == "" {
					return "", errors.New("the device has no recent recording. Take a screenshot instead")
				}
				c.eventShot("tool", "", u, "Saved a clip")
				return "Clip saved: " + u, nil
			}
			// Everything below touches the screen.
			front, err := c.inFront(ctx, d)
			if err != nil {
				return "", err
			}
			switch a.Action {
			case "back":
				a.Action, a.Key = "key", "back"
				fallthrough
			case "key":
				if a.Key == "" {
					return "", errors.New("give key: back, home, recents, enter, backspace, tab, del, menu, power, volume_up or volume_down")
				}
				if front != "" && a.Key != "back" && a.Key != "home" && a.Key != "recents" && a.Key != "power" {
					return "", errors.New(front)
				}
				if err := d.Input(ctx, mobile.ActorAgent, mobile.Input{Type: "key", Key: a.Key}); err != nil {
					return "", err
				}
				return c.acted(ctx, d, since, "key "+a.Key, "Pressed "+a.Key+".")
			}
			if front != "" {
				return "", errors.New(front)
			}
			switch a.Action {
			case "tap":
				if a.X != nil && a.Y != nil && ref == 0 && a.Text == "" {
					x, y := *a.X, *a.Y
					if x < 0 || y < 0 || x > 1 || y > 1 {
						return "", errors.New("x and y go from 0 to 1: the middle of the screen is 0.5, 0.5")
					}
					if err := d.Input(ctx, mobile.ActorAgent, mobile.Input{Type: "tap", X: x, Y: y}); err != nil {
						return "", err
					}
					return c.acted(ctx, d, since, fmt.Sprintf("tap %.2f %.2f", x, y), "Tapped.")
				}
				n, msg, err := c.find(ctx, d, ref, a.Text)
				if err != nil {
					return "", err
				}
				if n == nil {
					return msg, nil
				}
				if !n.Enabled && n.Clickable {
					return "", fmt.Errorf("%s is disabled. Fill in what the screen asks for first", mobName(*n))
				}
				if err := c.tapNode(ctx, d, *n); err != nil {
					return "", err
				}
				return c.acted(ctx, d, since, "tap "+mobName(*n), "Tapped "+mobName(*n)+".")
			case "type":
				return c.typeText(ctx, d, since, ref, a.Text, a.Account, a.Submit)
			case "swipe":
				in := mobile.Input{Type: "swipe", X: .5, X2: .5, Y: .5, Y2: .5, MS: 350}
				switch a.Direction {
				case "up", "":
					in.Y, in.Y2 = .72, .28
				case "down":
					in.Y, in.Y2 = .28, .72
				case "left":
					in.X, in.X2 = .85, .15
				case "right":
					in.X, in.X2 = .15, .85
				default:
					return "", errors.New("direction must be up (to see more below), down, left or right")
				}
				if ref > 0 {
					n, msg, err := c.find(ctx, d, ref, "")
					if err != nil {
						return "", err
					}
					if n == nil {
						return msg, nil
					}
					in = mobSwipeIn(in, *n, d.Status())
				}
				if err := d.Input(ctx, mobile.ActorAgent, in); err != nil {
					return "", err
				}
				return c.acted(ctx, d, since, "swipe "+a.Direction, "Swiped "+nz(a.Direction, "up")+".")
			case "state":
				return c.stateTest(ctx, d, a.Test)
			}
			return "", errors.New("action must be snapshot, tap, type, swipe, key, back, wait, screenshot, clip, state or release")
		})
}

// screen readies the device, takes the screen for this caller, and waits while
// the operator is driving. The returned function ends the action; the caller
// keeps the screen for its next one.
func (c *mobCall) screen(ctx context.Context) (mobile.Device, func(), error) {
	d, err := c.h.ready(ctx, c)
	if err != nil {
		return nil, nil, err
	}
	release, err := c.h.lease.acquire(ctx, c.who, c.h.tm.leaseWait)
	if err != nil {
		return nil, nil, err
	}
	if err := c.h.waitOperator(ctx, d, c.h.tm.operatorWait); err != nil {
		release()
		return nil, nil, err
	}
	c.h.opMu.Lock()
	return d, func() { c.h.opMu.Unlock(); release() }, nil
}

// waitOperator waits while the operator has the device. Agents are guests on
// it: they wait, they do not fail.
func (h *mobHub) waitOperator(ctx context.Context, d mobile.Device, max time.Duration) error {
	deadline := time.Now().Add(max)
	for d.Status().Control.Holder == mobile.ActorOperator {
		if time.Now().After(deadline) {
			return mobile.ErrOperatorControl
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(h.tm.poll):
		}
	}
	return nil
}

func (h *mobHub) pause(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

// ── reading the screen ───────────────────────────────────────────────────────

func mobKind(n mobile.UINode) string {
	cls := n.Class
	if i := strings.LastIndex(cls, "."); i >= 0 {
		cls = cls[i+1:]
	}
	low := strings.ToLower(cls)
	switch {
	case n.Password:
		return "password field"
	case n.Editable || strings.Contains(low, "edittext"):
		return "input"
	case n.Checkable && strings.Contains(low, "switch"):
		return "switch"
	case n.Checkable && strings.Contains(low, "radio"):
		return "option"
	case n.Checkable:
		return "checkbox"
	case strings.Contains(low, "webview"):
		return "web page"
	case strings.Contains(low, "button"):
		return "button"
	case strings.Contains(low, "image") && n.Clickable:
		return "image button"
	case strings.Contains(low, "image"):
		return "image"
	case n.Scrollable:
		return "list"
	case n.Clickable:
		return "item"
	}
	return "text"
}

func mobResID(id string) string {
	if i := strings.LastIndex(id, "/"); i >= 0 {
		return id[i+1:]
	}
	return id
}

func mobName(n mobile.UINode) string {
	label := n.Text
	if n.Password || n.Editable {
		label = ""
	}
	label = nz(nz(label, n.Desc), n.Hint)
	if label == "" {
		label = mobResID(n.ResourceID)
	}
	if label == "" {
		return "the " + mobKind(n)
	}
	return fmt.Sprintf("%s %q", mobKind(n), clip(mobOneLine(label), 60))
}

func mobLine(n mobile.UINode) string {
	var b strings.Builder
	fmt.Fprintf(&b, "[%d] %s", n.Ref, mobKind(n))
	text := clip(mobOneLine(n.Text), 140)
	switch {
	case n.Password:
		if c := len([]rune(n.Text)); c > 0 {
			fmt.Fprintf(&b, " (filled, %d characters)", c)
		} else {
			b.WriteString(" (empty)")
		}
	case n.Editable:
		if text != "" && text != n.Hint {
			fmt.Fprintf(&b, " = %q", text)
		} else {
			b.WriteString(" (empty)")
		}
	case text != "":
		fmt.Fprintf(&b, " %q", text)
	}
	if d := clip(mobOneLine(nz(n.Desc, n.Hint)), 100); d != "" && d != text {
		fmt.Fprintf(&b, " (%s)", d)
	}
	if id := mobResID(n.ResourceID); id != "" {
		b.WriteString(" #" + id)
	}
	if n.Checkable {
		b.WriteString(map[bool]string{true: " on", false: " off"}[n.Checked])
	}
	if n.Focused && n.Editable {
		b.WriteString(" focused")
	}
	if !n.Enabled && (n.Clickable || n.Editable) {
		b.WriteString(" disabled")
	}
	if n.Scrollable {
		b.WriteString(" (scrolls)")
	}
	return b.String()
}

// mobSig identifies an element for "what is new".
func mobSig(n mobile.UINode) string {
	return fmt.Sprintf("%s|%s|%s|%s|%t|%d", n.Class, n.ResourceID, n.Text, n.Desc, n.Checked, map[bool]int{true: len(n.Text)}[n.Password])
}

func mobInside(in, out mobile.UINode) bool {
	return in.X1 >= out.X1 && in.X2 <= out.X2 && in.Y1 >= out.Y1 && in.Y2 <= out.Y2
}

// mobVisible picks what an agent needs to see and numbers it from 1. A tappable
// row without a label is left out when a label inside it stands for it.
func mobVisible(nodes []mobile.UINode, allowed func(string) bool) []mobile.UINode {
	var out []mobile.UINode
	for i, n := range nodes {
		if n.X2 <= n.X1 || n.Y2 <= n.Y1 || (n.Package != "" && !allowed(n.Package)) {
			continue
		}
		label := strings.TrimSpace(n.Text+n.Desc) != "" || (n.Hint != "" && n.Editable)
		use := label || n.Editable || n.Checkable
		if !use && (n.Clickable || n.Scrollable) {
			use = n.ResourceID != "" || n.Clickable
			if n.Clickable && !n.Scrollable {
				for j, m := range nodes {
					if j != i && strings.TrimSpace(m.Text+m.Desc) != "" && mobInside(m, n) && !(m.Clickable && !n.Clickable) {
						use = false
						break
					}
				}
			}
		}
		if !use {
			continue
		}
		n.Ref = len(out) + 1
		out = append(out, n)
	}
	return out
}

// mobFrontPkg works out whose window is in front.
func mobFrontPkg(st mobile.Status, nodes []mobile.UINode) string {
	if p, _, _ := strings.Cut(st.Foreground, "/"); p != "" {
		return strings.TrimSpace(p)
	}
	count := map[string]int{}
	best := ""
	for _, n := range nodes {
		if n.Package == "" || n.Package == "com.android.systemui" {
			continue
		}
		count[n.Package]++
		if best == "" || count[n.Package] > count[best] {
			best = n.Package
		}
	}
	return best
}

// frontAllowed says whether an agent may look at and touch what is in front.
func (c *mobCall) frontAllowed(pkg string) bool {
	if pkg == "" || pkg == c.pkg() {
		return true
	}
	if _, ok := mobSystemPkg(pkg); ok {
		return true
	}
	if mobBrowserPkgs[pkg] {
		c.h.mu.Lock()
		defer c.h.mu.Unlock()
		return time.Now().Before(c.h.webTest)
	}
	return false
}

// inFront returns why the current window may not be touched, "" when it may.
func (c *mobCall) inFront(ctx context.Context, d mobile.Device) (string, error) {
	st := d.Status()
	var nodes []mobile.UINode
	if st.Foreground == "" {
		var err error
		if nodes, err = d.UITree(ctx); err != nil {
			return "", err
		}
	}
	p := mobFrontPkg(st, nodes)
	if c.frontAllowed(p) {
		return "", nil
	}
	return fmt.Sprintf("The app is not in front: %s is, and only the app under test may be touched. Use mobile_app action launch, or mobile_screen action back.", p), nil
}

// tree reads the screen until it stops changing.
func (c *mobCall) tree(ctx context.Context, d mobile.Device) ([]mobile.UINode, string, error) {
	var nodes []mobile.UINode
	last := ""
	for i := 0; i < 4; i++ {
		got, err := d.UITree(ctx)
		if err != nil {
			if i == 0 {
				c.h.pause(ctx, c.h.tm.settle)
				continue
			}
			if nodes == nil {
				return nil, "", fmt.Errorf("the screen cannot be read (%v). Moving pictures and some games have no elements: use action screenshot", err)
			}
			break
		}
		var b strings.Builder
		for _, n := range got {
			b.WriteString(mobSig(n))
			fmt.Fprintf(&b, "@%d,%d;", n.X1, n.Y1)
		}
		nodes = got
		if b.String() == last {
			break
		}
		last = b.String()
		c.h.pause(ctx, c.h.tm.settle/2)
	}
	if nodes == nil && last == "" {
		return nil, "", errors.New("the screen cannot be read. Use action screenshot, or try again")
	}
	return nodes, mobFrontPkg(d.Status(), nodes), nil
}

// see describes the screen. With diff it marks what changed since this caller
// last looked.
func (c *mobCall) see(ctx context.Context, d mobile.Device, diff bool) (string, error) {
	out, _, err := c.look(ctx, d, diff)
	return out, err
}

func (c *mobCall) look(ctx context.Context, d mobile.Device, diff bool) (string, bool, error) {
	nodes, front, err := c.tree(ctx, d)
	if err != nil {
		return "", false, err
	}
	c.h.lease.lostTurn(c.who.key) // it sees the screen as it is now
	se := c.se
	se.mu.Lock()
	defer se.mu.Unlock()
	if !c.frontAllowed(front) {
		se.tree, se.seen = nil, nil
		return fmt.Sprintf("The app is in the background: %s is in front. Use mobile_app action launch to go back to it.", front), true, nil
	}
	sys, isSys := mobSystemPkg(front)
	vis := mobVisible(nodes, func(p string) bool {
		if p == "com.android.systemui" && front != p {
			return false // the status bar
		}
		return p == front || p == c.pkg() || (isSys && c.frontAllowed(p))
	})
	seen := map[string]bool{}
	fresh := 0
	var b strings.Builder
	st := d.Status()
	fmt.Fprintf(&b, "Screen: %s", nz(st.Foreground, front))
	switch {
	case isSys:
		b.WriteString(" (" + sys + " in front of the app)")
	case front != "" && front != c.pkg():
		b.WriteString(" (browser)")
	}
	b.WriteString("\n")
	for _, n := range vis {
		sig := mobSig(n)
		seen[sig] = true
		mark := "  "
		if diff && se.seen != nil && !se.seen[sig] {
			mark = "* "
			fresh++
		}
		if n.Ref <= mobMaxElems {
			b.WriteString(mark + mobLine(n) + "\n")
		}
	}
	if len(vis) == 0 {
		b.WriteString("(no elements: a drawn screen, a loading page or a blocked window. Use action screenshot, or wait)\n")
	}
	if len(vis) > mobMaxElems {
		fmt.Fprintf(&b, "… %d more elements. Swipe up to see further.\n", len(vis)-mobMaxElems)
	}
	changed := true
	if diff && se.seen != nil {
		var gone []string
		for _, n := range se.tree {
			if !seen[mobSig(n)] {
				gone = append(gone, mobName(n))
			}
		}
		changed = fresh > 0 || len(gone) > 0
		if !changed {
			b.WriteString("Nothing on the screen changed.\n")
		} else if len(gone) > 0 && len(gone) < 9 {
			b.WriteString("Gone: " + strings.Join(gone, ", ") + "\n")
		}
	}
	se.tree, se.seen = vis, seen
	return b.String(), changed, nil
}

// find locates an element again. When it is gone the second result is the
// current screen with an explanation.
func (c *mobCall) find(ctx context.Context, d mobile.Device, ref int, text string) (*mobile.UINode, string, error) {
	c.se.mu.Lock()
	known := append([]mobile.UINode(nil), c.se.tree...)
	c.se.mu.Unlock()
	var want *mobile.UINode
	if ref > 0 {
		for i := range known {
			if known[i].Ref == ref {
				want = &known[i]
			}
		}
		if want == nil {
			s, err := c.see(ctx, d, false)
			if err != nil {
				return nil, "", err
			}
			return nil, fmt.Sprintf("There was no element [%d]. Pick a number from the current screen:\n%s", ref, s), nil
		}
	} else if strings.TrimSpace(text) == "" {
		return nil, "", errors.New("say which element: ref is the [n] from the last screen (use action snapshot first)")
	}
	nodes, front, err := c.tree(ctx, d)
	if err != nil {
		return nil, "", err
	}
	if !c.frontAllowed(front) {
		return nil, "", fmt.Errorf("the app is in the background: %s is in front. Use mobile_app action launch", front)
	}
	var best *mobile.UINode
	if want != nil {
		best = mobMatch(nodes, *want)
	} else {
		best = mobByText(nodes, text, c.pkg(), front)
	}
	if best == nil {
		s, err := c.see(ctx, d, false)
		if err != nil {
			return nil, "", err
		}
		what := fmt.Sprintf("%q", text)
		if want != nil {
			what = mobName(*want)
		}
		return nil, fmt.Sprintf("%s is not on the screen any more, so nothing was tapped. The current screen:\n%s", what, s), nil
	}
	return best, "", nil
}

func mobMatch(nodes []mobile.UINode, w mobile.UINode) *mobile.UINode {
	dist := func(n mobile.UINode) float64 {
		return math.Hypot(float64(n.X1+n.X2-w.X1-w.X2)/2, float64(n.Y1+n.Y2-w.Y1-w.Y2)/2)
	}
	pick := func(same func(mobile.UINode) bool) *mobile.UINode {
		var best *mobile.UINode
		for i := range nodes {
			n := &nodes[i]
			if n.X2 > n.X1 && n.Y2 > n.Y1 && n.Class == w.Class && n.Package == w.Package && same(*n) && (best == nil || dist(*n) < dist(*best)) {
				best = n
			}
		}
		return best
	}
	if b := pick(func(n mobile.UINode) bool {
		return n.ResourceID == w.ResourceID && n.Desc == w.Desc && (n.Text == w.Text || w.Editable)
	}); b != nil {
		return b
	}
	if w.ResourceID != "" { // the label changed, the control is the same
		count := 0
		for _, n := range nodes {
			if n.ResourceID == w.ResourceID && n.Class == w.Class {
				count++
			}
		}
		if count == 1 {
			return pick(func(n mobile.UINode) bool { return n.ResourceID == w.ResourceID })
		}
	}
	return nil
}

func mobByText(nodes []mobile.UINode, text, pkg, front string) *mobile.UINode {
	text = strings.ToLower(strings.TrimSpace(text))
	var part *mobile.UINode
	for i := range nodes {
		n := &nodes[i]
		if n.X2 <= n.X1 || (n.Package != "" && n.Package != pkg && n.Package != front) {
			continue
		}
		for _, l := range []string{n.Text, n.Desc, n.Hint} {
			l = strings.ToLower(strings.TrimSpace(l))
			if l == "" {
				continue
			}
			if l == text {
				return n
			}
			if part == nil && strings.Contains(l, text) {
				part = n
			}
		}
	}
	return part
}

func mobSwipeIn(in mobile.Input, n mobile.UINode, st mobile.Status) mobile.Input {
	if st.Width <= 0 || st.Height <= 0 {
		return in
	}
	fx := func(v float64) float64 { return (float64(n.X1) + v*float64(n.X2-n.X1)) / float64(st.Width) }
	fy := func(v float64) float64 { return (float64(n.Y1) + v*float64(n.Y2-n.Y1)) / float64(st.Height) }
	in.X, in.X2, in.Y, in.Y2 = fx(in.X), fx(in.X2), fy(in.Y), fy(in.Y2)
	return in
}

func (c *mobCall) tapNode(ctx context.Context, d mobile.Device, n mobile.UINode) error {
	st := d.Status()
	w, ht := st.Width, st.Height
	if w <= 0 || ht <= 0 {
		return errors.New("the size of the screen is not known yet. Try again")
	}
	return d.Input(ctx, mobile.ActorAgent, mobile.Input{Type: "tap",
		X: float64(n.X1+n.X2) / 2 / float64(w), Y: float64(n.Y1+n.Y2) / 2 / float64(ht)})
}

// acted returns the screen after an action, says what it did to the app, and
// speaks up when the same action keeps changing nothing.
func (c *mobCall) acted(ctx context.Context, d mobile.Device, since time.Time, what, did string) (string, error) {
	c.h.pause(ctx, c.h.tm.settle)
	crash := c.crashNote(ctx, d, since)
	out, changed, err := c.look(ctx, d, true)
	if err != nil {
		out = err.Error()
	}
	c.se.mu.Lock()
	if changed || c.se.lastAct != what {
		c.se.repeats = 0
	}
	c.se.lastAct = what
	if !changed {
		c.se.repeats++
	}
	n := c.se.repeats
	c.se.mu.Unlock()
	if n >= 3 {
		out += fmt.Sprintf("You have now done this %d times and nothing changed. Do something else: another element, a swipe, back, or mobile_ipc to open the screen directly.\n", n)
	}
	if n >= 8 {
		return "", fmt.Errorf("%s changed nothing %d times in a row, so it is refused now. Take another way", what, n)
	}
	c.event("tool", "%s%s", did, strings.ReplaceAll(crash, "\n", " "))
	return did + crash + "\n" + out, nil
}

// after describes the screen following something other than a gesture.
func (c *mobCall) after(ctx context.Context, d mobile.Device, since time.Time) string {
	c.h.pause(ctx, c.h.tm.settle)
	crash := c.crashNote(ctx, d, since)
	out, err := c.see(ctx, d, true)
	if err != nil {
		out = err.Error()
	}
	return strings.TrimPrefix(crash+"\n"+out, "\n")
}

func (c *mobCall) takeShot(ctx context.Context, d mobile.Device) (string, error) {
	front, err := c.inFront(ctx, d)
	if err != nil {
		return "", err
	}
	if front != "" {
		return "", errors.New(front)
	}
	if rec, ok := d.(mobile.Recorder); ok {
		if sec, err := rec.Secure(ctx); err == nil && sec {
			c.event("tool", "The window blocks screenshots (FLAG_SECURE)")
			return "This window blocks screenshots (FLAG_SECURE), as a sensitive screen should. Use the elements from snapshot as evidence.", nil
		}
	}
	u := c.h.shot(ctx, d)
	if u == "" {
		return "", errors.New("the screenshot failed. Try again")
	}
	c.eventShot("tool", u, "", "Took a screenshot")
	return "Screenshot saved: " + u + "\nPut this URL in the finding's evidence.", nil
}

func (c *mobCall) waitFor(ctx context.Context, d mobile.Device, text string, secs int) (string, error) {
	if secs <= 0 {
		secs = 10
	}
	deadline := time.Now().Add(time.Duration(min(secs, 60)) * time.Second)
	for {
		nodes, err := d.UITree(ctx)
		if err == nil {
			if text != "" && mobByText(nodes, text, c.pkg(), mobFrontPkg(d.Status(), nodes)) != nil {
				out, err := c.see(ctx, d, true)
				return fmt.Sprintf("%q is on the screen.\n%s", text, out), err
			}
		}
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		if time.Now().After(deadline) {
			out, err := c.see(ctx, d, true)
			if text == "" {
				return out, err
			}
			return fmt.Sprintf("%q did not appear within %d seconds.\n%s", text, min(secs, 60), out), err
		}
		c.h.pause(ctx, c.h.tm.poll)
	}
}

// ── typing ───────────────────────────────────────────────────────────────────

var mobPayloadRe = regexp.MustCompile(`(?i)(<\s*script|<\s*img[^>]+onerror|<\s*svg|javascript:|\bunion\b.+\bselect\b|\bselect\b.+\bfrom\b|\bdrop\s+table\b|'\s*(or|and)\b|"\s*(or|and)\b.+=|--\s*$|;\s*(ls|cat|id|ping|curl|wget)\b|\$\(|\$\{|\{\{|<%|\.\./\.\.|%27|%00|\bsleep\s*\(|\bwaitfor\b|\$ne\b|\$gt\b)`)

func (c *mobCall) typeText(ctx context.Context, d mobile.Device, since time.Time, ref int, text, account string, submit bool) (string, error) {
	if text == "" {
		return "", errors.New("give text: what to type")
	}
	if ref <= 0 {
		return "", errors.New("give ref: the [n] of the input to type into")
	}
	plain, shown, secret := text, text, false
	if strings.Contains(text, "{{") {
		acc := c.h.account(ctx, c.taskID, c.assess, account)
		plain = strings.NewReplacer("{{username}}", acc.Username, "{{password}}", acc.Password).Replace(text)
		if plain != text {
			if acc.Username == "" && acc.Password == "" {
				return "", errors.New("there is no test account to sign in with. Use mobile_login: it asks the operator to sign in")
			}
			secret = true
		}
	}
	for _, x := range c.secrets {
		if strings.Contains(text, x.value) {
			return "", errors.New("do not type the test account's password yourself: type {{password}}")
		}
	}
	if !secret && mobPayloadRe.MatchString(text) {
		if hosts := c.unconfirmedBackend(); len(hosts) > 0 {
			return "", fmt.Errorf("this looks like an attack payload, and the app may send it to %s, which the operator did not confirm. "+
				"Test the app itself instead (mobile_ipc, mobile_attack, mobile_storage), or type ordinary text here", strings.Join(hosts, ", "))
		}
	}
	n, msg, err := c.find(ctx, d, ref, "")
	if err != nil {
		return "", err
	}
	if n == nil {
		return msg, nil
	}
	if !n.Editable && !strings.Contains(n.Class, "EditText") {
		return "", fmt.Errorf("%s is not an input. Pick one of the inputs on the screen", mobName(*n))
	}
	if secret && n.Package != "" && n.Package != c.pkg() {
		return "", errors.New("the test account may only be typed into the app itself. Use mobile_login so the operator signs in here")
	}
	if strings.Contains(text, "{{password}}") && !n.Password {
		return "", errors.New("{{password}} may only go into a password field, so it does not show on the screen. Pick the password field")
	}
	if err := c.tapNode(ctx, d, *n); err != nil {
		return "", err
	}
	c.h.pause(ctx, c.h.tm.settle/2)
	if l := len([]rune(n.Text)); l > 0 && n.Text != n.Hint {
		keys := "input keyevent 123" + strings.Repeat(" 67", min(l+2, 200))
		if _, err := d.Shell(ctx, keys); err != nil {
			return "", err
		}
	}
	if err := d.Input(ctx, mobile.ActorAgent, mobile.Input{Type: "text", Text: plain}); err != nil {
		return "", err
	}
	if submit {
		c.h.pause(ctx, c.h.tm.settle/2)
		if err := d.Input(ctx, mobile.ActorAgent, mobile.Input{Type: "key", Key: "enter"}); err != nil {
			return "", err
		}
	}
	did := fmt.Sprintf("Typed %d characters into %s.", len([]rune(plain)), mobName(*n))
	if secret {
		did = fmt.Sprintf("Typed %s into %s.", shown, mobName(*n))
	}
	return c.acted(ctx, d, since, "type "+mobName(*n), did)
}

// unconfirmedBackend lists the app's backend hosts when none of them is in
// scope: then what is typed into the app must stay ordinary.
func (c *mobCall) unconfirmedBackend() []string {
	if c.report == nil || len(c.report.Hosts) == 0 {
		return nil
	}
	if c.assess != nil && len(c.assess.Config.Hosts) > 0 {
		return nil
	}
	hosts := c.report.Hosts
	if len(hosts) > 4 {
		hosts = append(append([]string(nil), hosts[:4]...), "…")
	}
	return hosts
}

// account returns the test account to sign in with; its zero value when none.
func (h *mobHub) account(ctx context.Context, taskID int64, a *db.MobileAssessment, which string) db.TaskAccount {
	if taskID == 0 && a != nil {
		taskID = a.TaskID
	}
	if taskID == 0 || h.pg() == nil {
		return db.TaskAccount{}
	}
	accs, err := h.pg().ListTaskAccounts(ctx, taskID)
	if err != nil {
		return db.TaskAccount{}
	}
	label := "account-" + nz(which, "a")
	for _, x := range accs {
		if strings.EqualFold(x.Label, label) {
			return *x
		}
	}
	return db.TaskAccount{}
}

// ── state changes ────────────────────────────────────────────────────────────

// stateTest puts the app through one change of state that hides bugs: locks
// that are not asked again, screens restored without a session, thumbnails.
func (c *mobCall) stateTest(ctx context.Context, d mobile.Device, test string) (string, error) {
	h := c.h
	since := time.Now()
	key := func(k string) error {
		return d.Input(ctx, mobile.ActorAgent, mobile.Input{Type: "key", Key: k})
	}
	secure := func() string {
		rec, ok := d.(mobile.Recorder)
		if !ok {
			return ""
		}
		s, err := rec.Secure(ctx)
		if err != nil {
			return ""
		}
		if s {
			return "This window blocks screenshots (FLAG_SECURE).\n"
		}
		return "This window allows screenshots: whatever it shows can be captured and appears in the recents list.\n"
	}
	switch test {
	case "background":
		if err := key("home"); err != nil {
			return "", err
		}
		h.pause(ctx, 2*h.tm.settle)
		if err := d.Launch(ctx, c.pkg()); err != nil {
			return "", err
		}
		return "Went to the home screen and back. If the app has a lock, it should ask again now.\n" + c.after(ctx, d, since), nil
	case "rotate":
		if err := d.Input(ctx, mobile.ActorAgent, mobile.Input{Type: "rotate"}); err != nil {
			return "", err
		}
		out := "Turned the screen.\n" + c.after(ctx, d, since)
		if err := d.Input(ctx, mobile.ActorAgent, mobile.Input{Type: "rotate"}); err != nil {
			return "", err
		}
		return out + "Turned it back.\n" + c.after(ctx, d, since), nil
	case "process_death":
		if err := key("home"); err != nil {
			return "", err
		}
		h.pause(ctx, 2*h.tm.settle)
		if _, err := d.Shell(ctx, "am kill "+mobQuote(c.pkg())); err != nil {
			return "", err
		}
		h.pause(ctx, h.tm.settle)
		if err := d.Launch(ctx, c.pkg()); err != nil {
			return "", err
		}
		return "The system killed the app in the background and it was opened again. Check whether a lock or sign-in it needs is still asked for, and whether it restored a screen it should not.\n" + c.after(ctx, d, since), nil
	case "secure":
		return nz(secure(), "This device cannot tell whether the window blocks screenshots."), nil
	case "recents":
		note := secure()
		if err := key("recents"); err != nil {
			return "", err
		}
		h.pause(ctx, 2*h.tm.settle)
		u := h.shot(ctx, d)
		if err := d.Launch(ctx, c.pkg()); err != nil {
			return "", err
		}
		c.eventShot("tool", u, "", "Took a picture of the recents list")
		return note + "The recents list was captured: " + nz(u, "no picture") + "\nLook whether the thumbnail shows private data.\n" + c.after(ctx, d, since), nil
	}
	return "", errors.New("test must be background, rotate, process_death, recents or secure")
}
