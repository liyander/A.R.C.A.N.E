package device

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/liyander/A.R.C.A.N.E/mobile"
)

var keyCodes = map[string]int{
	"back": 4, "home": 3, "recents": 187, "enter": 66, "backspace": 67, "tab": 61, "del": 112, "power": 26,
	"volume_up": 24, "volume_down": 25, "menu": 82,
}

const (
	maxGesture = 10 * time.Second
	maxTyped   = 10000 // characters in one event
	tapHold    = 40 * time.Millisecond
	moveGap    = 8 * time.Millisecond
)

// Input applies one event. Events run one at a time in the order they arrive.
// Agent input is refused while the operator has control, also in the middle of
// a gesture. Typed text is never logged.
func (m *Manager) Input(ctx context.Context, who mobile.Actor, ev mobile.Input) error {
	in, err := m.ready()
	if err != nil {
		return err
	}
	if err := validInput(ev); err != nil {
		return err
	}
	if err := m.ctl.check(who); err != nil {
		return err
	}
	m.inMu.Lock()
	defer m.inMu.Unlock()
	if err := m.ctl.check(who); err != nil { // changed while waiting its turn
		return err
	}
	if who != mobile.ActorOperator {
		m.keepWarm()
	}
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	switch ev.Type {
	case "down", "move":
		return m.finger(ctx, in, ev.X, ev.Y, true)
	case "up":
		return m.finger(ctx, in, ev.X, ev.Y, false)
	case "tap":
		ev.X2, ev.Y2 = ev.X, ev.Y
		return m.gesture(ctx, in, who, ev, max(time.Duration(ev.MS)*time.Millisecond, tapHold))
	case "swipe":
		d := time.Duration(ev.MS) * time.Millisecond
		if d <= 0 {
			d = 300 * time.Millisecond
		}
		return m.gesture(ctx, in, who, ev, d)
	case "text":
		return m.typeText(ctx, in, ev.Text)
	case "key":
		if _, err := in.helper.call(ctx, in, "key "+strconv.Itoa(keyCodes[ev.Key]), 15*time.Second); err != nil {
			_, err = in.shell(ctx, "input keyevent "+strconv.Itoa(keyCodes[ev.Key]))
			return err
		}
		return nil
	case "rotate":
		return m.turn(ctx, in)
	}
	return errors.New("unknown input")
}

func validInput(ev mobile.Input) error {
	frac := func(v ...float64) error {
		for _, f := range v {
			if math.IsNaN(f) || f < 0 || f > 1 {
				return errors.New("x and y are fractions of the screen, from 0 to 1")
			}
		}
		return nil
	}
	if ev.MS < 0 || time.Duration(ev.MS)*time.Millisecond > maxGesture {
		return fmt.Errorf("a gesture may take at most %d ms", maxGesture.Milliseconds())
	}
	switch ev.Type {
	case "down", "move", "up", "tap":
		return frac(ev.X, ev.Y)
	case "swipe":
		return frac(ev.X, ev.Y, ev.X2, ev.Y2)
	case "text":
		if !utf8.ValidString(ev.Text) || strings.ContainsRune(ev.Text, 0) {
			return errors.New("the text is not valid UTF-8")
		}
		if utf8.RuneCountInString(ev.Text) > maxTyped {
			return fmt.Errorf("at most %d characters can be typed at once", maxTyped)
		}
		return nil
	case "key":
		if _, ok := keyCodes[ev.Key]; !ok {
			return fmt.Errorf("unknown key %q", clip(ev.Key, 30))
		}
		return nil
	case "rotate":
		return nil
	}
	return fmt.Errorf("unknown input type %q", clip(ev.Type, 30))
}

// panel turns fractions of the upright view into panel pixels.
func (g guestInfo) panel(x, y float64) (int, int) {
	w, h := float64(g.w-1), float64(g.h-1)
	switch g.rotation & 3 {
	case 1:
		x, y = 1-y, x
	case 2:
		x, y = 1-x, 1-y
	case 3:
		x, y = y, 1-x
	}
	return int(math.Round(x * w)), int(math.Round(y * h))
}

func (m *Manager) finger(ctx context.Context, in *instance, x, y float64, down bool) error {
	m.mu.Lock()
	g := m.info
	m.mu.Unlock()
	px, py := g.panel(x, y)
	return in.touch(ctx, px, py, down)
}

// gesture moves one finger from start to end in d. A tap stays in place.
func (m *Manager) gesture(ctx context.Context, in *instance, who mobile.Actor, ev mobile.Input, d time.Duration) error {
	if err := m.finger(ctx, in, ev.X, ev.Y, true); err != nil {
		// No control channel: let Android make the gesture.
		m.mu.Lock()
		w, h := m.info.size()
		m.mu.Unlock()
		_, err := in.shell(ctx, fmt.Sprintf("input swipe %d %d %d %d %d", int(ev.X*float64(w-1)), int(ev.Y*float64(h-1)),
			int(ev.X2*float64(w-1)), int(ev.Y2*float64(h-1)), d.Milliseconds()))
		return err
	}
	x, y := ev.X, ev.Y
	lift := func() error { // also when ctx ended: a finger must never stay down
		c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		return m.finger(c, in, x, y, false)
	}
	moving := ev.X != ev.X2 || ev.Y != ev.Y2
	for start := time.Now(); ; {
		p := min(float64(time.Since(start))/float64(d), 1)
		if moving {
			x, y = ev.X+(ev.X2-ev.X)*p, ev.Y+(ev.Y2-ev.Y)*p
			if err := m.finger(ctx, in, x, y, true); err != nil {
				_ = lift()
				return err
			}
		}
		if p >= 1 {
			return lift()
		}
		if err := m.ctl.check(who); err != nil {
			_ = lift()
			return err
		}
		if !sleep(ctx, min(moveGap, d)) {
			_ = lift()
			return ctx.Err()
		}
	}
}

func (m *Manager) typeText(ctx context.Context, in *instance, s string) error {
	if s == "" {
		return nil
	}
	err := in.helper.typeText(ctx, in, s)
	if errors.Is(err, errHelperStart) { // nothing was typed yet
		return in.keyText(ctx, s)
	}
	return err
}

// turn switches between upright and sideways. An app that allows only one
// orientation keeps it.
func (m *Manager) turn(ctx context.Context, in *instance) error {
	next := 1
	if m.rotation() != 0 {
		next = 0
	}
	if _, err := in.shell(ctx, fmt.Sprintf("settings put system accelerometer_rotation 0; settings put system user_rotation %d", next)); err != nil {
		return err
	}
	for i := 0; i < 8; i++ { // show the turned view without waiting for the next poll
		if !sleep(ctx, 80*time.Millisecond) {
			return ctx.Err()
		}
		if m.look(ctx, in) == nil && m.rotation() == next {
			return nil
		}
	}
	return nil
}

// ---- what is on the screen ----

type rawNode struct {
	Class  string `json:"c"`
	Text   string `json:"t"`
	Desc   string `json:"d"`
	ID     string `json:"i"`
	Pkg    string `json:"p"`
	Hint   string `json:"h"`
	Flags  string `json:"f"`
	Bounds [4]int `json:"b"`
}

// UITree lists the elements an agent can read or use, top window first.
func (m *Manager) UITree(ctx context.Context) ([]mobile.UINode, error) {
	in, err := m.ready()
	if err != nil {
		return nil, err
	}
	m.keepWarm()
	out, err := in.helper.call(ctx, in, "tree", 15*time.Second)
	if err == nil {
		return parseTree(out)
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	// The stock tool needs the screen to come to rest, but it is better than nothing.
	in.helper.stop()
	xmlOut, xerr := in.shell(ctx, "f="+devDir+"/ui.xml; rm -f $f; uiautomator dump $f >/dev/null 2>&1; cat $f && rm -f $f")
	if xerr != nil {
		return nil, fmt.Errorf("the screen's elements could not be read: %w", err)
	}
	return parseUIXML(xmlOut)
}

func parseTree(s string) ([]mobile.UINode, error) {
	var out []mobile.UINode
	for _, line := range strings.Split(s, "\n") {
		if line == "" {
			continue
		}
		var r rawNode
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return nil, errHelperGarbled
		}
		has := func(c string) bool { return strings.Contains(r.Flags, c) }
		out = keepNode(out, mobile.UINode{Class: r.Class, Text: r.Text, Desc: r.Desc, ResourceID: r.ID, Package: r.Pkg, Hint: r.Hint,
			Clickable: has("c"), Editable: has("e"), Scrollable: has("s"), Checkable: has("k"), Checked: has("K"), Password: has("p"),
			Enabled: has("n"), Focused: has("f"), X1: r.Bounds[0], Y1: r.Bounds[1], X2: r.Bounds[2], Y2: r.Bounds[3]})
	}
	return out, nil
}

// keepNode drops pure layout and anything too thin to see, and numbers the rest.
func keepNode(list []mobile.UINode, n mobile.UINode) []mobile.UINode {
	if n.X2-n.X1 < 2 || n.Y2-n.Y1 < 2 {
		return list
	}
	if n.Password {
		n.Text = strings.Repeat("•", utf8.RuneCountInString(n.Text))
	}
	if n.Text == "" && n.Desc == "" && n.Hint == "" && !n.Clickable && !n.Editable && !n.Scrollable && !n.Checkable {
		return list
	}
	n.Ref = len(list) + 1
	return append(list, n)
}

func parseUIXML(s string) ([]mobile.UINode, error) {
	d := xml.NewDecoder(strings.NewReader(s))
	var out []mobile.UINode
	seen := false
	for {
		t, err := d.Token()
		if err != nil {
			if seen {
				return out, nil
			}
			return nil, errors.New("the device returned no readable description of the screen")
		}
		el, ok := t.(xml.StartElement)
		if !ok {
			continue
		}
		seen = true
		if el.Name.Local != "node" {
			continue
		}
		a := map[string]string{}
		for _, at := range el.Attr {
			a[at.Name.Local] = at.Value
		}
		n := mobile.UINode{Class: a["class"], Text: a["text"], Desc: a["content-desc"], ResourceID: a["resource-id"], Package: a["package"],
			Clickable: a["clickable"] == "true" || a["long-clickable"] == "true", Scrollable: a["scrollable"] == "true",
			Checkable: a["checkable"] == "true", Checked: a["checked"] == "true", Password: a["password"] == "true",
			Enabled: a["enabled"] == "true", Focused: a["focused"] == "true"}
		n.Editable = strings.HasSuffix(n.Class, "EditText")
		_, _ = fmt.Sscanf(a["bounds"], "[%d,%d][%d,%d]", &n.X1, &n.Y1, &n.X2, &n.Y2)
		out = keepNode(out, n)
	}
}
