package attacker

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/liyander/A.R.C.A.N.E/mobile"
)

const (
	defaultTargetSDK = 35
	minSDK           = 24 // the oldest Android that reads APK Signature Scheme v2
	maxTargetSDK     = 36
	maxSteps         = 50
	maxWaitMS        = 5 * 60 * 1000
	maxString        = 8000
	maxFileRead      = 16 << 20
)

// scenario is assets/scenario.json, what the app on the device reads.
type scenario struct {
	Run             string                `json:"run"`
	Name            string                `json:"name"`
	Packages        []string              `json:"packages"` // all the app may touch, besides itself
	Permissions     []string              `json:"permissions"`
	ReceiverFilters []mobile.IntentFilter `json:"receiver_filters,omitempty"`
	Steps           []step                `json:"steps"`

	target          int
	activityFilters []mobile.IntentFilter
	taskAffinity    string
}

type step struct {
	Kind       string         `json:"kind,omitempty"`
	Package    string         `json:"package,omitempty"`
	Class      string         `json:"class,omitempty"`
	Action     string         `json:"action,omitempty"`
	Data       string         `json:"data,omitempty"`
	MimeType   string         `json:"mime_type,omitempty"`
	Flags      uint32         `json:"flags,omitempty"`
	Categories []string       `json:"categories,omitempty"`
	Extras     []extra        `json:"extras,omitempty"`
	Args       map[string]any `json:"args,omitempty"`    // strings; projection and selection_args are lists
	Wait       int            `json:"wait,omitempty"`    // ms the step itself waits: for a result, a window, an intent
	Timeout    int            `json:"timeout,omitempty"` // ms after which the step is given up

	flagNames []string
}

type extra struct {
	Name   string   `json:"name"`
	Type   string   `json:"type"`
	Value  string   `json:"value"`
	Values []string `json:"values,omitempty"`
	Inner  *step    `json:"inner,omitempty"`
}

// kindInfo says what a step kind needs and which arguments it takes.
type kindInfo struct {
	pkg   bool // acts on one package
	front bool // Android allows it only from the foreground, so the app may have to come back first
	wait  int  // default wait in ms
	args  string
}

var kinds = map[string]kindInfo{
	"start_activity":            {true, true, 1500, "categories clip front"},
	"start_activity_for_result": {true, true, 15000, "categories clip front open max preview"},
	"start_service":             {true, true, 0, "categories clip front foreground"},
	"bind_service":              {true, false, 10000, "categories what arg1 arg2 code"},
	"send_broadcast":            {true, false, 10000, "categories clip ordered"},
	"provider_query":            {true, false, 0, "projection selection selection_args sort max"},
	"provider_insert":           {true, false, 0, ""},
	"provider_call":             {true, false, 0, "method arg"},
	"provider_open_file":        {true, false, 0, "mode text max preview"},
	"media_store_query":         {true, false, 0, "collection projection selection selection_args sort max owner open"},
	"read_file":                 {false, false, 0, "path max preview"},
	"open_url":                  {false, true, 1500, "front"},
	"overlay":                   {false, false, 10000, "text x y width height alpha color through keep"},
	"wait_intent":               {false, false, 30000, "open max preview"},
	"sleep":                     {false, false, 1000, ""},
}

// intentFlags are the flags of android.content.Intent that matter to another app, without the FLAG_ prefix.
var intentFlags = map[string]uint32{
	"ACTIVITY_NEW_TASK": 0x10000000, "ACTIVITY_CLEAR_TASK": 0x8000, "ACTIVITY_CLEAR_TOP": 0x4000000,
	"ACTIVITY_SINGLE_TOP": 0x20000000, "ACTIVITY_MULTIPLE_TASK": 0x8000000, "ACTIVITY_NEW_DOCUMENT": 0x80000,
	"ACTIVITY_REORDER_TO_FRONT": 0x20000, "ACTIVITY_FORWARD_RESULT": 0x2000000, "ACTIVITY_NO_HISTORY": 0x40000000,
	"ACTIVITY_NO_ANIMATION": 0x10000, "ACTIVITY_NO_USER_ACTION": 0x40000, "ACTIVITY_PREVIOUS_IS_TOP": 0x1000000,
	"ACTIVITY_RESET_TASK_IF_NEEDED": 0x200000, "ACTIVITY_TASK_ON_HOME": 0x4000, "ACTIVITY_LAUNCH_ADJACENT": 0x1000,
	"GRANT_READ_URI_PERMISSION": 0x1, "GRANT_WRITE_URI_PERMISSION": 0x2,
	"GRANT_PERSISTABLE_URI_PERMISSION": 0x40, "GRANT_PREFIX_URI_PERMISSION": 0x80,
	"INCLUDE_STOPPED_PACKAGES": 0x20, "EXCLUDE_STOPPED_PACKAGES": 0x10,
	"RECEIVER_FOREGROUND": 0x10000000, "RECEIVER_REGISTERED_ONLY": 0x40000000,
}

// refusedPermissions would let the test app outlive its run or install other software.
var refusedPermissions = []string{
	"android.permission.RECEIVE_BOOT_COMPLETED", "android.permission.REQUEST_INSTALL_PACKAGES", "android.permission.INSTALL_PACKAGES",
	"android.permission.REQUEST_DELETE_PACKAGES", "android.permission.DELETE_PACKAGES", "android.permission.REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
}

var refusedActions = []string{
	"android.intent.action.BOOT_COMPLETED", "android.intent.action.LOCKED_BOOT_COMPLETED",
	"android.intent.action.QUICKBOOT_POWERON", "android.intent.action.REBOOT", "android.intent.action.MY_PACKAGE_REPLACED",
}

// ownClasses are the parts of the test app a step or a redirected intent may name.
var ownClasses = []string{".CatchActivity", ".HijackActivity", ".MainActivity", ".CatchReceiver"}

var (
	packageRE    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)
	permissionRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z0-9_]+)+$`)
	classRE      = regexp.MustCompile(`^\.?[A-Za-z_$][\p{L}\p{N}_$]*(\.[\p{L}_$][\p{L}\p{N}_$]*)*$`)
	schemeRE     = regexp.MustCompile(`^[a-z][a-z0-9+.-]*$`)
	mimeRE       = regexp.MustCompile(`^[A-Za-z0-9!#$&^_.+*-]+/[A-Za-z0-9!#$&^_.+*-]+$`)
	columnRE     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.]*$`)
	colorRE      = regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`)
	appPathRE    = regexp.MustCompile(`^/(?:data/data|data/user/\d+|data/user_de/\d+|(?:sdcard|storage/self/primary|storage/emulated/\d+|mnt/sdcard)/Android/(?:data|obb|media))/([^/]+)`)
)

// Reach lists what a scenario touches, for a scope check before it runs: the packages it
// names and the web addresses it opens in the device's browser or passes to an app.
func Reach(spec mobile.AttackSpec) (packages, urls []string, err error) {
	sc, err := parse(spec)
	if err != nil {
		return nil, nil, err
	}
	var walk func(s *step)
	walk = func(s *step) {
		if u, err := url.Parse(s.Data); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
			urls = append(urls, s.Data)
		}
		for _, e := range s.Extras {
			if e.Inner != nil {
				walk(e.Inner)
			}
		}
	}
	for i := range sc.Steps {
		walk(&sc.Steps[i])
	}
	return sc.Packages, urls, nil
}

// parse checks a spec and fills in its defaults. Mistakes are reported here, by step, and not on the device.
func parse(spec mobile.AttackSpec) (*scenario, error) {
	sc := &scenario{Name: strings.TrimSpace(spec.Name), target: spec.TargetSDK, taskAffinity: spec.TaskAffinity, Permissions: []string{}, Packages: []string{}}
	if sc.Name == "" {
		sc.Name = "unnamed"
	}
	if len(sc.Name) > 200 {
		return nil, fmt.Errorf("the scenario name is longer than 200 characters")
	}
	if sc.target == 0 {
		sc.target = defaultTargetSDK
	}
	if sc.target < minSDK || sc.target > maxTargetSDK {
		return nil, fmt.Errorf("target_sdk %d is outside %d to %d", sc.target, minSDK, maxTargetSDK)
	}
	for _, p := range spec.Permissions {
		if !strings.Contains(p, ".") {
			p = "android.permission." + p
		}
		if !permissionRE.MatchString(p) {
			return nil, fmt.Errorf("%q is not a permission name", p)
		}
		if slices.Contains(refusedPermissions, p) {
			return nil, fmt.Errorf("the test app does not take %s: it must not persist or install anything", p)
		}
		if !slices.Contains(sc.Permissions, p) {
			sc.Permissions = append(sc.Permissions, p)
		}
	}
	for _, p := range spec.Queries {
		if err := sc.name(p); err != nil {
			return nil, err
		}
	}
	only := ""
	if len(sc.Packages) == 1 {
		only = sc.Packages[0]
	}
	if sc.taskAffinity != "" && !packageRE.MatchString(sc.taskAffinity) {
		return nil, fmt.Errorf("task_affinity %q is not a valid name", sc.taskAffinity)
	}
	var err error
	if sc.activityFilters, err = filters(spec.ActivityFilters, true); err != nil {
		return nil, fmt.Errorf("activity_filters: %w", err)
	}
	if sc.ReceiverFilters, err = filters(spec.ReceiverFilters, false); err != nil {
		return nil, fmt.Errorf("receiver_filters: %w", err)
	}
	if len(spec.Steps) == 0 || len(spec.Steps) > maxSteps {
		return nil, fmt.Errorf("a scenario needs 1 to %d steps", maxSteps)
	}
	hijacks := false
	for i, in := range spec.Steps {
		s, err := sc.step(in, only)
		if err != nil {
			return nil, fmt.Errorf("step %d (%s): %w", i, in.Kind, err)
		}
		hijacks = hijacks || s.Package == mobile.AttackerPackage && s.Class == mobile.AttackerPackage+".HijackActivity"
		sc.Steps = append(sc.Steps, *s)
	}
	if sc.taskAffinity != "" && !hijacks {
		return nil, fmt.Errorf("task_affinity needs a start_activity step for package %s, class .HijackActivity, with the flag NEW_TASK: that window carries the affinity", mobile.AttackerPackage)
	}
	return sc, nil
}

// name adds a package to the ones the scenario may touch.
func (sc *scenario) name(p string) error {
	if !packageRE.MatchString(p) {
		return fmt.Errorf("%q is not a package name", p)
	}
	if p != mobile.AttackerPackage && !slices.Contains(sc.Packages, p) {
		sc.Packages = append(sc.Packages, p)
	}
	return nil
}

func (sc *scenario) step(in mobile.AttackStep, only string) (*step, error) {
	info, ok := kinds[in.Kind]
	if !ok {
		return nil, fmt.Errorf("unknown step kind; use one of %s", strings.Join(slices.Sorted(maps.Keys(kinds)), ", "))
	}
	if in.MS < 0 || in.MS > maxWaitMS {
		return nil, fmt.Errorf("ms must be 0 to %d", maxWaitMS)
	}
	if info.pkg && in.Package == "" {
		in.Package = only
	}
	if info.pkg && in.Package == "" {
		return nil, fmt.Errorf("name the package it acts on")
	}
	s, err := sc.intent(in, only, 0)
	if err != nil {
		return nil, err
	}
	s.Kind = in.Kind
	if s.Args, err = args(in); err != nil {
		return nil, err
	}
	s.Wait = info.wait
	if in.MS > 0 && info.wait > 0 {
		s.Wait = in.MS
	}
	s.Timeout = max(s.Wait+8000, 15000, in.MS)

	scheme, _, _ := strings.Cut(in.Data, ":")
	switch in.Kind {
	case "provider_query", "provider_insert", "provider_call", "provider_open_file":
		if !strings.HasPrefix(in.Data, "content://") || len(in.Data) == len("content://") {
			return nil, fmt.Errorf("data must be a content:// address")
		}
	case "open_url":
		if u, err := url.Parse(in.Data); err != nil || scheme != "http" && scheme != "https" || u.Host == "" {
			return nil, fmt.Errorf("data must be an http or https address")
		}
	case "start_activity", "start_activity_for_result", "send_broadcast", "start_service", "bind_service":
		if s.Class == "" && s.Action == "" && s.Data == "" {
			return nil, fmt.Errorf("give a class, an action or data")
		}
		if strings.HasSuffix(in.Kind, "service") && s.Class == "" && s.Action == "" {
			return nil, fmt.Errorf("a service needs a class or an action")
		}
	case "read_file":
		p, _ := s.Args["path"].(string)
		if !strings.HasPrefix(p, "/") {
			return nil, fmt.Errorf("args.path must be an absolute path")
		}
		if m := appPathRE.FindStringSubmatch(p); m != nil && m[1] != mobile.AttackerPackage && !slices.Contains(sc.Packages, m[1]) {
			return nil, fmt.Errorf("the path belongs to %s, which the scenario does not name in queries", m[1])
		}
	}
	switch {
	case in.Kind == "provider_call" && s.Args["method"] == nil:
		return nil, fmt.Errorf("args.method is missing")
	case in.Kind == "provider_insert" && len(s.Extras) == 0:
		return nil, fmt.Errorf("the extras are the columns of the new row; there are none")
	case in.Kind == "provider_open_file" && s.Args["mode"] != nil && s.Args["mode"] != "r" && s.Args["text"] == nil:
		return nil, fmt.Errorf("writing needs args.text")
	case in.Kind == "bind_service" && s.Args["code"] != nil && s.Args["what"] != nil:
		return nil, fmt.Errorf("use args.what (Messenger) or args.code (AIDL), not both")
	}
	return s, nil
}

// intent converts the intent fields of a step, or of an intent nested in an extra.
func (sc *scenario) intent(in mobile.AttackStep, only string, depth int) (*step, error) {
	s := &step{Package: in.Package, Class: in.Class, Action: in.Action, Data: in.Data, MimeType: in.MimeType}
	for _, v := range []string{in.Action, in.Data, in.MimeType, in.Class} {
		if len(v) > maxString {
			return nil, fmt.Errorf("a value is longer than %d characters", maxString)
		}
	}
	if s.Package != "" {
		if err := sc.name(s.Package); err != nil {
			return nil, err
		}
	}
	if s.Class != "" {
		if s.Package == "" {
			return nil, fmt.Errorf("class %s needs its package", s.Class)
		}
		if !classRE.MatchString(s.Class) {
			return nil, fmt.Errorf("%q is not a class name", s.Class)
		}
	}
	if s.Package == mobile.AttackerPackage {
		if s.Class == "" && depth == 0 && sc.taskAffinity != "" {
			s.Class = ".HijackActivity"
		} else if s.Class == "" {
			s.Class = ".CatchActivity"
		}
		short := strings.TrimPrefix(s.Class, mobile.AttackerPackage)
		if !slices.Contains(ownClasses, short) || short == ".HijackActivity" && sc.taskAffinity == "" {
			return nil, fmt.Errorf("the test app has no class %s; it has .CatchActivity and .CatchReceiver, and .HijackActivity when task_affinity is set", s.Class)
		}
	}
	if strings.HasPrefix(s.Class, ".") {
		s.Class = s.Package + s.Class
	}
	if s.MimeType != "" && !mimeRE.MatchString(s.MimeType) {
		return nil, fmt.Errorf("%q is not a MIME type", s.MimeType)
	}
	for _, f := range in.Flags {
		n := strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(f)), "FLAG_")
		v, ok := intentFlags[n]
		if !ok {
			n = "ACTIVITY_" + n
			v, ok = intentFlags[n]
		}
		if !ok {
			return nil, fmt.Errorf("unknown flag %s; use one of %s", f, strings.Join(slices.Sorted(maps.Keys(intentFlags)), ", "))
		}
		s.Flags |= v
		s.flagNames = append(s.flagNames, "FLAG_"+n)
	}
	if c := in.Args["categories"]; c != "" {
		for _, c := range strings.Split(c, ",") {
			if c = strings.TrimSpace(c); !strings.Contains(c, ".") {
				c = "android.intent.category." + c
			}
			s.Categories = append(s.Categories, c)
		}
	}
	if depth > 0 {
		if s.Package == "" {
			return nil, fmt.Errorf("a nested intent needs a package: %s to come back to the test app, or the package it should reach", mobile.AttackerPackage)
		}
		if c := in.Args["clip"]; c != "" {
			s.Args = map[string]any{"clip": c}
		}
		for k := range in.Args {
			if k != "categories" && k != "clip" {
				return nil, fmt.Errorf("a nested intent does not take args.%s", k)
			}
		}
	}
	for _, e := range in.Extras {
		x := extra{Name: e.Name, Type: e.Type, Value: e.Value}
		if x.Type == "" {
			x.Type = "string"
		}
		var err error
		switch x.Type {
		case "string", "uri":
		case "int", "long":
			var n int64
			n, err = strconv.ParseInt(e.Value, 10, map[string]int{"int": 32, "long": 64}[x.Type])
			x.Value = strconv.FormatInt(n, 10) // 010 is 10 here, but 8 in Java source
		case "bool":
			if e.Value != "true" && e.Value != "false" {
				err = fmt.Errorf("%q is not true or false", e.Value)
			}
		case "string_array":
			x.Values, err = list(e.Value, ",")
			x.Value = ""
		case "intent":
			if e.Inner == nil {
				err = fmt.Errorf("inner is missing")
				break
			}
			if depth >= 3 {
				err = fmt.Errorf("intents are nested more than 3 deep")
				break
			}
			inner := *e.Inner
			if inner.Package == "" {
				inner.Package = only
			}
			x.Inner, err = sc.intent(inner, only, depth+1)
		default:
			err = fmt.Errorf("unknown type; use string, int, long, bool, uri, string_array or intent")
		}
		if err == nil && x.Name == "" {
			err = fmt.Errorf("it has no name")
		}
		if err == nil && len(e.Value) > maxString {
			err = fmt.Errorf("the value is longer than %d characters", maxString)
		}
		if err != nil {
			return nil, fmt.Errorf("extra %s (%s): %w", e.Name, e.Type, err)
		}
		s.Extras = append(s.Extras, x)
	}
	return s, nil
}

// args checks the arguments of a step, so a misspelled one is an error instead of being ignored.
func args(in mobile.AttackStep) (map[string]any, error) {
	known := strings.Fields(kinds[in.Kind].args)
	var out map[string]any
	set := func(k string, v any) {
		if out == nil {
			out = map[string]any{}
		}
		out[k] = v
	}
	for _, k := range slices.Sorted(maps.Keys(in.Args)) {
		v := in.Args[k]
		if !slices.Contains(known, k) {
			if len(known) == 0 {
				return nil, fmt.Errorf("it takes no arguments, but got args.%s", k)
			}
			return nil, fmt.Errorf("unknown args.%s; it takes %s", k, strings.Join(known, ", "))
		}
		if len(v) > 64<<10 {
			return nil, fmt.Errorf("args.%s is longer than 64 KB", k)
		}
		bad := func(want string) error { return fmt.Errorf("args.%s must be %s, not %q", k, want, v) }
		number := func(lo, hi int) error {
			n, err := strconv.Atoi(v)
			if err != nil || n < lo || n > hi {
				return bad(fmt.Sprintf("a number from %d to %d", lo, hi))
			}
			v = strconv.Itoa(n)
			return nil
		}
		var err error
		switch k {
		case "categories":
			continue
		case "projection":
			var l []string
			if l, err = columns(v); err == nil {
				set(k, l)
			}
			if err != nil {
				return nil, fmt.Errorf("args.%s: %w", k, err)
			}
			continue
		case "selection_args":
			l, err := list(v, "\n")
			if err != nil {
				return nil, fmt.Errorf("args.%s: %w", k, err)
			}
			set(k, l)
			continue
		case "front", "open", "foreground", "ordered", "through", "keep":
			if v != "true" && v != "false" {
				err = bad("true or false")
			}
		case "max":
			if strings.HasSuffix(in.Kind, "_query") {
				err = number(1, 1000)
			} else {
				err = number(1, maxFileRead)
			}
		case "preview":
			err = number(0, 8000)
		case "code":
			err = number(1, 0xffffff)
		case "what", "arg1", "arg2":
			err = number(-1<<31, 1<<31-1)
		case "x", "y", "width", "height", "alpha":
			if f, e := strconv.ParseFloat(v, 64); e != nil || !(f >= 0 && f <= 1) {
				err = bad("a fraction from 0 to 1")
			}
		case "color":
			if !colorRE.MatchString(v) {
				err = bad("a color such as #263238")
			}
		case "mode":
			if !slices.Contains([]string{"r", "w", "wt", "wa", "rw", "rwt"}, v) {
				err = bad("r, w, wt, wa, rw or rwt")
			}
		case "collection":
			if !slices.Contains([]string{"files", "images", "video", "audio", "downloads"}, v) {
				err = bad("files, images, video, audio or downloads")
			}
		case "owner":
			if v != "any" {
				err = bad("any (by default only files owned by the package are listed)")
			}
		}
		if err != nil {
			return nil, err
		}
		set(k, v)
	}
	return out, nil
}

// list reads a JSON list, or values separated by sep.
func list(v, sep string) ([]string, error) {
	if strings.HasPrefix(strings.TrimSpace(v), "[") {
		var l []string
		if err := json.Unmarshal([]byte(v), &l); err != nil {
			return nil, fmt.Errorf("not a JSON list of strings: %w", err)
		}
		return l, nil
	}
	if v == "" {
		return []string{}, nil
	}
	return strings.Split(v, sep), nil
}

// columns reads a projection: a JSON list, or plain column names separated by commas. Anything
// else, such as an SQL injection with commas in it, stays one column.
func columns(v string) ([]string, error) {
	l, err := list(v, ",")
	if err != nil || strings.HasPrefix(strings.TrimSpace(v), "[") {
		return l, err
	}
	for i := range l {
		if l[i] = strings.TrimSpace(l[i]); !columnRE.MatchString(l[i]) {
			return []string{v}, nil
		}
	}
	return l, nil
}

func filters(in []mobile.IntentFilter, activity bool) ([]mobile.IntentFilter, error) {
	var out []mobile.IntentFilter
	for _, f := range in {
		f.Actions, f.Categories = slices.Clone(f.Actions), slices.Clone(f.Categories)
		if activity && len(f.Actions) == 0 && len(f.Schemes) > 0 {
			f.Actions = []string{"android.intent.action.VIEW"}
			if len(f.Categories) == 0 {
				f.Categories = []string{"android.intent.category.BROWSABLE"}
			}
		}
		if len(f.Actions) == 0 {
			return nil, fmt.Errorf("a filter needs an action")
		}
		if activity && !slices.Contains(f.Categories, "android.intent.category.DEFAULT") {
			f.Categories = append(f.Categories, "android.intent.category.DEFAULT") // startActivity only finds these
		}
		if slices.Contains(f.Categories, "android.intent.category.HOME") {
			return nil, fmt.Errorf("the test app does not replace the home screen")
		}
		for _, a := range f.Actions {
			if a == "" || slices.Contains(refusedActions, a) {
				return nil, fmt.Errorf("the test app does not listen for %q: it must not start by itself", a)
			}
		}
		for _, s := range f.Schemes {
			if !schemeRE.MatchString(s) {
				return nil, fmt.Errorf("%q is not a lower-case link scheme", s)
			}
		}
		for _, p := range f.Paths {
			if !strings.HasPrefix(p, "/") {
				return nil, fmt.Errorf("path %q must start with /", p)
			}
		}
		for _, m := range f.MimeTypes {
			if !mimeRE.MatchString(m) {
				return nil, fmt.Errorf("%q is not a MIME type", m)
			}
		}
		if len(f.Hosts) > 0 && len(f.Schemes) == 0 || len(f.Paths) > 0 && len(f.Hosts) == 0 {
			return nil, fmt.Errorf("Android ignores hosts without schemes and paths without hosts")
		}
		if f.Priority < -1000 || f.Priority > 1000 {
			return nil, fmt.Errorf("priority must be -1000 to 1000")
		}
		for _, l := range [][]string{f.Actions, f.Categories, f.Schemes, f.Hosts, f.Paths, f.MimeTypes} {
			for _, v := range l {
				if v == "" || len(v) > 1000 {
					return nil, fmt.Errorf("a filter value is empty or longer than 1000 characters")
				}
			}
		}
		out = append(out, f)
	}
	return out, nil
}
