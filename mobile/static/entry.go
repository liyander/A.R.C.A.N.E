package static

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/liyander/A.R.C.A.N.E/mobile"
)

// Entry points, and the commands that reach them. Commands run in a root shell
// on the emulator.

// sh quotes a word for the device's shell.
func sh(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\n'\"$&;|<>()*?[]#~=%!{}\\`") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

type intentExtra struct {
	name, typ, value string
}

// extraFlag maps the Java type of an extra to the option of am, with a placeholder.
func extraFlag(typ string) (flag, value string) {
	switch typ {
	case "I", "S", "B", "C":
		return "--ei", "1"
	case "J":
		return "--el", "1"
	case "F", "D":
		return "--ef", "1.0"
	case "Z":
		return "--ez", "true"
	case cURI:
		return "--eu", "content://arcane/test"
	case "[Ljava/lang/String;", "Ljava/util/ArrayList;":
		return "--esa", "arcane1,arcane2"
	case "[I":
		return "--eia", "1,2"
	}
	return "--es", "arcane"
}

// shellable reports whether am can pass this type at all.
func shellable(typ string) bool {
	switch typ {
	case "Landroid/os/Parcelable;", "Ljava/io/Serializable;", "[B", "Landroid/os/Bundle;", "[Landroid/os/Parcelable;", "Ljava/lang/Object;":
		return false
	}
	return true
}

// command builds the am or content command for a component.
func (a *analysis) command(c *component, action, data string, extras []intentExtra) string {
	if c.Type == "provider" {
		auth := a.man.pkg
		if len(c.authorities) > 0 {
			auth = c.authorities[0]
		}
		return "content query --uri " + sh("content://"+auth+"/"+data)
	}
	verb := map[string]string{"activity": "am start -W", "service": "am startservice", "receiver": "am broadcast"}[c.Type]
	if verb == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString(verb + " -n " + sh(a.man.pkg+"/"+c.Name))
	if action != "" {
		b.WriteString(" -a " + sh(action))
	}
	if data != "" {
		b.WriteString(" -d " + sh(data))
	}
	for _, e := range extras {
		flag, v := extraFlag(e.typ)
		if e.value != "" {
			flag, v = "--es", e.value
			if e.typ == "Z" {
				flag = "--ez"
			}
		}
		b.WriteString(" " + flag + " " + sh(e.name) + " " + sh(v))
	}
	return b.String()
}

// link returns an example address the filter accepts, or "".
func (f *intentFilter) link(query string) string {
	if len(f.schemes) == 0 {
		return ""
	}
	s := f.schemes[0]
	for _, x := range f.schemes {
		if x == "https" {
			s = x
		}
	}
	host := "arcane"
	if len(f.hosts) > 0 {
		host = strings.TrimSuffix(strings.Replace(f.hosts[0], "*", "www", 1), ":*")
	}
	path := ""
	if len(f.paths) > 0 {
		path = strings.NewReplacer(".*", "x", "*", "").Replace(f.paths[0])
	}
	if path != "" && !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if query != "" {
		query = "?" + query
	}
	return s + "://" + host + path + query
}

func (c *component) linkFilter() *intentFilter {
	for i := range c.filters {
		if f := &c.filters[i]; len(f.schemes) > 0 && f.has(f.actions, "android.intent.action.VIEW") {
			return f
		}
	}
	for i := range c.filters {
		if f := &c.filters[i]; len(f.schemes) > 0 {
			return f
		}
	}
	return nil
}

var srcKey = regexp.MustCompile(`^(\w+)\("((?:[^"\\]|\\.)*)"\)$`)

// verifyIntent writes the step that sends payload the way the code reads it.
func (r *ruleCtx) verifyIntent(s *source, payload, expect string) string {
	a := r.a
	payload = strings.ReplaceAll(payload, "{pkg}", a.man.pkg)
	m := r.m
	if s != nil {
		m = s.m
	}
	comp := a.reached.component(m)
	if comp == nil {
		comp = a.reached.component(r.m)
	}
	if s != nil && a.jsMethods[s.m.id] {
		return "From a page in that WebView, call " + s.m.name + "() of the bridge with " + quote(payload) + "; expected: " + expect + "."
	}
	if comp == nil {
		return "Find the way into " + m.String() + ", pass " + quote(payload) + " and check that " + expect + "."
	}
	action := ""
	if len(comp.filters) > 0 && len(comp.filters[0].actions) > 0 && comp.Type != "activity" {
		action = comp.filters[0].actions[0]
	}
	data := ""
	var extras []intentExtra
	if s != nil {
		if k := srcKey.FindStringSubmatch(s.desc); k != nil {
			if k[1] == "getQueryParameter" {
				if f := comp.linkFilter(); f != nil {
					data, action = f.link(k[2]+"="+payload), "android.intent.action.VIEW"
				}
			} else {
				extras = append(extras, intentExtra{k[2], cString, payload})
			}
		} else if strings.HasPrefix(s.desc, "getData") {
			action = "android.intent.action.VIEW"
			data = payload
		}
	}
	if comp.Type == "provider" {
		return r.verifyProvider()
	}
	return a.command(comp, action, data, extras) + "   then check that " + expect
}

func (r *ruleCtx) verifyRedirect(s *source) string {
	comp := r.reachedBy()
	if comp == nil {
		return "Find an exposed way into " + r.m.String() + " and hand it an intent for a component that is not exported."
	}
	key := "<extra>"
	if s != nil {
		if k := srcKey.FindStringSubmatch(s.desc); k != nil {
			key = k[2]
		}
	}
	target := "<a component that is not exported>"
	for _, c := range r.a.man.comps {
		if c.Type == "activity" && !c.Exported && c.enabled && r.a.p.byName[descriptor(c.class())] != nil && r.a.p.byName[descriptor(c.class())].origin == originApp {
			target = c.Name
			break
		}
	}
	return fmt.Sprintf("From a test app: Intent inner = new Intent().setClassName(%q, %q).addFlags(FLAG_GRANT_READ_URI_PERMISSION); start %s with inner as the Parcelable extra %q. The inner component opens although it is not exported.",
		r.a.man.pkg, target, comp.Name, key)
}

func (r *ruleCtx) authority() string {
	for _, c := range r.a.man.comps {
		if c.Type == "provider" && descriptor(c.class()) == r.m.cls.name && len(c.authorities) > 0 {
			return c.authorities[0]
		}
	}
	if c := r.reachedBy(); c != nil && len(c.authorities) > 0 {
		return c.authorities[0]
	}
	return "<authority>"
}

func (r *ruleCtx) verifyProvider() string {
	auth := r.authority()
	path := r.a.providerPath(auth)
	return "content query --uri 'content://" + auth + "/" + path + "' --where \"1=1) UNION SELECT name,sql,1 FROM sqlite_master--\"   (adjust the columns); a single ' in --where gives an SQLite error in logcat; --projection '* FROM sqlite_master--' tests the projection"
}

// providerPath guesses a path of a provider from the addURI calls and content URIs in the code.
func (a *analysis) providerPath(auth string) string {
	return a.uriPaths[auth]
}

// findProviderPaths reads the paths of content URIs from the string tables.
func (a *analysis) findProviderPaths() {
	a.uriPaths = map[string]string{}
	auths := map[string]bool{}
	for _, c := range a.man.comps {
		for _, x := range c.authorities {
			auths[x] = true
		}
	}
	if len(auths) == 0 {
		return
	}
	for _, d := range a.p.dexes {
		for _, s := range d.strs {
			if !strings.HasPrefix(s, "content://") {
				continue
			}
			host, path, ok := strings.Cut(s[len("content://"):], "/")
			if ok && auths[host] && path != "" && a.uriPaths[host] == "" && len(path) < 100 {
				a.uriPaths[host] = path
			}
		}
	}
}

// entryPoints lists what another app, a web page or adb can reach.
func (a *analysis) entryPoints(info *codeInfo) []mobile.EntryPoint {
	reads := map[string][]extraRead{} // class → extras
	for _, e := range info.extras {
		reads[outerClass(e.m.cls.name)] = append(reads[outerClass(e.m.cls.name)], e)
		if c := a.reached.component(e.m); c != nil && descriptor(c.class()) != outerClass(e.m.cls.name) {
			reads[descriptor(c.class())] = append(reads[descriptor(c.class())], e)
		}
	}
	extrasOf := func(c *component) (ex []intentExtra, query []string) {
		seen := map[string]bool{}
		cls := descriptor(c.class())
		for depth := 0; depth < 8 && cls != ""; depth++ {
			for _, e := range reads[cls] {
				if seen[e.name] || len(seen) >= 24 {
					continue
				}
				seen[e.name] = true
				if e.query {
					query = append(query, e.name)
				} else {
					ex = append(ex, intentExtra{name: e.name, typ: e.typ})
				}
			}
			k := a.p.byName[cls]
			if k == nil || k.origin == originLib {
				break
			}
			cls = k.super
		}
		return ex, query
	}
	var out []mobile.EntryPoint
	for _, c := range a.man.comps {
		if !c.Exported || !c.enabled {
			continue
		}
		ex, query := extrasOf(c)
		ep := mobile.EntryPoint{Kind: c.Type, Name: c.Name, Permission: c.Permission}
		add := func(k string, vs []string) {
			if len(vs) > 0 {
				ep.Detail = append(ep.Detail, k+": "+strings.Join(vs[:min(len(vs), 12)], ", "))
			}
		}
		var actions, types []string
		for i := range c.filters {
			for _, x := range c.filters[i].actions {
				actions = appendNew(actions, x)
			}
			for _, x := range c.filters[i].types {
				types = appendNew(types, x)
			}
		}
		add("actions", actions)
		add("types", types)
		add("authorities", c.authorities)
		if c.Type == "provider" && c.readPerm != c.writePerm {
			ep.Detail = append(ep.Detail, "read permission: "+nz(c.readPerm, "none")+", write permission: "+nz(c.writePerm, "none"))
		}
		var names []string
		var pass []intentExtra
		for _, e := range ex {
			names = append(names, e.name+" ("+javaShort(e.typ)+")")
			if shellable(e.typ) {
				pass = append(pass, e)
			}
		}
		sort.Strings(names)
		add("extras read", names)
		add("link parameters read", query)
		if c.target != "" {
			ep.Detail = append(ep.Detail, "alias of "+c.target)
		}
		if c.split != "" && !strings.HasSuffix(c.split, "base.apk") && len(a.b.parts) > 1 && c.split != a.b.parts[0].name {
			ep.Detail = append(ep.Detail, "declared in split "+where(c.split))
		}
		if ok, why := a.man.attackerCanHold(c.Permission); c.Permission != "" {
			if ok {
				ep.Detail = append(ep.Detail, why)
			}
		}
		if k := a.p.byName[descriptor(c.class())]; k != nil && k.origin == originLib {
			ep.Detail = append(ep.Detail, "third-party SDK: "+k.sdk)
		} else if k == nil {
			ep.Detail = append(ep.Detail, "the class is not in the package")
		}
		if c.launcher() {
			ep.Detail = append(ep.Detail, "launcher")
		}
		action := ""
		if len(actions) > 0 {
			action = actions[0]
		}
		data := ""
		if c.Type == "provider" {
			if len(c.authorities) > 0 {
				data = a.providerPath(c.authorities[0])
			}
		}
		ep.Command = a.command(c, action, data, pass)
		out = append(out, ep)

		// Links get their own entry: a web page can reach them.
		for i := range c.filters {
			f := &c.filters[i]
			if !f.browsable() || len(f.schemes) == 0 || c.Type != "activity" {
				continue
			}
			var q []string
			for _, p := range query {
				q = append(q, p+"=arcane")
			}
			dl := mobile.EntryPoint{Kind: "deeplink", Name: c.Name, Permission: c.Permission}
			dl.Detail = append(dl.Detail, "schemes: "+strings.Join(f.schemes, ", "))
			if len(f.hosts) > 0 {
				dl.Detail = append(dl.Detail, "hosts: "+strings.Join(f.hosts[:min(len(f.hosts), 20)], ", "))
			}
			if len(f.paths) > 0 {
				dl.Detail = append(dl.Detail, "paths: "+strings.Join(f.paths[:min(len(f.paths), 20)], ", "))
			}
			if len(query) > 0 {
				dl.Detail = append(dl.Detail, "link parameters read: "+strings.Join(query, ", "))
			}
			if f.web() {
				if f.autoVerify {
					dl.Detail = append(dl.Detail, "autoVerify is on")
				} else {
					dl.Detail = append(dl.Detail, "not verified (no autoVerify)")
				}
			}
			dl.Command = "am start -W -a android.intent.action.VIEW -c android.intent.category.BROWSABLE -d " + sh(f.link(strings.Join(q, "&"))) + " " + a.man.pkg
			out = append(out, dl)
		}
	}
	order := map[string]int{"deeplink": 0, "activity": 1, "service": 2, "receiver": 3, "provider": 4}
	sort.SliceStable(out, func(i, j int) bool { return order[out[i].Kind] < order[out[j].Kind] })
	return out
}
