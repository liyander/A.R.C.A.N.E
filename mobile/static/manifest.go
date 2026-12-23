package static

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/liyander/A.R.C.A.N.E/reverse"
)

// manifest is everything the rules need from one AndroidManifest.xml. Resource
// references are resolved to their default values.
type manifest struct {
	pkg, versionName, versionCode string
	sharedUser, split             string
	minSDK, targetSDK             int
	perms                         []string
	defs                          []permDef
	app                           map[string]string
	appRaw                        map[string]string // attributes before references are resolved
	comps                         []*component
	meta                          []metaData
	queries                       []string
	xml                           string
}

type permDef struct {
	name  string
	level int64
	from  string // the split that declares it
}

// protection is the base protection level: 0 normal, 1 dangerous, 2 signature, 3 signatureOrSystem.
func (p permDef) protection() int64 { return p.level & 0xf }

type metaData struct {
	name, value, resource, component string
}

type component struct {
	reverse.Component
	enabled      bool
	target       string // alias target, as a class name
	readPerm     string
	writePerm    string
	authorities  []string
	grantURI     bool
	launchMode   int
	affinity     string
	affinitySet  bool
	reparent     bool
	process      string
	filters      []intentFilter
	meta         []metaData
	split        string
	alias        bool
	excluded     bool
	defaultGuard bool // the permission comes from <application>
}

type intentFilter struct {
	actions, cats []string
	schemes       []string
	hosts         []string
	paths         []string
	types         []string
	autoVerify    bool
	verifySet     bool
}

func (f *intentFilter) has(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func (f *intentFilter) browsable() bool {
	return f.has(f.cats, "android.intent.category.BROWSABLE")
}

func (f *intentFilter) web() bool { return f.has(f.schemes, "http") || f.has(f.schemes, "https") }

// class is the name of the class that runs for this component.
func (c *component) class() string {
	if c.target != "" {
		return c.target
	}
	return c.Name
}

func (c *component) launcher() bool {
	for i := range c.filters {
		f := &c.filters[i]
		if f.has(f.actions, "android.intent.action.MAIN") && (f.has(f.cats, "android.intent.category.LAUNCHER") || f.has(f.cats, "android.intent.category.LEANBACK_LAUNCHER") || f.has(f.cats, "android.intent.category.INFO")) {
			return true
		}
	}
	return false
}

func parseManifest(b *bundle, p *part) (*manifest, error) {
	raw, err := p.read("AndroidManifest.xml", maxXMLBytes)
	if err != nil {
		return nil, err
	}
	doc, err := parseXML(raw)
	if err != nil {
		return nil, fmt.Errorf("AndroidManifest.xml: %w", err)
	}
	m := &manifest{app: map[string]string{}, appRaw: map[string]string{}, xml: doc.XML()}
	get := func(i int, name string) string { return b.attr(doc.Elements[i].Attrs[name]) }
	num := func(s string) int64 {
		n, _ := strconv.ParseInt(s, 0, 64)
		return n
	}
	for i, el := range doc.Elements {
		switch el.Name {
		case "manifest":
			if m.pkg != "" {
				break
			}
			m.pkg, m.versionName, m.versionCode = el.Attrs["package"], get(i, "versionName"), get(i, "versionCode")
			m.sharedUser, m.split = get(i, "sharedUserId"), el.Attrs["split"]
		case "uses-sdk":
			m.minSDK, m.targetSDK = int(num(get(i, "minSdkVersion"))), int(num(get(i, "targetSdkVersion")))
		case "uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m":
			if n := get(i, "name"); n != "" {
				m.perms = append(m.perms, n)
			}
		case "permission":
			m.defs = append(m.defs, permDef{name: get(i, "name"), level: num(get(i, "protectionLevel")), from: p.name})
		case "application":
			for k, v := range el.Attrs {
				m.appRaw[k] = v
				m.app[k] = b.attr(v)
			}
		case "meta-data":
			if par := doc.parent(i); par >= 0 && doc.Elements[par].Name == "application" {
				m.meta = append(m.meta, metaData{name: get(i, "name"), value: get(i, "value"), resource: el.Attrs["resource"]})
			}
		case "package":
			if par := doc.parent(i); par >= 0 && doc.Elements[par].Name == "queries" {
				m.queries = append(m.queries, get(i, "name"))
			}
		}
	}
	if m.targetSDK == 0 && len(b.parts) > 0 && b.parts[0].manifest != nil {
		m.targetSDK = b.parts[0].manifest.targetSDK // a split inherits the base's SDK level
	}
	for i, el := range doc.Elements {
		switch el.Name {
		case "activity", "activity-alias", "service", "receiver", "provider":
			if par := doc.parent(i); par >= 0 && doc.Elements[par].Name == "application" {
				m.comps = append(m.comps, m.component(b, doc, i, p.name))
			}
		}
	}
	sort.Strings(m.perms)
	return m, nil
}

func (m *manifest) className(n string) string {
	switch {
	case n == "":
		return ""
	case strings.HasPrefix(n, "."):
		return m.pkg + n
	case !strings.Contains(n, "."):
		return m.pkg + "." + n
	}
	return n
}

func (m *manifest) component(b *bundle, doc *xmlDoc, i int, split string) *component {
	el := doc.Elements[i]
	get := func(k string) string { return b.attr(el.Attrs[k]) }
	c := &component{enabled: get("enabled") != "false", split: split, alias: el.Name == "activity-alias"}
	c.Type = strings.TrimSuffix(el.Name, "-alias")
	c.Name = m.className(get("name"))
	c.target = m.className(get("targetActivity"))
	c.Permission = get("permission")
	if c.Permission == "" && m.app["permission"] != "" {
		c.Permission, c.defaultGuard = m.app["permission"], true
	}
	c.readPerm, c.writePerm = get("readPermission"), get("writePermission")
	if c.Type == "provider" {
		c.readPerm, c.writePerm = nz(c.readPerm, c.Permission), nz(c.writePerm, c.Permission)
	}
	for _, a := range strings.Split(get("authorities"), ";") {
		if a = strings.TrimSpace(a); a != "" {
			c.authorities = append(c.authorities, a)
		}
	}
	c.grantURI = get("grantUriPermissions") == "true"
	c.launchMode, _ = strconv.Atoi(get("launchMode"))
	if a, ok := el.Attrs["taskAffinity"]; ok {
		c.affinity, c.affinitySet = b.attr(a), true
	} else if a, ok := m.app["taskAffinity"]; ok {
		c.affinity, c.affinitySet = a, true
	}
	c.reparent = nz(get("allowTaskReparenting"), m.app["allowTaskReparenting"]) == "true"
	c.excluded = get("excludeFromRecents") == "true"
	c.process = get("process")
	doc.children(i, func(j int) {
		sub := doc.Elements[j]
		attr := func(k string) string { return b.attr(sub.Attrs[k]) }
		switch sub.Name {
		case "meta-data":
			c.meta = append(c.meta, metaData{name: attr("name"), value: attr("value"), resource: sub.Attrs["resource"], component: c.Name})
		case "grant-uri-permission":
			c.grantURI = true
		case "intent-filter":
			f := intentFilter{autoVerify: attr("autoVerify") == "true", verifySet: sub.Attrs["autoVerify"] != ""}
			doc.children(j, func(k int) {
				x := doc.Elements[k]
				v := func(n string) string { return b.attr(x.Attrs[n]) }
				switch x.Name {
				case "action":
					f.actions = append(f.actions, v("name"))
				case "category":
					f.cats = append(f.cats, v("name"))
				case "data":
					f.schemes = appendNew(f.schemes, v("scheme"))
					h := v("host")
					if port := v("port"); h != "" && port != "" {
						h += ":" + port
					}
					f.hosts = appendNew(f.hosts, h)
					f.paths = appendNew(f.paths, v("path"))
					for _, n := range []string{"pathPrefix", "pathPattern", "pathSuffix", "pathAdvancedPattern"} {
						if pv := v(n); pv != "" {
							f.paths = appendNew(f.paths, pv+"*")
						}
					}
					f.types = appendNew(f.types, v("mimeType"))
				}
			})
			c.filters = append(c.filters, f)
			c.Actions = append(c.Actions, f.actions...)
			for _, s := range f.schemes {
				if len(f.hosts) == 0 {
					c.Schemes = append(c.Schemes, s+"://")
				}
				for _, h := range f.hosts {
					c.Schemes = append(c.Schemes, s+"://"+h)
				}
			}
		}
	})
	switch v := get("exported"); {
	case v == "true":
		c.Exported, c.Why = true, `android:exported="true"`
	case v == "false":
	case len(c.filters) > 0 && m.targetSDK < 31:
		c.Exported, c.Why = true, "an intent filter without android:exported (exported by default before API 31)"
	case c.Type == "provider" && m.targetSDK > 0 && m.targetSDK < 17:
		c.Exported, c.Why = true, "a provider is exported by default before API 17"
	}
	return c
}

func appendNew(list []string, v string) []string {
	if v == "" {
		return list
	}
	for _, s := range list {
		if s == v {
			return list
		}
	}
	return append(list, v)
}

func nz(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// mergeManifests combines the base manifest with those of the splits. A split
// can declare its own exported components, so none is ignored.
func mergeManifests(parts []*part) *manifest {
	var out *manifest
	for _, p := range parts {
		if p.manifest == nil {
			continue
		}
		if out == nil {
			c := *p.manifest
			out = &c
			continue
		}
		m := p.manifest
		have := map[string]bool{}
		for _, c := range out.comps {
			have[c.Type+c.Name] = true
		}
		out.comps = append([]*component(nil), out.comps...)
		for _, c := range m.comps {
			if !have[c.Type+c.Name] {
				out.comps = append(out.comps, c)
			}
		}
		for _, n := range m.perms {
			out.perms = appendNew(out.perms, n)
		}
		out.defs = append(append([]permDef(nil), out.defs...), m.defs...)
		out.meta = append(append([]metaData(nil), out.meta...), m.meta...)
	}
	return out
}

// attackerCanHold says whether any installed app can get past the permission
// that guards a component.
func (m *manifest) attackerCanHold(perm string) (bool, string) {
	if perm == "" {
		return true, "no permission"
	}
	for _, d := range m.defs {
		if d.name == perm {
			switch d.protection() {
			case 0:
				return true, "permission " + perm + " has protection level normal: any app that asks gets it"
			case 1:
				return true, "permission " + perm + " has protection level dangerous: the user can grant it to any app"
			}
			return false, "permission " + perm + " (signature)"
		}
	}
	if strings.HasPrefix(perm, "android.permission.") {
		switch perm {
		case "android.permission.INTERNET", "android.permission.ACCESS_NETWORK_STATE", "android.permission.WAKE_LOCK", "android.permission.VIBRATE",
			"android.permission.READ_CONTACTS", "android.permission.READ_EXTERNAL_STORAGE", "android.permission.WRITE_EXTERNAL_STORAGE", "android.permission.CAMERA",
			"android.permission.BLUETOOTH", "android.permission.RECEIVE_BOOT_COMPLETED", "android.permission.FOREGROUND_SERVICE", "android.permission.POST_NOTIFICATIONS":
			return true, "permission " + perm + " is available to any app"
		}
		return false, "permission " + perm
	}
	if strings.HasPrefix(perm, "com.google.") || strings.HasPrefix(perm, "com.android.") || strings.HasPrefix(perm, "com.samsung.") || strings.HasPrefix(perm, "com.huawei.") || strings.HasPrefix(perm, "com.amazon.") {
		return false, "permission " + perm
	}
	return true, "permission " + perm + " is not defined by this app: another app may define it first and hold it"
}
