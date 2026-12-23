package attacker

import (
	"cmp"
	"encoding/binary"
	"slices"
	"unicode/utf16"

	"github.com/liyander/A.R.C.A.N.E/mobile"
)

// label is what the user sees as the app's name, on every window and in the settings.
const label = "ARCANE test app"

// Resource ids of the android: attributes in use (android.R.attr).
var attrIDs = map[string]uint32{
	"label": 0x01010001, "name": 0x01010003, "hasCode": 0x0101000c, "exported": 0x01010010, "taskAffinity": 0x01010012,
	"priority": 0x0101001c, "launchMode": 0x0101001d, "mimeType": 0x01010026, "scheme": 0x01010027, "host": 0x01010028,
	"pathPrefix": 0x0101002b, "allowTaskReparenting": 0x01010204, "minSdkVersion": 0x0101020c, "versionCode": 0x0101021b,
	"versionName": 0x0101021c, "targetSdkVersion": 0x01010270, "allowBackup": 0x01010280, "requestLegacyExternalStorage": 0x01010603,
}

type node struct {
	name  string
	attrs []attr
	kids  []*node
}

type attr struct {
	name  string // an android: attribute if attrIDs has it, else a plain one
	value any    // string, int or bool
}

func el(name string, attrs ...attr) *node { return &node{name: name, attrs: attrs} }

func (n *node) add(kids ...*node) *node {
	n.kids = append(n.kids, kids...)
	return n
}

// head is the manifest without its components: what the scenario makes the app ask for.
func (sc *scenario) head() (root, app *node) {
	root = el("manifest", attr{"versionCode", 1}, attr{"versionName", "1.0"}, attr{"package", mobile.AttackerPackage})
	root.add(el("uses-sdk", attr{"minSdkVersion", minSDK}, attr{"targetSdkVersion", sc.target}))
	for _, p := range sc.Permissions {
		root.add(el("uses-permission", attr{"name", p}))
	}
	q := el("queries")
	for _, p := range sc.Packages {
		q.add(el("package", attr{"name", p}))
	}
	for _, s := range sc.Steps {
		if s.Kind == "open_url" { // to find the device's browser
			q.add(el("intent").add(el("action", attr{"name", "android.intent.action.VIEW"}),
				el("category", attr{"name", "android.intent.category.BROWSABLE"}), el("data", attr{"scheme", "https"})))
			break
		}
	}
	if len(q.kids) > 0 {
		root.add(q)
	}
	app = el("application", attr{"label", label}, attr{"hasCode", true}, attr{"allowBackup", false})
	if sc.target == 29 {
		app.attrs = append(app.attrs, attr{"requestLegacyExternalStorage", true}) // any app may ask for this up to 29
	}
	return root.add(app), app
}

const singleTop = 1 // android:launchMode

var launcher = mobile.IntentFilter{Actions: []string{"android.intent.action.MAIN"}, Categories: []string{"android.intent.category.LAUNCHER"}}

// manifest describes the test app for one scenario.
func (sc *scenario) manifest() *node {
	root, app := sc.head()
	app.add(el("activity", attr{"label", label}, attr{"name", mobile.AttackerPackage + ".MainActivity"}, attr{"exported", true}).add(filterNode(launcher)))
	catch := el("activity", attr{"label", label}, attr{"name", mobile.AttackerPackage + ".CatchActivity"}, attr{"exported", true}, attr{"launchMode", singleTop})
	for _, f := range sc.activityFilters {
		catch.add(filterNode(f))
	}
	app.add(catch)
	if sc.taskAffinity != "" {
		app.add(el("activity", attr{"label", label}, attr{"name", mobile.AttackerPackage + ".HijackActivity"}, attr{"exported", true},
			attr{"taskAffinity", sc.taskAffinity}, attr{"allowTaskReparenting", true}))
	}
	// No filters: they are registered while a scenario runs, so no broadcast can start the app later.
	app.add(el("receiver", attr{"name", mobile.AttackerPackage + ".CatchReceiver"}, attr{"exported", true}))
	return root
}

func filterNode(f mobile.IntentFilter) *node {
	n := el("intent-filter")
	if f.Priority != 0 {
		n.attrs = append(n.attrs, attr{"priority", f.Priority})
	}
	each := func(tag, name string, values []string) {
		for _, v := range values {
			n.add(el(tag, attr{name, v}))
		}
	}
	each("action", "name", f.Actions)
	each("category", "name", f.Categories)
	each("data", "scheme", f.Schemes)
	each("data", "host", f.Hosts)
	each("data", "pathPrefix", f.Paths)
	each("data", "mimeType", f.MimeTypes)
	return n
}

// ---- Android binary XML ----

const (
	androidNS = "http://schemas.android.com/apk/res/android"
	noIndex   = 0xffffffff
)

// encodeAXML writes a document in the binary form Android reads. The names of android: attributes
// come first in the string pool, in the order of their resource ids, because the resource map
// refers to them by position; attributes of an element are sorted by id, as Android's lookup expects.
func encodeAXML(root *node) []byte {
	var ids []string
	var other []string
	seenID, index := map[string]bool{}, map[string]uint32{}
	str := func(s string) {
		if _, ok := index[s]; !ok {
			index[s] = 0
			other = append(other, s)
		}
	}
	str("android")
	str(androidNS)
	var collect func(n *node)
	collect = func(n *node) {
		str(n.name)
		for _, a := range n.attrs {
			if attrIDs[a.name] != 0 {
				if !seenID[a.name] {
					seenID[a.name] = true
					ids = append(ids, a.name)
				}
			} else {
				str(a.name)
			}
			if s, ok := a.value.(string); ok {
				str(s)
			}
		}
		for _, k := range n.kids {
			collect(k)
		}
	}
	collect(root)
	slices.SortFunc(ids, func(a, b string) int { return cmp.Compare(attrIDs[a], attrIDs[b]) })
	idIndex := map[string]uint32{}
	for i, s := range ids {
		idIndex[s] = uint32(i)
	}
	for i, s := range other {
		index[s] = uint32(len(ids) + i)
	}

	le := binary.LittleEndian
	chunk := func(typ, header uint16, body []byte) []byte {
		b := le.AppendUint16(nil, typ)
		b = le.AppendUint16(b, header)
		b = le.AppendUint32(b, uint32(8+len(body)))
		return append(b, body...)
	}
	words := func(b []byte, v ...uint32) []byte {
		for _, x := range v {
			b = le.AppendUint32(b, x)
		}
		return b
	}

	// string pool, UTF-16
	pool := slices.Concat(ids, other)
	var offsets, data []byte
	for _, s := range pool {
		offsets = le.AppendUint32(offsets, uint32(len(data)))
		u := utf16.Encode([]rune(s))
		if len(u) > 0x7fff {
			data = le.AppendUint16(data, uint16(len(u)>>16)|0x8000)
		}
		data = le.AppendUint16(data, uint16(len(u)))
		for _, c := range u {
			data = le.AppendUint16(data, c)
		}
		data = append(data, 0, 0)
	}
	for len(data)%4 != 0 {
		data = append(data, 0)
	}
	body := words(nil, uint32(len(pool)), 0, 0, uint32(28+len(offsets)), 0)
	body = append(append(body, offsets...), data...)
	out := chunk(0x0001, 28, body)

	body = nil
	for _, s := range ids {
		body = le.AppendUint32(body, attrIDs[s])
	}
	out = append(out, chunk(0x0180, 8, body)...)

	line := uint32(0)
	tag := func(typ uint16, body ...uint32) []byte {
		line++
		return chunk(typ, 16, words(nil, append([]uint32{line, noIndex}, body...)...))
	}
	out = append(out, tag(0x0100, index["android"], index[androidNS])...)
	var write func(n *node)
	write = func(n *node) {
		attrs := slices.Clone(n.attrs)
		slices.SortStableFunc(attrs, func(a, b attr) int {
			return cmp.Compare(attrIDs[a.name]-1, attrIDs[b.name]-1) // without an id: 0-1 is the largest
		})
		b := words(nil, noIndex, index[n.name])
		for _, v := range []uint16{20, 20, uint16(len(attrs)), 0, 0, 0} {
			b = le.AppendUint16(b, v)
		}
		for _, a := range attrs {
			ns, name := index[androidNS], idIndex[a.name]
			if attrIDs[a.name] == 0 {
				ns, name = noIndex, index[a.name]
			}
			raw, typ, val := uint32(noIndex), uint32(0), uint32(0)
			switch v := a.value.(type) {
			case string:
				raw, typ, val = index[v], 0x03, index[v]
			case int:
				typ, val = 0x10, uint32(int32(v))
			case bool:
				typ = 0x12
				if v {
					val = noIndex
				}
			}
			b = words(b, ns, name, raw, 8|typ<<24, val)
		}
		start := make([]uint32, len(b)/4)
		for i := range start {
			start[i] = le.Uint32(b[i*4:])
		}
		out = append(out, tag(0x0102, start...)...)
		for _, k := range n.kids {
			write(k)
		}
		out = append(out, tag(0x0103, noIndex, index[n.name])...)
	}
	write(root)
	out = append(out, tag(0x0101, index["android"], index[androidNS])...)
	return chunk(0x0003, 8, out)
}
