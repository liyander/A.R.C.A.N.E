package static

import (
	"errors"
	"fmt"
	"strings"

	"github.com/liyander/A.R.C.A.N.E/reverse"
)

// xmlDoc is a decoded binary XML document. reverse.ParseAXML does the decoding;
// this adds what resource files need on top: text nodes, attribute names that a
// shrinker removed, and a check that keeps hostile files away from the decoder.
type xmlDoc struct {
	*reverse.AXMLDoc
	Text map[int]string // element index → its text
}

var errXML = errors.New("not Android binary XML")

// attrNames are the android: attributes the rules read, by resource id. The
// framework trusts the id, so shrinkers may drop the name.
var attrNames = map[uint32]string{
	0x01010000: "theme", 0x01010001: "label", 0x01010002: "icon", 0x01010003: "name", 0x01010006: "permission", 0x01010007: "readPermission",
	0x01010008: "writePermission", 0x01010009: "protectionLevel", 0x0101000b: "sharedUserId", 0x0101000e: "enabled", 0x0101000f: "debuggable",
	0x01010010: "exported", 0x01010011: "process", 0x01010012: "taskAffinity", 0x01010013: "multiprocess", 0x01010018: "authorities",
	0x01010019: "syncable", 0x0101001b: "grantUriPermissions", 0x0101001c: "priority", 0x0101001d: "launchMode",
	0x01010024: "value", 0x01010025: "resource", 0x01010026: "mimeType", 0x01010027: "scheme", 0x01010028: "host", 0x01010029: "port",
	0x0101002a: "path", 0x0101002b: "pathPrefix", 0x0101002c: "pathPattern", 0x01010202: "targetActivity", 0x01010204: "allowTaskReparenting",
	0x0101020c: "minSdkVersion", 0x0101021b: "versionCode", 0x0101021c: "versionName", 0x01010270: "targetSdkVersion", 0x01010271: "maxSdkVersion",
	0x01010272: "testOnly", 0x0101027f: "backupAgent", 0x01010280: "allowBackup", 0x0101028e: "required", 0x010102ab: "installLocation",
	0x010104ea: "extractNativeLibs", 0x010104ec: "usesCleartextTraffic", 0x010104ee: "autoVerify",
	0x010104eb: "fullBackupContent", 0x01010527: "networkSecurityConfig", 0x0101052c: "roundIcon", 0x01010603: "requestLegacyExternalStorage",
	0x0101063e: "dataExtractionRules", 0x01010106: "background", 0x01010199: "drawable",
}

func parseXML(data string) (doc *xmlDoc, err error) {
	if len(data) < 16 || u16(data, 0) != 0x0003 {
		return nil, errXML
	}
	defer func() {
		if r := recover(); r != nil { // belt and braces around the shared decoder
			doc, err = nil, fmt.Errorf("%w: %v", errXML, r)
		}
	}()
	// The shared decoder reserves room for the string count the file claims and
	// for every attribute; refuse files whose claims exceed their size.
	var pool strPool
	var ids []uint32
	type elem struct{ attrs []uint32 }
	var elems []elem
	var stack []int
	text := map[int]string{}
	bad := false
	attrs := 0
	chunks(data, int(u16(data, 2)), len(data), func(typ uint32, off, hdr, size int) {
		switch typ {
		case 0x0001:
			if hdr < 28 || int64(u32(data, off+8)) > int64(size)/4 {
				bad = true
				return
			}
			pool = parsePool(data, off, off+size)
		case 0x0180:
			ids = ids[:0]
			for i := off + hdr; i+4 <= off+size; i += 4 {
				ids = append(ids, u32(data, i))
			}
		case 0x0102:
			e := off + hdr
			start, item, n := int(u16(data, e+8)), int(u16(data, e+10)), int(u16(data, e+12))
			if n > 0 && (item < 20 || e+start+item*n > off+size) {
				bad = true
				return
			}
			el := elem{}
			for i := 0; i < n; i++ {
				el.attrs = append(el.attrs, u32(data, e+start+i*item+4))
			}
			if attrs += n; attrs > 1<<20 || len(stack) > 1000 {
				bad = true
				return
			}
			stack = append(stack, len(elems))
			elems = append(elems, el)
		case 0x0103:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		case 0x0104: // CDATA
			if len(stack) > 0 && off+hdr+4 <= off+size {
				i := stack[len(stack)-1]
				if s := strings.TrimSpace(pool.get(u32(data, off+hdr))); s != "" && len(text[i]) < 1<<16 {
					text[i] += s
				}
			}
		}
	})
	if bad {
		return nil, errXML
	}
	d, err := reverse.ParseAXML([]byte(data))
	if err != nil {
		return nil, err
	}
	// Restore attribute names that the file no longer spells out.
	if len(d.Elements) == len(elems) {
		for i, el := range elems {
			for _, ni := range el.attrs {
				if int64(ni) >= int64(len(ids)) || pool.get(ni) != "" {
					continue
				}
				if n := attrNames[ids[ni]]; n != "" {
					if v, ok := d.Elements[i].Attrs[fmt.Sprintf("attr_%d", ni)]; ok {
						d.Elements[i].Attrs[n] = v
					}
				}
			}
		}
	}
	return &xmlDoc{AXMLDoc: d, Text: text}, nil
}

// parent returns the index of the element that contains element i, or -1.
func (d *xmlDoc) parent(i int) int {
	for j := i - 1; j >= 0; j-- {
		if d.Elements[j].Depth < d.Elements[i].Depth {
			return j
		}
	}
	return -1
}

// children calls fn for the direct children of element i.
func (d *xmlDoc) children(i int, fn func(j int)) {
	depth := d.Elements[i].Depth
	for j := i + 1; j < len(d.Elements) && d.Elements[j].Depth > depth; j++ {
		if d.Elements[j].Depth == depth+1 {
			fn(j)
		}
	}
}
