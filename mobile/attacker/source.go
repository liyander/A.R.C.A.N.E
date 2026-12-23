package attacker

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf16"

	"github.com/liyander/A.R.C.A.N.E/mobile"
)

// Source returns the scenario as one Java class that does the same without ARCANE, with its manifest in a
// comment below it. It compiles as it is, so a report's reader can put both files into an empty project.
func (a *Attacker) Source(spec mobile.AttackSpec) string {
	sc, err := parse(spec)
	if err != nil {
		return "// This scenario is not valid: " + comment(err.Error()) + "\n"
	}
	w := &javaWriter{sc: sc}
	var steps []string
	for i := range sc.Steps {
		steps = append(steps, w.step(i))
	}

	var b strings.Builder
	fmt.Fprintf(&b, "/**\n * Proof of concept: %s\n *\n", comment(sc.Name))
	perms := "no permissions"
	if len(sc.Permissions) > 0 {
		perms = "only the permissions " + strings.Join(sc.Permissions, ", ")
	}
	fmt.Fprintf(&b, " * An ordinary app with %s. It targets API %d and acts on: %s.\n", perms, sc.target, cmpOr(strings.Join(sc.Packages, ", "), "no other app"))
	b.WriteString(" * Install it, open it, and read the outcome with: adb logcat -s PoC\n */\npublic class PocActivity extends Activity {\n")
	b.WriteString("    private static final String TAG = \"PoC\";\n")
	if w.incoming || len(sc.activityFilters) > 0 || len(sc.ReceiverFilters) > 0 || sc.taskAffinity != "" {
		b.WriteString("    /** Intents and results that reached this app. */\n    private static final LinkedBlockingQueue<Intent> INCOMING = new LinkedBlockingQueue<>();\n")
		w.incoming = true
	}

	b.WriteString("\n    @Override\n    protected void onCreate(Bundle state) {\n        super.onCreate(state);\n")
	b.WriteString("        TextView text = new TextView(this);\n        text.setText(" + java(label+": "+sc.Name) + ");\n        setContentView(text);\n")
	if w.incoming {
		b.WriteString("        if (!Intent.ACTION_MAIN.equals(getIntent().getAction())) { // opened by another app\n            INCOMING.add(getIntent());\n            return;\n        }\n")
	}
	if usesFileURI(sc) {
		b.WriteString("        // An app may switch off its own check against file:// links in intents.\n        StrictMode.setVmPolicy(new StrictMode.VmPolicy.Builder().build());\n")
	}
	for i, f := range sc.ReceiverFilters {
		w.receiver(&b, i, f)
	}
	b.WriteString("        new Thread(() -> {\n")
	for i := range steps {
		fmt.Fprintf(&b, "            attempt(%d, this::step%d);\n", i+1, i+1)
	}
	b.WriteString("        }).start();\n    }\n" + javaAttempt)
	for i, s := range steps {
		fmt.Fprintf(&b, "\n    /** Step %d: %s. */\n    private void step%d() throws Exception {\n%s    }\n", i+1, strings.ReplaceAll(sc.Steps[i].Kind, "_", " "), i+1, s)
	}
	if w.incoming {
		b.WriteString(javaIncoming)
	}
	reports := slices.ContainsFunc(steps, func(s string) bool { return strings.Contains(s, "report(") })
	if reports {
		b.WriteString(javaReport)
	}
	if reports || slices.ContainsFunc(steps, regexp.MustCompile(`\bread\(`).MatchString) {
		b.WriteString(javaRead)
	}
	if sc.taskAffinity != "" {
		b.WriteString(javaHijack)
	}
	b.WriteString("}\n")
	body := b.String()

	root, app := sc.head()
	poc := el("activity", attr{"name", mobile.AttackerPackage + ".PocActivity"}, attr{"exported", true}, attr{"launchMode", singleTop}).add(filterNode(launcher))
	for _, f := range sc.activityFilters {
		poc.add(filterNode(f))
	}
	app.add(poc)
	if sc.taskAffinity != "" {
		app.add(el("activity", attr{"name", mobile.AttackerPackage + ".PocActivity$Hijack"}, attr{"exported", true}, attr{"taskAffinity", sc.taskAffinity}, attr{"allowTaskReparenting", true}))
	}
	var xml strings.Builder
	writeXML(&xml, root, 0)
	return "package " + mobile.AttackerPackage + ";\n\n" + imports(body) + "\n" + body +
		"\n/* AndroidManifest.xml\n\n" + strings.NewReplacer("*/", "*&#47;", `\`, "&#92;").Replace(xml.String()) + "*/\n"
}

func cmpOr(a, b string) string {
	if a == "" {
		return b
	}
	return a
}

const javaAttempt = `
    private interface Step {
        void run() throws Exception;
    }

    private static void attempt(int n, Step step) {
        try {
            step.run();
            Log.i(TAG, "step " + n + " went through");
        } catch (Exception e) { // a SecurityException means that Android or the other app refused
            Log.e(TAG, "step " + n + " failed", e);
        }
    }
`

const javaIncoming = `
    @Override
    protected void onNewIntent(Intent intent) {
        super.onNewIntent(intent);
        INCOMING.add(intent);
    }

    @Override
    protected void onActivityResult(int request, int code, Intent data) {
        Log.i(TAG, "result code " + code);
        INCOMING.add(data != null ? data : new Intent());
    }
`

const javaReport = `
    /** Logs an intent that reached this app, and reads the file it points to, if any. */
    private void report(Intent intent) throws Exception {
        if (intent == null) {
            Log.i(TAG, "nothing arrived");
            return;
        }
        Log.i(TAG, "received " + intent);
        if (intent.getData() != null) Log.i(TAG, "data: " + intent.getData());
        Bundle extras = intent.getExtras();
        if (extras != null) for (String key : extras.keySet()) Log.i(TAG, "extra " + key + " = " + extras.get(key));
        if (intent.getData() != null && "content".equals(intent.getData().getScheme())) read(getContentResolver().openInputStream(intent.getData()));
    }
`

const javaRead = `
    /** Logs the size and the beginning of a file. */
    private static void read(InputStream in) throws Exception {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        for (int n; out.size() < 1 << 20 && (n = in.read(buf)) >= 0; ) out.write(buf, 0, n);
        in.close();
        String text = out.toString("UTF-8");
        Log.i(TAG, "read " + out.size() + " bytes: " + text.substring(0, Math.min(text.length(), 1000)));
    }
`

const javaHijack = `
    /** Carries the other app's task affinity (see the manifest), so Android may show it in that app's task. */
    public static class Hijack extends Activity {
        private int resumes;

        @Override
        protected void onResume() {
            super.onResume();
            if (resumes++ > 0) INCOMING.add(new Intent("window of this app shown in task " + getTaskId()));
        }
    }
`

var javaImports = []string{
	"android.app.Activity", "android.content.BroadcastReceiver", "android.content.ClipData", "android.content.ComponentName",
	"android.content.ContentValues", "android.content.Context", "android.content.Intent", "android.content.IntentFilter",
	"android.content.ServiceConnection", "android.database.Cursor", "android.database.DatabaseUtils", "android.graphics.Color",
	"android.graphics.PixelFormat", "android.net.Uri", "android.os.Build", "android.os.Bundle", "android.os.IBinder", "android.os.Message",
	"android.os.Messenger", "android.os.Parcel", "android.os.PatternMatcher", "android.os.StrictMode", "android.provider.MediaStore",
	"android.util.Log", "android.view.Gravity", "android.view.WindowManager", "android.widget.TextView",
	"java.io.ByteArrayOutputStream", "java.io.File", "java.io.FileInputStream", "java.io.InputStream", "java.io.OutputStream",
	"java.util.Arrays", "java.util.concurrent.LinkedBlockingQueue", "java.util.concurrent.TimeUnit",
}

func imports(body string) string {
	var b strings.Builder
	for _, i := range javaImports {
		if regexp.MustCompile(`\b` + i[strings.LastIndex(i, ".")+1:] + `\b`).MatchString(body) {
			b.WriteString("import " + i + ";\n")
		}
	}
	return b.String()
}

func usesFileURI(sc *scenario) bool {
	var in func(s step) bool
	in = func(s step) bool {
		return strings.HasPrefix(s.Data, "file:") || slices.ContainsFunc(s.Extras, func(e extra) bool {
			return strings.HasPrefix(e.Value, "file:") || e.Inner != nil && in(*e.Inner)
		})
	}
	return slices.ContainsFunc(sc.Steps, in)
}

type javaWriter struct {
	sc       *scenario
	incoming bool // the class needs the queue of incoming intents
}

func (w *javaWriter) receiver(b *strings.Builder, i int, f mobile.IntentFilter) {
	n := fmt.Sprintf("filter%d", i+1)
	line := func(format string, a ...any) { fmt.Fprintf(b, "        "+format+"\n", a...) }
	line("IntentFilter %s = new IntentFilter();", n)
	for _, v := range f.Actions {
		line("%s.addAction(%s);", n, java(v))
	}
	for _, v := range f.Categories {
		line("%s.addCategory(%s);", n, java(v))
	}
	for _, v := range f.Schemes {
		line("%s.addDataScheme(%s);", n, java(v))
	}
	for _, v := range f.Hosts {
		line("%s.addDataAuthority(%s, null);", n, java(v))
	}
	for _, v := range f.Paths {
		line("%s.addDataPath(%s, PatternMatcher.PATTERN_PREFIX);", n, java(v))
	}
	if len(f.MimeTypes) > 0 {
		line("try {")
		for _, v := range f.MimeTypes {
			line("    %s.addDataType(%s);", n, java(v))
		}
		line("} catch (IntentFilter.MalformedMimeTypeException e) {\n            throw new RuntimeException(e);\n        }")
	}
	if f.Priority != 0 {
		line("%s.setPriority(%d);", n, f.Priority)
	}
	line("BroadcastReceiver receiver%d = new BroadcastReceiver() {", i+1)
	line("    @Override\n            public void onReceive(Context context, Intent intent) {\n                INCOMING.add(intent);\n            }\n        };")
	line("if (Build.VERSION.SDK_INT >= 33) registerReceiver(receiver%d, %s, Context.RECEIVER_EXPORTED);", i+1, n)
	line("else registerReceiver(receiver%d, %s);", i+1, n)
}

// step returns the body of the method for step i.
func (w *javaWriter) step(i int) string {
	s := w.sc.Steps[i]
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, "        "+format+"\n", a...) }
	arg := func(k, def string) string {
		if v, ok := s.Args[k].(string); ok {
			return v
		}
		return def
	}
	strs := func(k string) string {
		l, ok := s.Args[k].([]string)
		if !ok {
			return "null"
		}
		return javaArray(l)
	}
	orNull := func(k string) string {
		if v, ok := s.Args[k].(string); ok {
			return java(v)
		}
		return "null"
	}
	intent := func() { b.WriteString(w.intent("intent", &s)) }
	settle := func() { line("Thread.sleep(%d);", s.Wait) }
	uri := func() { line("Uri uri = Uri.parse(%s);", java(s.Data)) }

	if i > 0 && strings.HasPrefix(s.Kind, "start_") || i > 0 && s.Kind == "open_url" {
		line("// From Android 10 on this only works while the app is in front or was a moment ago.")
	}
	switch s.Kind {
	case "start_activity":
		intent()
		line("startActivity(intent);")
		settle()
	case "start_activity_for_result":
		w.incoming = true
		intent()
		line("startActivityForResult(intent, %d);", i+1)
		line("report(INCOMING.poll(%d, TimeUnit.MILLISECONDS)); // filled by onActivityResult", s.Wait)
	case "start_service":
		intent()
		start := "startService"
		if arg("foreground", "") == "true" {
			start = "startForegroundService"
		}
		line("ComponentName started = %s(intent);", start)
		line(`Log.i(TAG, "started " + started);`)
	case "bind_service":
		target := s
		if s.Args["what"] != nil || s.Args["code"] != nil {
			target.Extras = nil // they belong to the call
		}
		b.WriteString(w.intent("intent", &target))
		line("boolean found = bindService(intent, new ServiceConnection() {")
		line("    @Override\n            public void onServiceConnected(ComponentName name, IBinder binder) {")
		line("        try {\n                    Log.i(TAG, \"connected, interface \" + binder.getInterfaceDescriptor());")
		if s.Args["what"] != nil {
			line("            Message message = Message.obtain(null, %s, %s, %s);", arg("what", "0"), arg("arg1", "0"), arg("arg2", "0"))
			b.WriteString(indent(w.extras("data", "Bundle data = new Bundle();", bundlePut, s.Extras), 12))
			line("            message.setData(data);")
			line("            new Messenger(binder).send(message);")
		}
		if s.Args["code"] != nil {
			line("            Parcel data = Parcel.obtain(), reply = Parcel.obtain();")
			line("            data.writeInterfaceToken(binder.getInterfaceDescriptor());")
			for _, e := range s.Extras {
				line("            data.%s;", parcelPut(e))
			}
			line("            binder.transact(%s, data, reply, 0);", arg("code", "1"))
			line("            reply.readException();")
			line("            Log.i(TAG, \"the call went through, reply of \" + reply.dataAvail() + \" bytes\");")
		}
		line("        } catch (Exception e) {\n                    Log.e(TAG, \"the service refused\", e);\n                }\n            }\n")
		line("    @Override\n            public void onServiceDisconnected(ComponentName name) {\n            }\n        }, Context.BIND_AUTO_CREATE);")
		line(`Log.i(TAG, "bound: " + found);`)
	case "send_broadcast":
		intent()
		if arg("ordered", "true") == "false" {
			line("sendBroadcast(intent);")
			break
		}
		line("sendOrderedBroadcast(intent, null, new BroadcastReceiver() {")
		line("    @Override\n            public void onReceive(Context context, Intent i) {")
		line("        Log.i(TAG, \"delivered, result \" + getResultCode() + \", data \" + getResultData() + \", extras \" + getResultExtras(true));")
		line("    }\n        }, null, 0, null, null);")
	case "provider_query":
		uri()
		line("Cursor cursor = getContentResolver().query(uri, %s, %s, %s, %s);", strs("projection"), orNull("selection"), strs("selection_args"), orNull("sort"))
		line("Log.i(TAG, DatabaseUtils.dumpCursorToString(cursor));")
	case "provider_insert":
		uri()
		b.WriteString(w.extras("row", "ContentValues row = new ContentValues();", rowPut, s.Extras))
		line(`Log.i(TAG, "inserted " + getContentResolver().insert(uri, row));`)
	case "provider_call":
		uri()
		b.WriteString(w.extras("extras", "Bundle extras = new Bundle();", bundlePut, s.Extras))
		line("Bundle result = getContentResolver().call(uri, %s, %s, extras);", orNull("method"), orNull("arg"))
		line("if (result != null) for (String key : result.keySet()) Log.i(TAG, key + \" = \" + result.get(key));")
	case "provider_open_file":
		uri()
		if m := arg("mode", "r"); m != "r" {
			line("try (OutputStream out = getContentResolver().openOutputStream(uri, %s)) {", java(m))
			line("    out.write(%s.getBytes(\"UTF-8\"));\n        }", java(arg("text", "")))
			line(`Log.i(TAG, "written");`)
			break
		}
		line("read(getContentResolver().openInputStream(uri));")
	case "media_store_query":
		line("Uri uri = %s;", map[string]string{
			"files": `MediaStore.Files.getContentUri("external")`, "images": "MediaStore.Images.Media.EXTERNAL_CONTENT_URI",
			"video": "MediaStore.Video.Media.EXTERNAL_CONTENT_URI", "audio": "MediaStore.Audio.Media.EXTERNAL_CONTENT_URI",
			"downloads": "MediaStore.Downloads.EXTERNAL_CONTENT_URI",
		}[arg("collection", "files")])
		sel, args := orNull("selection"), strs("selection_args")
		if arg("owner", "") != "any" { // Android 10 and later
			own := "owner_package_name=?"
			if v := arg("selection", ""); v != "" {
				own += " AND (" + v + ")"
			}
			l, _ := s.Args["selection_args"].([]string)
			sel, args = java(own), javaArray(append([]string{s.Package}, l...))
		}
		cols := strs("projection")
		if cols == "null" {
			cols = javaArray([]string{"_id", "_display_name", "relative_path", "mime_type", "_size"})
		}
		line("Cursor cursor = getContentResolver().query(uri, %s, %s, %s, %s);", cols, sel, args, orNull("sort"))
		line("Log.i(TAG, DatabaseUtils.dumpCursorToString(cursor));")
		if arg("open", "") == "true" {
			line("for (int n = 0; n < 5 && cursor.moveToPosition(n); n++)")
			line("    read(getContentResolver().openInputStream(Uri.withAppendedPath(uri, cursor.getString(cursor.getColumnIndexOrThrow(\"_id\")))));")
		}
	case "read_file":
		line("File file = new File(%s);", java(arg("path", "")))
		line("if (file.isDirectory()) Log.i(TAG, Arrays.toString(file.list()));")
		line("else read(new FileInputStream(file));")
	case "open_url":
		line("// Opens in the browser, as if the user followed a link.")
		line("Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(%s));", java(s.Data))
		line("intent.addCategory(Intent.CATEGORY_BROWSABLE);")
		if s.Package != "" {
			line("intent.setPackage(%s);", java(s.Package))
		}
		line("startActivity(intent);")
		settle()
	case "overlay":
		w.overlay(&b, s, arg)
	case "wait_intent":
		w.incoming = true
		line("report(INCOMING.poll(%d, TimeUnit.MILLISECONDS));", s.Wait)
	case "sleep":
		settle()
	}
	return b.String()
}

func (w *javaWriter) overlay(b *strings.Builder, s step, arg func(k, def string) string) {
	flags := "WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE | WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN"
	fmt.Fprintf(b, "        // The user has to allow \"display over other apps\" for this app first.\n")
	why := "// Covers the app below; touches stay on this window."
	if arg("through", "true") == "true" {
		flags += " | WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE"
		why = "// Covers the app below, but touches pass through to it."
	}
	fmt.Fprintf(b, `        %s
        runOnUiThread(() -> {
            TextView cover = new TextView(this);
            cover.setText(%s);
            cover.setTextColor(Color.WHITE);
            cover.setBackgroundColor(Color.parseColor(%s));
            int w = getResources().getDisplayMetrics().widthPixels, h = getResources().getDisplayMetrics().heightPixels;
            WindowManager.LayoutParams p = new WindowManager.LayoutParams((int) (w * %s), (int) (h * %s),
                    WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY,
                    %s,
                    PixelFormat.TRANSLUCENT);
            p.gravity = Gravity.TOP | Gravity.START;
            p.x = (int) (w * %s);
            p.y = (int) (h * %s);
            p.alpha = %sf;
            getSystemService(WindowManager.class).addView(cover, p);
            %s
        });
        Thread.sleep(%d);
`, why, java(arg("text", "This window covers the app below")+"\n\n"+label), java(arg("color", "#263238")), arg("width", "1"), arg("height", "1"), flags,
		arg("x", "0"), arg("y", "0"), arg("alpha", "0.8"), map[bool]string{
			true:  "// It stays until this app ends.",
			false: fmt.Sprintf("cover.postDelayed(() -> getSystemService(WindowManager.class).removeView(cover), %d);", s.Wait),
		}[arg("keep", "") == "true"], map[bool]int{true: 300, false: s.Wait}[arg("keep", "") == "true"])
}

// intent writes the statements that build an intent in the variable v.
func (w *javaWriter) intent(v string, s *step) string {
	var b strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&b, "        "+v+"."+format+"\n", a...) }
	fmt.Fprintf(&b, "        Intent %s = new Intent();\n", v)
	switch {
	case s.Package == mobile.AttackerPackage && strings.HasSuffix(s.Class, ".HijackActivity"):
		line("setClass(PocActivity.this, Hijack.class);")
	case s.Package == mobile.AttackerPackage:
		line("setClass(PocActivity.this, PocActivity.class); // this app, so what it carries comes back here")
	case s.Class != "":
		line("setClassName(%s, %s);", java(s.Package), java(s.Class))
	case s.Package != "":
		line("setPackage(%s);", java(s.Package))
	}
	if s.Action != "" {
		line("setAction(%s);", java(s.Action))
	}
	switch {
	case s.Data != "" && s.MimeType != "":
		line("setDataAndType(Uri.parse(%s), %s);", java(s.Data), java(s.MimeType))
	case s.Data != "":
		line("setData(Uri.parse(%s));", java(s.Data))
	case s.MimeType != "":
		line("setType(%s);", java(s.MimeType))
	}
	for _, c := range s.Categories {
		line("addCategory(%s);", java(c))
	}
	if len(s.flagNames) > 0 {
		line("addFlags(Intent.%s);", strings.Join(s.flagNames, " | Intent."))
	}
	if c, ok := s.Args["clip"].(string); ok {
		line(`setClipData(ClipData.newRawUri("", Uri.parse(%s)));`, java(c))
	}
	b.WriteString(w.extras(v, "", intentPut, s.Extras))
	return b.String()
}

func intentPut(e extra, val string) string { return fmt.Sprintf("putExtra(%s, %s)", java(e.Name), val) }

func bundlePut(e extra, val string) string {
	m := map[string]string{"int": "putInt", "long": "putLong", "bool": "putBoolean", "uri": "putParcelable", "intent": "putParcelable", "string_array": "putStringArray"}[e.Type]
	return fmt.Sprintf("%s(%s, %s)", cmpOr(m, "putString"), java(e.Name), val)
}

func rowPut(e extra, val string) string {
	if e.Type == "uri" || e.Type == "string_array" || e.Type == "intent" {
		val = "String.valueOf(" + val + ")"
	}
	return fmt.Sprintf("put(%s, %s)", java(e.Name), val)
}

func parcelPut(e extra) string {
	v := javaValue(e, "")
	switch e.Type {
	case "int":
		return "writeInt(" + v + ")"
	case "long":
		return "writeLong(" + v + ")"
	case "bool":
		return "writeInt(" + map[string]string{"true": "1", "false": "0"}[v] + ")"
	case "string_array":
		return "writeStringArray(" + v + ")"
	}
	return "writeString(" + java(e.Value) + ")"
}

// extras writes the statements that put extras into the variable v.
func (w *javaWriter) extras(v, declare string, put func(extra, string) string, list []extra) string {
	var b strings.Builder
	if declare != "" {
		b.WriteString("        " + declare + "\n")
	}
	for i, e := range list {
		inner := fmt.Sprintf("%sInner%d", v, i+1)
		if e.Inner != nil {
			b.WriteString(w.intent(inner, e.Inner))
		}
		fmt.Fprintf(&b, "        %s.%s;\n", v, put(e, javaValue(e, inner)))
	}
	return b.String()
}

func javaValue(e extra, inner string) string {
	switch e.Type {
	case "int", "bool":
		return e.Value
	case "long":
		return e.Value + "L"
	case "uri":
		return "Uri.parse(" + java(e.Value) + ")"
	case "string_array":
		return javaArray(e.Values)
	case "intent":
		return inner
	}
	return java(e.Value)
}

func javaArray(l []string) string {
	q := make([]string, len(l))
	for i, s := range l {
		q[i] = java(s)
	}
	return "new String[]{" + strings.Join(q, ", ") + "}"
}

// java writes a Java string literal.
func java(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteRune('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 32 || r > 126:
			for _, u := range utf16.Encode([]rune{r}) {
				if u < 32 {
					fmt.Fprintf(&b, `\%03o`, u)
				} else {
					fmt.Fprintf(&b, `\u%04x`, u)
				}
			}
		default:
			b.WriteRune(r)
		}
	}
	return b.String() + `"`
}

// comment makes text safe inside a Java comment, where */ ends it and \u is still an escape.
func comment(s string) string {
	return strings.NewReplacer("*/", "* /", `\`, "/", "\n", " ", "\r", " ").Replace(s)
}

func indent(s string, n int) string {
	pad := strings.Repeat(" ", n)
	return pad + strings.TrimSuffix(strings.ReplaceAll(s, "\n", "\n"+pad), pad)
}

func writeXML(b *strings.Builder, n *node, depth int) {
	pad := strings.Repeat("    ", depth)
	b.WriteString(pad + "<" + n.name)
	if depth == 0 {
		b.WriteString(` xmlns:android="` + androidNS + `"`)
	}
	for _, a := range n.attrs {
		name, v := a.name, fmt.Sprint(a.value)
		if attrIDs[name] != 0 {
			name = "android:" + name
		}
		if a.name == "launchMode" && a.value == singleTop {
			v = "singleTop"
		}
		b.WriteString(" " + name + `="` + strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(v) + `"`)
	}
	if len(n.kids) == 0 {
		b.WriteString("/>\n")
		return
	}
	b.WriteString(">\n")
	for _, k := range n.kids {
		writeXML(b, k, depth+1)
	}
	b.WriteString(pad + "</" + n.name + ">\n")
}
