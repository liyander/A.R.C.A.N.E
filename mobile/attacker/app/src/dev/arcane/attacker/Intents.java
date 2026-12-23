package dev.arcane.attacker;

import android.content.ClipData;
import android.content.ContentValues;
import android.content.Intent;
import android.content.IntentFilter;
import android.net.Uri;
import android.os.Bundle;
import android.os.PatternMatcher;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.lang.reflect.Array;
import java.util.Collection;

/** Builds intents, bundles and filters from the scenario, and describes the ones that come back. */
final class Intents {
    /** Marks intents the test app sends to its own activities, so they are not reported as caught. */
    static final String OWN = "dev.arcane.attacker.OWN_STEP";

    private Intents() {}

    static Intent build(JSONObject s) throws JSONException {
        Intent in = new Intent();
        String pkg = s.optString("package"), cls = s.optString("class");
        if (s.has("action")) in.setAction(s.getString("action"));
        Uri data = s.has("data") ? Uri.parse(s.getString("data")) : null;
        String type = s.has("mime_type") ? s.getString("mime_type") : null;
        if (data != null || type != null) in.setDataAndType(data, type);
        for (String c : strings(s.optJSONArray("categories"))) in.addCategory(c);
        in.setFlags((int) s.optLong("flags"));
        if (!cls.isEmpty()) in.setClassName(pkg, cls);
        else if (!pkg.isEmpty()) in.setPackage(pkg);
        JSONObject args = s.optJSONObject("args");
        if (args != null && args.has("clip")) in.setClipData(ClipData.newRawUri("", Uri.parse(args.getString("clip"))));
        Bundle extras = extras(s);
        if (!extras.isEmpty()) in.putExtras(extras);
        return in;
    }

    static Bundle extras(JSONObject s) throws JSONException {
        Bundle b = new Bundle();
        JSONArray list = s.optJSONArray("extras");
        for (int i = 0; list != null && i < list.length(); i++) {
            JSONObject e = list.getJSONObject(i);
            String name = e.getString("name"), type = e.getString("type");
            if (type.equals("int")) b.putInt(name, Integer.parseInt(e.getString("value")));
            else if (type.equals("long")) b.putLong(name, Long.parseLong(e.getString("value")));
            else if (type.equals("bool")) b.putBoolean(name, Boolean.parseBoolean(e.getString("value")));
            else if (type.equals("uri")) b.putParcelable(name, Uri.parse(e.getString("value")));
            else if (type.equals("string_array")) b.putStringArray(name, strings(e.getJSONArray("values")));
            else if (type.equals("intent")) b.putParcelable(name, build(e.getJSONObject("inner")));
            else b.putString(name, e.optString("value"));
        }
        return b;
    }

    static ContentValues values(JSONObject s) throws JSONException {
        ContentValues v = new ContentValues();
        Bundle b = extras(s);
        for (String k : b.keySet()) {
            Object o = b.get(k);
            if (o instanceof Integer) v.put(k, (Integer) o);
            else if (o instanceof Long) v.put(k, (Long) o);
            else if (o instanceof Boolean) v.put(k, (Boolean) o);
            else v.put(k, String.valueOf(o));
        }
        return v;
    }

    static IntentFilter filter(JSONObject f) throws Exception {
        IntentFilter out = new IntentFilter();
        for (String a : strings(f.optJSONArray("actions"))) out.addAction(a);
        for (String c : strings(f.optJSONArray("categories"))) out.addCategory(c);
        for (String x : strings(f.optJSONArray("schemes"))) out.addDataScheme(x);
        for (String h : strings(f.optJSONArray("hosts"))) out.addDataAuthority(h, null);
        for (String p : strings(f.optJSONArray("paths"))) out.addDataPath(p, PatternMatcher.PATTERN_PREFIX);
        for (String m : strings(f.optJSONArray("mime_types"))) out.addDataType(m);
        out.setPriority(f.optInt("priority"));
        return out;
    }

    static String[] strings(JSONArray a) throws JSONException {
        String[] out = new String[a == null ? 0 : a.length()];
        for (int i = 0; i < out.length; i++) out[i] = a.getString(i);
        return out;
    }

    // ---- describing what came back ----

    static void describe(Out out, String indent, Intent in) {
        if (in == null) {
            out.line(indent + "no intent");
            return;
        }
        if (in.getAction() != null) out.line(indent + "action: " + in.getAction());
        if (in.getDataString() != null) out.line(indent + "data: " + in.getDataString());
        if (in.getType() != null) out.line(indent + "type: " + in.getType());
        if (in.getCategories() != null) out.line(indent + "categories: " + in.getCategories());
        if (in.getComponent() != null) out.line(indent + "component: " + in.getComponent().flattenToShortString());
        if (in.getFlags() != 0) out.line(indent + "flags: 0x" + Integer.toHexString(in.getFlags()) + grants(in));
        ClipData clip = in.getClipData();
        for (int i = 0; clip != null && i < clip.getItemCount() && i < 10; i++) {
            ClipData.Item it = clip.getItemAt(i);
            out.line(indent + "clip " + i + ": " + (it.getUri() != null ? it.getUri() : it.getText()));
        }
        try {
            describe(out, indent, in.getExtras());
        } catch (Throwable t) { // extras of a class only the other app has
            out.line(indent + "extras could not be read: " + Out.error(t));
        }
    }

    static void describe(Out out, String indent, Bundle b) {
        if (b == null) return;
        for (String k : b.keySet()) {
            if (k.equals(OWN)) continue;
            Object v;
            try {
                v = b.get(k);
            } catch (Throwable t) {
                out.line(indent + "extra " + k + " could not be read: " + Out.error(t));
                continue;
            }
            if (v instanceof Intent && indent.length() < 8) {
                out.line(indent + "extra " + k + " (Intent):");
                describe(out, indent + "  ", (Intent) v);
            } else if (v instanceof Bundle && indent.length() < 8) {
                out.line(indent + "extra " + k + " (Bundle):");
                describe(out, indent + "  ", (Bundle) v);
            } else {
                out.line(indent + "extra " + k + " (" + (v == null ? "null" : v.getClass().getSimpleName()) + ") = " + text(v));
            }
        }
    }

    static String text(Object v) {
        if (v == null) return "null";
        if (v instanceof byte[]) return Out.preview((byte[]) v, ((byte[]) v).length, 500);
        if (v instanceof Collection) v = ((Collection<?>) v).toArray();
        if (!v.getClass().isArray()) return Out.cut(String.valueOf(v), 2000);
        StringBuilder sb = new StringBuilder("[");
        int n = Array.getLength(v);
        for (int i = 0; i < n && sb.length() < 2000; i++) sb.append(i > 0 ? ", " : "").append(Array.get(v, i));
        return Out.cut(sb.append("]").toString(), 2000);
    }

    private static String grants(Intent in) {
        String s = "";
        if ((in.getFlags() & Intent.FLAG_GRANT_READ_URI_PERMISSION) != 0) s += " grants read";
        if ((in.getFlags() & Intent.FLAG_GRANT_WRITE_URI_PERMISSION) != 0) s += " grants write";
        if ((in.getFlags() & Intent.FLAG_GRANT_PERSISTABLE_URI_PERMISSION) != 0) s += " persistable";
        return s;
    }
}
