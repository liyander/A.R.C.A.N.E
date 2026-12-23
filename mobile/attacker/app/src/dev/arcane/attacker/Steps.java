package dev.arcane.attacker;

import android.content.BroadcastReceiver;
import android.content.ComponentName;
import android.content.ContentResolver;
import android.content.Context;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.ActivityInfo;
import android.content.pm.PackageManager;
import android.content.pm.ProviderInfo;
import android.content.pm.ResolveInfo;
import android.database.Cursor;
import android.graphics.Color;
import android.graphics.PixelFormat;
import android.graphics.Point;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Handler;
import android.os.IBinder;
import android.os.Looper;
import android.os.Message;
import android.os.Messenger;
import android.os.Parcel;
import android.os.ParcelFileDescriptor;
import android.provider.MediaStore;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.WindowManager;
import android.widget.TextView;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/** One step. call() returns whether it did what it set out to do; exceptions are reported by the Runner. */
final class Steps implements Callable<Boolean> {
    private static final List<View> OVERLAYS = new ArrayList<>();
    private static final Handler MAIN = new Handler(Looper.getMainLooper());

    /** Why call() returned false. */
    volatile String error = "";

    private final Runner run;
    private final Context ctx;
    private final int index;
    private final JSONObject s, args;
    private final String kind;
    private final long wait;
    private final Out out;

    Steps(Runner run, int index, JSONObject s, Out out) throws Exception {
        this.run = run;
        this.ctx = run.ctx;
        this.index = index;
        this.s = s;
        this.out = out;
        kind = s.getString("kind");
        wait = s.optLong("wait");
        args = s.has("args") ? s.getJSONObject("args") : new JSONObject();
    }

    @Override
    public Boolean call() throws Exception {
        switch (kind) {
            case "start_activity": return startActivity(intent());
            case "start_activity_for_result": return startForResult();
            case "start_service": return startService();
            case "bind_service": return bindService();
            case "send_broadcast": return sendBroadcast();
            case "provider_query": return query(uri(), list("projection"), args.optString("selection", null), list("selection_args"), args.optString("sort", null), false);
            case "provider_insert": return insert();
            case "provider_call": return providerCall();
            case "provider_open_file": return openFile();
            case "media_store_query": return mediaStore();
            case "read_file": return readFile();
            case "open_url": return openUrl();
            case "overlay": return overlay();
            case "wait_intent": return waitIntent();
            case "sleep": Thread.sleep(wait); return true;
            default: return fail("unknown step kind " + kind);
        }
    }

    private boolean fail(String why) {
        error = why;
        return false;
    }

    private boolean flag(String name, boolean def) {
        return args.has(name) ? Boolean.parseBoolean(args.optString(name)) : def;
    }

    private String[] list(String name) throws Exception {
        JSONArray a = args.optJSONArray(name);
        return a == null ? null : Intents.strings(a);
    }

    private int size(String name, int def) {
        return Integer.parseInt(args.optString(name, String.valueOf(def)));
    }

    /** Runs c on the main thread and passes its exception on. */
    private static <T> T ui(Callable<T> c) throws Exception {
        FutureTask<T> t = new FutureTask<>(c);
        MAIN.post(t);
        try {
            return t.get();
        } catch (ExecutionException e) {
            if (e.getCause() instanceof Exception) throw (Exception) e.getCause();
            throw e;
        }
    }

    // ---- activities and services ----

    /**
     * From Android 10 on, only an app that is in front may open activities; blocked starts fail silently. So the
     * test app returns to the front first: by itself if Android lets it, otherwise ARCANE opens it again.
     */
    void comeToFront() throws InterruptedException {
        boolean needed = kind.equals("start_activity") || kind.equals("start_activity_for_result") || kind.equals("start_service") || kind.equals("open_url");
        if (!needed || BaseActivity.front() != null) return;
        if (!flag("front", true)) {
            out.line("the test app was in the background for this step, as the scenario asks");
            return;
        }
        BaseActivity a = BaseActivity.any();
        if (a instanceof MainActivity) { // another window may sit in the other app's task, which must stay as it is
            try {
                a.startActivity(new Intent(a, MainActivity.class).addFlags(Intent.FLAG_ACTIVITY_REORDER_TO_FRONT | Intent.FLAG_ACTIVITY_SINGLE_TOP));
            } catch (RuntimeException e) { // ARCANE does it below
            }
            if (BaseActivity.awaitFront(1500)) return;
        }
        run.askForFront();
        if (BaseActivity.awaitFront(15000)) out.line("note: ARCANE brought the test app back to the front first, as a user opening it again would");
        else out.line("note: the test app could not get to the front, so Android may have blocked this step");
    }

    private Intent intent() throws Exception {
        Intent in = Intents.build(s);
        if (ctx.getPackageName().equals(s.optString("package"))) in.putExtra(Intents.OWN, true);
        return in;
    }

    private void describeActivity(Intent in) {
        ResolveInfo r = ctx.getPackageManager().resolveActivity(in, 0);
        ActivityInfo a = r == null ? null : r.activityInfo;
        if (a == null) out.line("no matching activity is visible to the test app");
        else out.line("target: " + a.packageName + "/" + a.name + (a.exported ? ", exported" : ", not exported")
                + (a.permission != null ? ", needs " + a.permission : ""));
    }

    private boolean startActivity(final Intent in) throws Exception {
        describeActivity(in);
        final BaseActivity from = BaseActivity.any();
        boolean inFront = BaseActivity.front() != null;
        int seen = BaseActivity.pauses();
        long t0 = System.nanoTime();
        ui(new Callable<Void>() {
            @Override
            public Void call() {
                if (from != null) from.startActivity(in);
                else ctx.startActivity(in.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
                return null;
            }
        });
        if (!inFront) {
            out.line("started from the background; Android reports no error when it blocks this, so check the screen");
            Thread.sleep(wait);
            return true;
        }
        if (!BaseActivity.awaitCovered(seen, 3000)) {
            out.line("Android accepted the start, but no window opened within 3 s");
            return true;
        }
        out.line("a window opened after " + (System.nanoTime() - t0) / 1000000 + " ms");
        Thread.sleep(wait);
        if (BaseActivity.front() != null && !ctx.getPackageName().equals(s.optString("package"))) out.line("it closed again within " + wait + " ms and the test app is back in front");
        return true;
    }

    private boolean startForResult() throws Exception {
        final Intent in = intent();
        describeActivity(in);
        final BaseActivity from = BaseActivity.any();
        if (from == null) return fail("the test app has no window to receive a result");
        ui(new Callable<Void>() {
            @Override
            public Void call() {
                from.startActivityForResult(in, 1000 + index);
                return null;
            }
        });
        BaseActivity.Result r = BaseActivity.awaitResult(1000 + index, wait);
        if (r == null) return fail("no result within " + wait + " ms (the activity started without an error)");
        out.line("result code: " + r.code + (r.code == -1 ? " (RESULT_OK)" : r.code == 0 ? " (RESULT_CANCELED)" : ""));
        if (r.data == null) out.line("no data came back");
        else {
            Intents.describe(out, "", r.data);
            openHandedOver(r.data);
        }
        return true;
    }

    private boolean startService() throws Exception {
        Intent in = intent();
        ComponentName c = flag("foreground", false) && Build.VERSION.SDK_INT >= 26 ? ctx.startForegroundService(in) : ctx.startService(in);
        if (c == null) return fail("no such service, or it is not visible to the test app");
        out.line("started " + c.flattenToShortString());
        return true;
    }

    private boolean bindService() throws Exception {
        final CountDownLatch done = new CountDownLatch(1);
        final IBinder[] got = new IBinder[1];
        ServiceConnection sc = new ServiceConnection() {
            @Override
            public void onServiceConnected(ComponentName n, IBinder b) {
                got[0] = b;
                out.line("connected to " + n.flattenToShortString());
                done.countDown();
            }

            @Override
            public void onServiceDisconnected(ComponentName n) {
                out.line("the service disconnected");
            }

            @Override
            public void onNullBinding(ComponentName n) {
                out.line(n.flattenToShortString() + " started, but its onBind returned null");
                done.countDown();
            }
        };
        Intent in = intent();
        if (args.has("what") || args.has("code")) in.replaceExtras((Bundle) null); // they belong to the call, not to the intent
        try {
            if (!ctx.bindService(in, sc, Context.BIND_AUTO_CREATE)) return fail("bindService returned false: no such service, not visible, or not allowed");
            if (!done.await(wait, TimeUnit.MILLISECONDS)) return fail("the service did not connect within " + wait + " ms");
            if (got[0] == null) return true;
            String iface = got[0].getInterfaceDescriptor();
            out.line("interface: " + iface);
            if (args.has("what")) return message(got[0]);
            if (args.has("code")) return transact(got[0], iface);
            return true;
        } finally {
            try {
                ctx.unbindService(sc);
            } catch (IllegalArgumentException e) { // was never bound
            }
        }
    }

    /** Sends a Message to a Messenger service; the extras are its data. Reports a reply if one comes. */
    private boolean message(IBinder b) throws Exception {
        final CountDownLatch replied = new CountDownLatch(1);
        Message m = Message.obtain(null, size("what", 0), size("arg1", 0), size("arg2", 0));
        m.setData(Intents.extras(s));
        m.replyTo = new Messenger(new Handler(Looper.getMainLooper()) {
            @Override
            public void handleMessage(Message r) {
                out.line("reply: what=" + r.what + " arg1=" + r.arg1 + " arg2=" + r.arg2);
                try {
                    if (r.obj != null) out.line("reply object: " + Intents.text(r.obj));
                    Intents.describe(out, "  ", r.getData());
                } catch (Throwable t) {
                    out.line("the reply could not be read: " + Out.error(t));
                }
                replied.countDown();
            }
        });
        new Messenger(b).send(m);
        out.line("message " + m.what + " was delivered");
        if (!replied.await(Math.min(wait, 5000), TimeUnit.MILLISECONDS)) out.line("no reply came");
        return true;
    }

    /** Calls one AIDL method by its transaction code; the extras are its parameters, in order. */
    private boolean transact(IBinder b, String iface) throws Exception {
        Parcel data = Parcel.obtain(), reply = Parcel.obtain();
        try {
            if (iface != null && !iface.isEmpty()) data.writeInterfaceToken(iface);
            JSONArray x = s.optJSONArray("extras");
            for (int i = 0; x != null && i < x.length(); i++) {
                JSONObject e = x.getJSONObject(i);
                String type = e.getString("type");
                if (type.equals("int")) data.writeInt(Integer.parseInt(e.getString("value")));
                else if (type.equals("long")) data.writeLong(Long.parseLong(e.getString("value")));
                else if (type.equals("bool")) data.writeInt(Boolean.parseBoolean(e.getString("value")) ? 1 : 0);
                else if (type.equals("string_array")) data.writeStringArray(Intents.strings(e.getJSONArray("values")));
                else if (type.equals("string")) data.writeString(e.optString("value"));
                else return fail("a transaction cannot carry a parameter of type " + type);
            }
            boolean known = b.transact(size("code", 1), data, reply, 0);
            if (!known) return fail("the service does not know transaction " + size("code", 1));
            if (reply.dataSize() == 0) {
                out.line("the call went through and returned nothing");
                return true;
            }
            reply.readException(); // a refusal by the service is thrown here
            int at = reply.dataPosition(), n = reply.dataAvail();
            out.line("the call went through; the reply has " + n + " bytes of data");
            if (n >= 4) out.line("as int: " + reply.readInt());
            reply.setDataPosition(at);
            String str = n >= 4 ? reply.readString() : null;
            if (str != null && !str.isEmpty()) out.line("as string: " + Out.cut(str, 2000));
            return true;
        } finally {
            data.recycle();
            reply.recycle();
        }
    }

    private boolean sendBroadcast() throws Exception {
        final Intent in = intent();
        // Android drops a broadcast that a receiver may not get without telling the sender, so work that out here.
        List<ResolveInfo> match = ctx.getPackageManager().queryBroadcastReceivers(in, 0);
        boolean reaches = false;
        for (ResolveInfo r : match) {
            ActivityInfo a = r.activityInfo;
            boolean may = a.permission == null || ctx.checkSelfPermission(a.permission) == PackageManager.PERMISSION_GRANTED;
            reaches |= a.packageName.equals(ctx.getPackageName()) || a.exported && may;
            out.line("receiver: " + a.packageName + "/" + a.name + (a.exported ? ", exported" : ", not exported")
                    + (a.permission != null ? ", needs " + a.permission + (may ? " (held)" : " (not held)") : ""));
        }
        String refused = match.isEmpty() ? "no receiver in a manifest matches, or it is not visible to the test app"
                : "the receivers in the manifest are not exported or need a permission the test app does not hold";
        if (!reaches && s.has("class")) return fail("Android does not deliver this: " + refused);
        if (!reaches) out.line(refused + "; only a receiver registered at run time can get this");
        if (!flag("ordered", true)) {
            ctx.sendBroadcast(in);
            out.line("sent");
            return true;
        }
        final CountDownLatch done = new CountDownLatch(1);
        ctx.sendOrderedBroadcast(in, null, new BroadcastReceiver() {
            @Override
            public void onReceive(Context c, Intent i) {
                out.line("Android finished the broadcast; result code " + getResultCode() + (getResultData() != null ? ", data " + Out.cut(getResultData(), 2000) : ""));
                Intents.describe(out, "  ", getResultExtras(false));
                done.countDown();
            }
        }, MAIN, 0, null, null);
        if (!done.await(wait, TimeUnit.MILLISECONDS)) return fail("sent, but the receivers did not finish within " + wait + " ms");
        return true;
    }

    private boolean openUrl() throws Exception {
        PackageManager pm = ctx.getPackageManager();
        String browser = s.optString("package");
        if (browser.isEmpty()) {
            // An address nobody claims tells which app is the browser.
            Intent probe = new Intent(Intent.ACTION_VIEW, Uri.parse("https://arcane.invalid/")).addCategory(Intent.CATEGORY_BROWSABLE);
            ResolveInfo r = pm.resolveActivity(probe, PackageManager.MATCH_DEFAULT_ONLY);
            if (r == null || r.activityInfo.packageName.equals("android")) { // none is the default yet
                List<ResolveInfo> all = pm.queryIntentActivities(probe, PackageManager.MATCH_DEFAULT_ONLY);
                r = all.isEmpty() ? null : all.get(0);
            }
            if (r == null) return fail("the device has no browser");
            browser = r.activityInfo.packageName;
        }
        out.line("browser: " + browser);
        return startActivity(new Intent(Intent.ACTION_VIEW, uri()).addCategory(Intent.CATEGORY_BROWSABLE).setPackage(browser).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
    }

    // ---- data ----

    private Uri uri() throws Exception {
        return Uri.parse(s.getString("data"));
    }

    /** Says whose provider it is, and refuses one that belongs to an app the scenario does not name. */
    private Uri provider(Uri u) {
        String a = u.getAuthority();
        if (a != null) a = a.substring(a.lastIndexOf('@') + 1);
        ProviderInfo p = a == null ? null : ctx.getPackageManager().resolveContentProvider(a, 0);
        if (p == null) {
            out.line("no provider for " + a + " is visible to the test app");
            return u;
        }
        if (!a.equals(MediaStore.AUTHORITY) && !run.packages.contains(p.packageName) && !p.packageName.equals(ctx.getPackageName()))
            throw new IllegalStateException("out of scope: " + a + " belongs to " + p.packageName + ", which this scenario does not name");
        out.line("provider: " + p.packageName + "/" + p.name + (p.exported ? ", exported" : ", not exported")
                + (p.readPermission != null ? ", reading needs " + p.readPermission : "")
                + (p.writePermission != null ? ", writing needs " + p.writePermission : "")
                + (p.grantUriPermissions ? ", grants URI permissions" : ""));
        return u;
    }

    private boolean query(Uri u, String[] projection, String where, String[] whereArgs, String sort, boolean open) throws Exception {
        provider(u);
        Cursor c = ctx.getContentResolver().query(u, projection, where, whereArgs, sort);
        if (c == null) return fail("the provider returned no cursor");
        try {
            StringBuilder cols = new StringBuilder();
            for (String n : c.getColumnNames()) cols.append(cols.length() > 0 ? " | " : "").append(n);
            out.line(c.getCount() + " row(s); columns: " + cols);
            int max = size("max", 50), id = c.getColumnIndex("_id"), opened = 0;
            for (int row = 0; row < max && c.moveToNext(); row++) {
                StringBuilder sb = new StringBuilder();
                for (int i = 0; i < c.getColumnCount(); i++) sb.append(i > 0 ? " | " : "").append(cell(c, i));
                out.line(sb.toString());
                if (open && id >= 0 && opened++ < 5) {
                    try {
                        read(Uri.withAppendedPath(u, c.getString(id)), 1 << 20, 200);
                    } catch (Exception e) {
                        out.line("  opening it failed: " + Out.error(e));
                    }
                }
            }
            if (c.getCount() > max) out.line("(" + (c.getCount() - max) + " more rows)");
        } finally {
            c.close();
        }
        return true;
    }

    private static String cell(Cursor c, int i) {
        switch (c.getType(i)) {
            case Cursor.FIELD_TYPE_NULL: return "NULL";
            case Cursor.FIELD_TYPE_BLOB: return "blob of " + c.getBlob(i).length + " bytes " + Out.hex(c.getBlob(i), 32);
            default: return Out.cut(c.getString(i), 1000);
        }
    }

    private boolean insert() throws Exception {
        Uri r = ctx.getContentResolver().insert(provider(uri()), Intents.values(s));
        if (r == null) return fail("the provider returned no address for the new row");
        out.line("inserted: " + r);
        return true;
    }

    private boolean providerCall() throws Exception {
        Bundle r = ctx.getContentResolver().call(provider(uri()), args.getString("method"), args.optString("arg", null), Intents.extras(s));
        if (r == null) {
            out.line("the call went through and returned nothing");
            return true;
        }
        out.line("the call returned:");
        Intents.describe(out, "  ", r);
        return true;
    }

    private void read(Uri u, int max, int preview) throws Exception {
        InputStream in = ctx.getContentResolver().openInputStream(u);
        if (in == null) throw new IOException("the provider returned no file");
        try {
            out.stream(in, max, preview);
        } finally {
            in.close();
        }
    }

    private boolean openFile() throws Exception {
        Uri u = provider(uri());
        String mode = args.optString("mode", "r");
        if (mode.equals("r")) {
            read(u, size("max", 1 << 20), size("preview", 1000));
            return true;
        }
        byte[] text = args.getString("text").getBytes("UTF-8");
        ParcelFileDescriptor fd = ctx.getContentResolver().openFileDescriptor(u, mode);
        if (fd == null) return fail("the provider returned no file");
        FileOutputStream f = new ParcelFileDescriptor.AutoCloseOutputStream(fd);
        try {
            f.write(text);
        } finally {
            f.close();
        }
        out.line("wrote " + text.length + " bytes");
        return true;
    }

    /** An intent can carry a file of the other app with permission to read it: read it to prove that. */
    private void openHandedOver(Intent in) {
        Uri u = in.getData();
        if (u == null && in.getClipData() != null && in.getClipData().getItemCount() > 0) u = in.getClipData().getItemAt(0).getUri();
        if (u == null || !ContentResolver.SCHEME_CONTENT.equals(u.getScheme()) || !flag("open", true)) return;
        try {
            out.line("opening " + u);
            read(provider(u), size("max", 1 << 20), size("preview", 1000));
        } catch (Exception e) {
            out.line("it cannot be read: " + Out.error(e));
        }
    }

    private boolean mediaStore() throws Exception {
        String what = args.optString("collection", "files"), where = args.optString("selection", null);
        Uri u;
        switch (what) {
            case "images": u = MediaStore.Images.Media.EXTERNAL_CONTENT_URI; break;
            case "video": u = MediaStore.Video.Media.EXTERNAL_CONTENT_URI; break;
            case "audio": u = MediaStore.Audio.Media.EXTERNAL_CONTENT_URI; break;
            case "downloads": u = Uri.parse("content://media/external/downloads"); break;
            default: u = MediaStore.Files.getContentUri("external");
        }
        String[] cols = list("projection"), wargs = list("selection_args");
        boolean modern = Build.VERSION.SDK_INT >= 29;
        if (cols == null) cols = modern ? new String[]{"_id", "_display_name", "relative_path", "mime_type", "_size", "owner_package_name"}
                : new String[]{"_id", "_data", "mime_type", "_size"};
        if (modern && !args.optString("owner").equals("any")) {
            where = "owner_package_name=?" + (where == null ? "" : " AND (" + where + ")");
            String[] a = new String[1 + (wargs == null ? 0 : wargs.length)];
            a[0] = s.getString("package");
            for (int i = 1; i < a.length; i++) a[i] = wargs[i - 1];
            wargs = a;
        }
        return query(u, cols, where, wargs, args.optString("sort", null), flag("open", false));
    }

    private boolean readFile() throws Exception {
        File f = new File(args.getString("path"));
        if (f.isDirectory()) {
            File[] all = f.listFiles();
            if (all == null) return fail("the directory cannot be listed");
            out.line(all.length + " entries");
            for (File x : all) out.line((x.isDirectory() ? "dir  " : x.length() + "  ") + x.getName());
            return true;
        }
        InputStream in = new FileInputStream(f);
        try {
            out.stream(in, size("max", 1 << 20), size("preview", 1000));
        } finally {
            in.close();
        }
        return true;
    }

    // ---- interaction ----

    private boolean waitIntent() throws Exception {
        Caught c = Caught.take(wait);
        if (c == null) return fail("no intent arrived within " + wait + " ms");
        out.line(c.how);
        if (c.intent != null) {
            Intents.describe(out, "", c.intent);
            openHandedOver(c.intent);
        }
        return true;
    }

    /** Draws a labelled window over whatever is in front. By default touches pass through to the app below. */
    private boolean overlay() throws Exception {
        final AtomicInteger touches = new AtomicInteger();
        final boolean through = flag("through", true);
        final WindowManager wm = (WindowManager) ctx.getSystemService(Context.WINDOW_SERVICE);
        final View v = ui(new Callable<View>() {
            @Override
            public View call() {
                Point p = new Point();
                wm.getDefaultDisplay().getRealSize(p);
                TextView v = new TextView(ctx);
                v.setText(args.optString("text", "This window covers the app below") + "\n\nARCANE test app");
                v.setTextColor(Color.WHITE);
                v.setTextSize(18);
                v.setGravity(Gravity.CENTER);
                v.setBackgroundColor(Color.parseColor(args.optString("color", "#263238")));
                v.setOnTouchListener(new View.OnTouchListener() {
                    @Override
                    public boolean onTouch(View w, MotionEvent e) {
                        if (e.getAction() == MotionEvent.ACTION_DOWN || e.getAction() == MotionEvent.ACTION_OUTSIDE) touches.incrementAndGet();
                        return true;
                    }
                });
                WindowManager.LayoutParams lp = new WindowManager.LayoutParams(
                        Build.VERSION.SDK_INT >= 26 ? WindowManager.LayoutParams.TYPE_APPLICATION_OVERLAY : WindowManager.LayoutParams.TYPE_PHONE,
                        WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE | WindowManager.LayoutParams.FLAG_NOT_TOUCH_MODAL
                                | WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN | WindowManager.LayoutParams.FLAG_WATCH_OUTSIDE_TOUCH
                                | (through ? WindowManager.LayoutParams.FLAG_NOT_TOUCHABLE : 0),
                        PixelFormat.TRANSLUCENT);
                lp.setTitle("ARCANE test app");
                lp.gravity = Gravity.TOP | Gravity.START;
                lp.x = (int) (p.x * args.optDouble("x", 0));
                lp.y = (int) (p.y * args.optDouble("y", 0));
                lp.width = (int) (p.x * args.optDouble("width", 1));
                lp.height = (int) (p.y * args.optDouble("height", 1));
                lp.alpha = (float) args.optDouble("alpha", 0.8);
                wm.addView(v, lp); // throws BadTokenException without the permission
                return v;
            }
        });
        synchronized (OVERLAYS) {
            OVERLAYS.add(v);
        }
        Thread.sleep(300);
        if (!v.isAttachedToWindow()) return fail("Android did not show the window");
        out.line("the window is shown; touches " + (through ? "pass through to the app below" : "stay on it"));
        if (flag("keep", false)) {
            out.line("it stays until the scenario ends");
            return true;
        }
        try {
            Thread.sleep(wait);
        } finally {
            removeOverlays(run);
        }
        out.line("shown for " + wait + " ms; " + touches + " touch(es) seen meanwhile");
        return true;
    }

    static void removeOverlays(Runner run) {
        final WindowManager wm = (WindowManager) run.ctx.getSystemService(Context.WINDOW_SERVICE);
        final List<View> all;
        synchronized (OVERLAYS) {
            all = new ArrayList<>(OVERLAYS);
            OVERLAYS.clear();
        }
        MAIN.post(new Runnable() {
            @Override
            public void run() {
                for (View v : all) {
                    try {
                        wm.removeView(v);
                    } catch (RuntimeException e) { // already gone
                    }
                }
            }
        });
    }
}
