package dev.arcane.attacker;

import android.Manifest;
import android.content.Context;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.os.StrictMode;
import android.provider.Settings;
import android.util.Log;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * Runs the scenario in assets/scenario.json: its steps in order, each with its own time limit. After every step
 * it writes files/results.json (which ARCANE reads) and the log tag ARCANE-ATTACKER. If Android ends the process
 * in between, opening the app again carries on with the next step.
 */
final class Runner implements Runnable {
    private static final String TAG = "ARCANE-ATTACKER";
    private static Runner current;

    final Context ctx;
    /** The packages the scenario names. Nothing else is touched. */
    final Set<String> packages;
    private final JSONObject scenario;
    private final JSONArray steps;
    private final File file;
    private final Handler main = new Handler(Looper.getMainLooper());
    private final ExecutorService pool = Executors.newCachedThreadPool();

    private JSONArray results = new JSONArray();
    private String state = "running";
    private int begun = -1, front;

    /** Starts or resumes the scenario. Without fresh, only a scenario that is already under way resumes. */
    static synchronized void start(Context c, boolean fresh) {
        if (current != null) return;
        try {
            Context app = c.getApplicationContext();
            File f = new File(app.getFilesDir(), "results.json");
            if (!fresh && !f.exists()) return;
            current = new Runner(app, f);
            new Thread(current, "scenario").start();
        } catch (Exception e) {
            Log.e(TAG, "cannot start: " + Out.error(e));
        }
    }

    static synchronized Runner current() {
        return current;
    }

    private Runner(Context app, File f) throws IOException, JSONException {
        ctx = app;
        file = f;
        InputStream in = app.getAssets().open("scenario.json");
        scenario = new JSONObject(readAll(in));
        steps = scenario.getJSONArray("steps");
        packages = new HashSet<>(Arrays.asList(Intents.strings(scenario.getJSONArray("packages"))));
        if (f.exists()) {
            JSONObject old = new JSONObject(readAll(new FileInputStream(f)));
            if (old.optString("run").equals(scenario.optString("run"))) {
                results = old.getJSONArray("results");
                state = old.getString("state");
                begun = old.getInt("begun");
                front = old.getInt("front");
            }
        }
        // Any app can switch off this check on itself, so file:// links in intents are fair game.
        StrictMode.setVmPolicy(new StrictMode.VmPolicy.Builder().build());
    }

    private static String readAll(InputStream in) throws IOException {
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            for (int n; (n = in.read(buf)) >= 0; ) out.write(buf, 0, n);
            return out.toString("UTF-8");
        } finally {
            in.close();
        }
    }

    @Override
    public void run() {
        try {
            if (state.equals("done")) return;
            CatchReceiver receiver = new CatchReceiver();
            boolean registered = register(receiver);
            save();
            BaseActivity.awaitFront(5000);
            while (results.length() < steps.length()) {
                int i = results.length();
                JSONObject s = steps.getJSONObject(i);
                boolean again = begun == i;
                if (again && !s.getString("kind").equals("wait_intent")) {
                    finish(i, s, false, "the test app's process ended during this step", "");
                    continue;
                }
                begun = i;
                save();
                step(i, s);
            }
            if (registered) ctx.unregisterReceiver(receiver);
        } catch (Throwable t) {
            Log.e(TAG, "scenario stopped: " + Out.error(t));
        }
        Steps.removeOverlays(this);
        state = "done";
        save();
        refresh();
    }

    /** Broadcast filters live only as long as the scenario: nothing in the manifest wakes the app up. */
    private boolean register(CatchReceiver r) throws Exception {
        JSONArray filters = scenario.optJSONArray("receiver_filters");
        for (int i = 0; filters != null && i < filters.length(); i++) {
            IntentFilter f = Intents.filter(filters.getJSONObject(i));
            if (Build.VERSION.SDK_INT >= 33) ctx.registerReceiver(r, f, Context.RECEIVER_EXPORTED);
            else ctx.registerReceiver(r, f);
        }
        return filters != null && filters.length() > 0;
    }

    private void step(int i, JSONObject s) throws Exception {
        final Out out = new Out();
        final Steps job = new Steps(this, i, s, out);
        long limit = s.getLong("timeout");
        boolean ok = false;
        String error = "";
        Future<Boolean> f = null;
        try {
            job.comeToFront();
            f = pool.submit(job);
            ok = f.get(limit, TimeUnit.MILLISECONDS);
            error = job.error;
        } catch (TimeoutException e) {
            f.cancel(true);
            error = "timeout: the step did not finish within " + limit + " ms";
        } catch (ExecutionException e) {
            error = Out.error(e.getCause());
        }
        finish(i, s, ok, error, out.toString());
    }

    private void finish(int i, JSONObject s, boolean ok, String error, String output) throws JSONException {
        JSONObject r = new JSONObject();
        r.put("index", i).put("kind", s.getString("kind")).put("ok", ok);
        if (!error.isEmpty()) r.put("error", error);
        if (!output.isEmpty()) r.put("output", output);
        synchronized (this) {
            results.put(r);
        }
        save();
        Log.i(TAG, Out.cut(r.toString(), 3500));
        refresh();
    }

    /** Asks ARCANE to open the app again, like a user going back to it. */
    void askForFront() {
        synchronized (this) {
            front++;
        }
        save();
    }

    /** Replaces the file in one move, so a reader never sees half of it. */
    private synchronized void save() {
        File tmp = new File(file.getPath() + ".tmp");
        try {
            JSONArray missing = new JSONArray();
            for (String p : Intents.strings(scenario.optJSONArray("permissions"))) if (!holds(p)) missing.put(p);
            JSONObject o = new JSONObject().put("run", scenario.optString("run")).put("state", state).put("begun", begun)
                    .put("front", front).put("sdk", Build.VERSION.SDK_INT).put("not_granted", missing).put("results", results);
            FileOutputStream f = new FileOutputStream(tmp);
            try {
                f.write(o.toString().getBytes("UTF-8"));
            } finally {
                f.close();
            }
            if (!tmp.renameTo(file)) Log.e(TAG, "cannot replace " + file);
        } catch (Exception e) {
            Log.e(TAG, "cannot write the results: " + Out.error(e));
        }
    }

    private boolean holds(String permission) {
        if (permission.equals(Manifest.permission.SYSTEM_ALERT_WINDOW)) return Settings.canDrawOverlays(ctx);
        if (permission.equals("android.permission.MANAGE_EXTERNAL_STORAGE"))
            return Build.VERSION.SDK_INT >= 30 && Environment.isExternalStorageManager();
        return ctx.checkSelfPermission(permission) == PackageManager.PERMISSION_GRANTED;
    }

    private void refresh() {
        main.post(new Runnable() {
            @Override
            public void run() {
                BaseActivity a = BaseActivity.any();
                if (a instanceof MainActivity) ((MainActivity) a).refresh();
            }
        });
    }

    synchronized String summary() {
        StringBuilder sb = new StringBuilder("Security test harness. Scenario: ").append(scenario.optString("name"));
        for (int i = 0; i < steps.length(); i++) {
            JSONObject s = steps.optJSONObject(i), r = results.optJSONObject(i);
            sb.append("\n\n").append(i + 1).append(". ").append(s.optString("kind")).append(' ').append(s.optString("package"));
            if (r != null) sb.append(r.optBoolean("ok") ? "\n   done" : "\n   " + Out.cut(r.optString("error"), 200));
            else if (i == begun) sb.append("\n   running");
        }
        return sb.toString();
    }
}
