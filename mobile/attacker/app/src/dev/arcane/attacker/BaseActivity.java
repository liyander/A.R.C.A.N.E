package dev.arcane.attacker;

import android.app.Activity;
import android.content.Intent;
import android.os.Bundle;
import android.view.Gravity;
import android.widget.ScrollView;
import android.widget.TextView;

import java.util.HashMap;
import java.util.Map;

/**
 * What the test app's windows share: plain visible text under the label "ARCANE test app", knowledge of
 * which of them is in front (Android only lets an app start activities from there), and activity results.
 */
abstract class BaseActivity extends Activity {
    static final class Result {
        int code;
        Intent data;
    }

    private static final Object LOCK = new Object();
    private static final Map<Integer, Result> RESULTS = new HashMap<>();
    private static BaseActivity resumed, last;
    private static int pauses;

    private TextView view;

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        view = new TextView(this);
        view.setTextSize(15);
        view.setGravity(Gravity.START);
        view.setPadding(32, 32, 32, 32);
        view.setTextIsSelectable(true);
        ScrollView sv = new ScrollView(this);
        sv.setFitsSystemWindows(true);
        sv.addView(view);
        setTitle("ARCANE test app");
        setContentView(sv);
        synchronized (LOCK) {
            last = this;
        }
    }

    final void show(String s) {
        view.setText("ARCANE test app\n\n" + s);
    }

    @Override
    protected void onResume() {
        super.onResume();
        synchronized (LOCK) {
            resumed = last = this;
            LOCK.notifyAll();
        }
    }

    @Override
    protected void onPause() {
        synchronized (LOCK) {
            if (resumed == this) resumed = null;
            pauses++;
            LOCK.notifyAll();
        }
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        synchronized (LOCK) {
            if (last == this) last = null;
        }
        super.onDestroy();
    }

    @Override
    protected void onActivityResult(int request, int code, Intent data) {
        Result r = new Result();
        r.code = code;
        r.data = data;
        synchronized (LOCK) {
            RESULTS.put(request, r);
            LOCK.notifyAll();
        }
    }

    /** The window of the test app that is in front, or null. */
    static BaseActivity front() {
        synchronized (LOCK) {
            return resumed;
        }
    }

    /** The front window, else the newest one still alive, else null. */
    static BaseActivity any() {
        synchronized (LOCK) {
            return resumed != null ? resumed : last;
        }
    }

    static int pauses() {
        synchronized (LOCK) {
            return pauses;
        }
    }

    static boolean awaitFront(long ms) throws InterruptedException {
        long end = System.nanoTime() + ms * 1000000;
        synchronized (LOCK) {
            for (long left; resumed == null; LOCK.wait(left))
                if ((left = (end - System.nanoTime()) / 1000000) <= 0) return false;
            return true;
        }
    }

    /** Waits until a window of the test app was covered since pauses() returned seen. */
    static boolean awaitCovered(int seen, long ms) throws InterruptedException {
        long end = System.nanoTime() + ms * 1000000;
        synchronized (LOCK) {
            for (long left; pauses == seen; LOCK.wait(left))
                if ((left = (end - System.nanoTime()) / 1000000) <= 0) return false;
            return true;
        }
    }

    static Result awaitResult(int request, long ms) throws InterruptedException {
        long end = System.nanoTime() + ms * 1000000;
        synchronized (LOCK) {
            for (long left; !RESULTS.containsKey(request); LOCK.wait(left))
                if ((left = (end - System.nanoTime()) / 1000000) <= 0) return null;
            return RESULTS.remove(request);
        }
    }
}
