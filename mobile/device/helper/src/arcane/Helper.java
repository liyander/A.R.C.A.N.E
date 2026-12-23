package arcane;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.ActivityManager;
import android.app.ActivityTaskManager;
import android.app.UiAutomation;
import android.app.UiAutomationConnection;
import android.content.ClipData;
import android.content.IClipboard;
import android.graphics.Point;
import android.graphics.Rect;
import android.hardware.display.DisplayManagerGlobal;
import android.hardware.input.InputManager;
import android.os.HandlerThread;
import android.os.ServiceManager;
import android.os.SystemClock;
import android.util.Base64;
import android.view.Display;
import android.view.InputDevice;
import android.view.KeyCharacterMap;
import android.view.KeyEvent;
import android.view.accessibility.AccessibilityInteractionClient;
import android.view.accessibility.AccessibilityNodeInfo;
import android.view.accessibility.AccessibilityWindowInfo;
import java.io.BufferedReader;
import java.io.FileOutputStream;
import java.io.FileDescriptor;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.PrintStream;
import java.util.List;

/**
 * Runs on ARCANE's own emulator under app_process and answers one request per
 * line on stdin: "ok LENGTH\n" or "err LENGTH\n" followed by that many bytes.
 * It exists because "uiautomator dump" gives up on screens that never become
 * idle and "input text" cannot type Unicode. Typed text arrives on stdin, so it
 * is never part of a command line or a log.
 */
public final class Helper {
    private static final long TREE_LIMIT_MS = 6000;
    private static final long WEBVIEW_WAIT_MS = 1500;
    private static final long DISCONNECT_AFTER_MS = 30000;
    private static final int MAX_NODES = 3000;
    private static final int MAX_TEXT = 2000;
    private static final String CALLER = "com.android.shell";

    private final HandlerThread thread = new HandlerThread("arcane-ui");
    private UiAutomation ui;
    private long lastTree;
    private boolean emptyWebView;

    public static void main(String[] args) throws Exception {
        OutputStream out = new FileOutputStream(FileDescriptor.out);
        System.setOut(new PrintStream(new FileOutputStream("/dev/null")));
        Helper h = new Helper();
        h.thread.start();
        h.watchIdle();
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, "UTF-8"), 1 << 16);
        reply(out, true, "ready");
        for (String line; (line = in.readLine()) != null; ) {
            int sp = line.indexOf(' ');
            String cmd = sp < 0 ? line : line.substring(0, sp);
            String arg = sp < 0 ? "" : line.substring(sp + 1);
            try {
                reply(out, true, h.handle(cmd, arg));
            } catch (Throwable t) {
                reply(out, false, t.getClass().getSimpleName() + ": " + t.getMessage());
            }
        }
        System.exit(0);
    }

    private static void reply(OutputStream out, boolean ok, String s) throws Exception {
        byte[] b = s.getBytes("UTF-8");
        out.write(((ok ? "ok " : "err ") + b.length + "\n").getBytes("UTF-8"));
        out.write(b);
        out.flush();
    }

    private String handle(String cmd, String arg) throws Exception {
        switch (cmd) {
            case "tree":
                synchronized (this) {
                    return tree();
                }
            case "text":
                type(new String(Base64.decode(arg, Base64.DEFAULT), "UTF-8"));
                return "";
            case "key":
                key(Integer.parseInt(arg));
                return "";
            case "state":
                return state();
            default:
                throw new IllegalArgumentException("unknown request");
        }
    }

    // ---- what is in front ----

    private static String state() throws Exception {
        String front = "";
        ActivityManager.StackInfo s = ActivityTaskManager.getService().getFocusedStackInfo();
        if (s != null && s.topActivity != null) {
            front = s.topActivity.flattenToShortString();
        }
        Display d = DisplayManagerGlobal.getInstance().getRealDisplay(0);
        Point p = new Point();
        d.getRealSize(p);
        return d.getRotation() + " " + p.x + " " + p.y + " " + front;
    }

    // ---- screen content ----

    private void connect() throws Exception {
        if (ui != null) {
            return;
        }
        UiAutomation u = new UiAutomation(thread.getLooper(), new UiAutomationConnection());
        u.connect(UiAutomation.FLAG_DONT_SUPPRESS_ACCESSIBILITY_SERVICES);
        AccessibilityServiceInfo info = u.getServiceInfo();
        info.flags |= AccessibilityServiceInfo.FLAG_RETRIEVE_INTERACTIVE_WINDOWS
                | AccessibilityServiceInfo.FLAG_REPORT_VIEW_IDS
                | AccessibilityServiceInfo.FLAG_INCLUDE_NOT_IMPORTANT_VIEWS;
        u.setServiceInfo(info);
        ui = u;
    }

    /** Apps can see that accessibility is on, so it is only on while the tree is in use. */
    private void watchIdle() {
        Thread t = new Thread(new Runnable() {
            public void run() {
                while (true) {
                    SystemClock.sleep(5000);
                    synchronized (Helper.this) {
                        if (ui != null && SystemClock.uptimeMillis() - lastTree > DISCONNECT_AFTER_MS) {
                            try {
                                ui.disconnect();
                            } catch (Throwable ignored) {
                            }
                            ui = null;
                        }
                    }
                }
            }
        });
        t.setDaemon(true);
        t.start();
    }

    private String tree() throws Exception {
        boolean fresh = ui == null;
        connect();
        lastTree = SystemClock.uptimeMillis();
        long end = lastTree + TREE_LIMIT_MS;
        long webEnd = lastTree + WEBVIEW_WAIT_MS;
        while (true) {
            AccessibilityInteractionClient.getInstance().clearCache();
            StringBuilder b = new StringBuilder(1 << 16);
            emptyWebView = false;
            int n = dump(b, end);
            long now = SystemClock.uptimeMillis();
            // Right after a window change there is briefly no content, and a WebView
            // builds its tree only once accessibility is on.
            boolean again = n == 0 ? now < end : emptyWebView && now < webEnd;
            lastTree = now;
            if (!again) {
                return b.toString();
            }
            SystemClock.sleep(fresh ? 100 : 60);
        }
    }

    private int dump(StringBuilder b, long end) {
        Point size = new Point();
        DisplayManagerGlobal.getInstance().getRealDisplay(0).getRealSize(size);
        int[] n = {0};
        List<AccessibilityWindowInfo> windows = ui.getWindows(); // top to bottom
        for (AccessibilityWindowInfo w : windows) {
            Rect r = new Rect();
            w.getBoundsInScreen(r);
            if (w.getType() == AccessibilityWindowInfo.TYPE_INPUT_METHOD) {
                continue; // dozens of keys nobody needs to read
            }
            if (w.getType() != AccessibilityWindowInfo.TYPE_APPLICATION && r.height() * 4 < size.y) {
                continue; // status and navigation bar
            }
            AccessibilityNodeInfo root = w.getRoot();
            if (root != null) {
                walk(root, b, n, end, size, 0);
            }
        }
        if (n[0] == 0) {
            AccessibilityNodeInfo root = ui.getRootInActiveWindow();
            if (root != null) {
                walk(root, b, n, end, size, 0);
            }
        }
        return n[0];
    }

    private void walk(AccessibilityNodeInfo node, StringBuilder b, int[] n, long end, Point size, int depth) {
        if (n[0] >= MAX_NODES || depth > 200 || SystemClock.uptimeMillis() > end) {
            return;
        }
        if (!node.isVisibleToUser()) {
            return;
        }
        int kids = node.getChildCount();
        if (kids == 0 && "android.webkit.WebView".contentEquals(or(node.getClassName()))) {
            emptyWebView = true;
        }
        Rect r = new Rect();
        node.getBoundsInScreen(r);
        CharSequence text = node.getText();
        boolean hinting = node.isShowingHintText();
        if (hinting) {
            text = null;
        }
        if (node.isPassword() && text != null) {
            StringBuilder dots = new StringBuilder();
            for (int i = 0; i < text.length() && i < 64; i++) {
                dots.append('\u2022');
            }
            text = dots;
        }
        if (r.intersect(0, 0, size.x, size.y)) {
            StringBuilder f = new StringBuilder();
            flag(f, node.isClickable() || node.isLongClickable(), 'c');
            flag(f, node.isEditable(), 'e');
            flag(f, node.isScrollable(), 's');
            flag(f, node.isCheckable(), 'k');
            flag(f, node.isChecked(), 'K');
            flag(f, node.isPassword(), 'p');
            flag(f, node.isEnabled(), 'n');
            flag(f, node.isFocused(), 'f');
            b.append("{\"c\":");
            str(b, node.getClassName());
            field(b, "t", text);
            field(b, "d", node.getContentDescription());
            field(b, "i", node.getViewIdResourceName());
            field(b, "p", node.getPackageName());
            field(b, "h", node.getHintText());
            b.append(",\"f\":\"").append(f).append("\",\"b\":[").append(r.left).append(',').append(r.top).append(',')
                    .append(r.right).append(',').append(r.bottom).append("]}\n");
            n[0]++;
        }
        for (int i = 0; i < kids; i++) {
            AccessibilityNodeInfo kid = node.getChild(i);
            if (kid != null) {
                walk(kid, b, n, end, size, depth + 1);
            }
        }
    }

    private static CharSequence or(CharSequence s) {
        return s == null ? "" : s;
    }

    private static void flag(StringBuilder f, boolean on, char c) {
        if (on) {
            f.append(c);
        }
    }

    private static void field(StringBuilder b, String name, CharSequence v) {
        if (v != null && v.length() > 0) {
            b.append(",\"").append(name).append("\":");
            str(b, v);
        }
    }

    private static void str(StringBuilder b, CharSequence s) {
        b.append('"');
        s = or(s);
        for (int i = 0; i < s.length() && i < MAX_TEXT; i++) {
            char c = s.charAt(i);
            if (c == '"' || c == '\\') {
                b.append('\\').append(c);
            } else if (c < 0x20 || c == 0x7f || (c >= 0xd800 && c <= 0xdfff) || c == 0x2028 || c == 0x2029) {
                b.append(String.format("\\u%04x", (int) c));
            } else {
                b.append(c);
            }
        }
        b.append('"');
    }

    // ---- typing ----

    private static void inject(KeyEvent e) {
        if (!InputManager.getInstance().injectInputEvent(e, InputManager.INJECT_INPUT_EVENT_MODE_WAIT_FOR_FINISH)) {
            throw new IllegalStateException("the key was not accepted");
        }
    }

    private static void key(int code) {
        long now = SystemClock.uptimeMillis();
        inject(new KeyEvent(now, now, KeyEvent.ACTION_DOWN, code, 0, 0, KeyCharacterMap.VIRTUAL_KEYBOARD, 0, 0, InputDevice.SOURCE_KEYBOARD));
        inject(new KeyEvent(now, SystemClock.uptimeMillis(), KeyEvent.ACTION_UP, code, 0, 0, KeyCharacterMap.VIRTUAL_KEYBOARD, 0, 0, InputDevice.SOURCE_KEYBOARD));
    }

    /** Types what a keyboard can type as key presses; anything else goes in through the clipboard. */
    private void type(String s) throws Exception {
        KeyCharacterMap map = KeyCharacterMap.load(KeyCharacterMap.VIRTUAL_KEYBOARD);
        StringBuilder rest = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            KeyEvent[] ev = c < 0x7f ? map.getEvents(new char[] {c}) : null;
            if (ev == null) {
                rest.append(c);
                continue;
            }
            if (rest.length() > 0) {
                paste(rest.toString());
                rest.setLength(0);
            }
            for (KeyEvent e : ev) {
                inject(KeyEvent.changeTimeRepeat(e, SystemClock.uptimeMillis(), 0));
            }
        }
        if (rest.length() > 0) {
            paste(rest.toString());
        }
    }

    private void paste(String s) throws Exception {
        IClipboard clip = IClipboard.Stub.asInterface(ServiceManager.getService("clipboard"));
        clip.setPrimaryClip(ClipData.newPlainText("", s), CALLER, 0);
        try {
            key(KeyEvent.KEYCODE_PASTE);
            SystemClock.sleep(80); // the app reads the clipboard after the key returns
        } finally {
            clip.clearPrimaryClip(CALLER, 0);
        }
    }
}
