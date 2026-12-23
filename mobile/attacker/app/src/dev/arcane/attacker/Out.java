package dev.arcane.attacker;

import java.io.InputStream;
import java.security.MessageDigest;

/** The output of one step: lines of text with a size cap. Safe to read while the step still writes. */
final class Out {
    private static final int CAP = 16 << 10;
    private final StringBuilder b = new StringBuilder();
    private boolean full;

    synchronized void line(String s) {
        if (full) return;
        if (b.length() + s.length() > CAP) {
            b.append(cut(s, Math.max(0, CAP - b.length()))).append("\n(output cut at 16 KB)");
            full = true;
            return;
        }
        if (b.length() > 0) b.append('\n');
        b.append(s);
    }

    @Override
    public synchronized String toString() {
        return b.toString();
    }

    static String cut(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max) + "… (" + s.length() + " characters)";
    }

    /** Class and message of an exception and its causes. A SecurityException is a result, not a crash. */
    static String error(Throwable t) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; t != null && i < 3; i++, t = t.getCause()) {
            if (i > 0) sb.append("; caused by ");
            sb.append(t.getClass().getName());
            if (t.getMessage() != null) sb.append(": ").append(cut(t.getMessage(), 1500));
        }
        return sb.toString();
    }

    /** Reads at most max bytes and reports size, SHA-256 and the start of the content. */
    void stream(InputStream in, int max, int preview) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] head = new byte[Math.min(preview, max)], buf = new byte[32 << 10];
        int total = 0, kept = 0;
        boolean more = false;
        for (int n; (n = in.read(buf)) >= 0; ) {
            if (total + n > max) {
                n = max - total;
                more = true;
            }
            md.update(buf, 0, n);
            int k = Math.min(n, head.length - kept);
            System.arraycopy(buf, 0, head, kept, k);
            kept += k;
            total += n;
            if (more) break;
        }
        line((more ? "read the first " + total + " bytes (cap reached, the file is larger)" : "read " + total + " bytes")
                + ", sha256 " + hex(md.digest(), 32));
        if (kept > 0) line("content: " + preview(head, kept, head.length));
    }

    static String preview(byte[] b, int n, int max) {
        n = Math.min(n, max);
        String s;
        try {
            s = new String(b, 0, n, "UTF-8");
        } catch (Exception e) {
            return hex(b, 64);
        }
        int bad = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == 0xFFFD || c < 32 && c != '\n' && c != '\r' && c != '\t') bad++;
        }
        if (bad * 20 <= s.length()) return s;
        StringBuilder ascii = new StringBuilder();
        for (int i = 0; i < Math.min(n, 64); i++) ascii.append(b[i] >= 32 && b[i] < 127 ? (char) b[i] : '.');
        return "binary, starts with " + hex(b, Math.min(n, 64)) + " (" + ascii + ")";
    }

    static String hex(byte[] b, int n) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Math.min(n, b.length); i++) sb.append(String.format("%02x", b[i]));
        return sb.toString();
    }
}
