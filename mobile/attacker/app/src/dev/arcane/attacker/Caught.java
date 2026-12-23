package dev.arcane.attacker;

import android.content.Intent;

import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

/** One intent that reached the test app; wait_intent takes them in order of arrival. */
final class Caught {
    private static final BlockingQueue<Caught> QUEUE = new LinkedBlockingQueue<>(100);

    final String how;
    final Intent intent;

    private Caught(String how, Intent intent) {
        this.how = how;
        this.intent = intent;
    }

    static void add(String how, Intent in) {
        QUEUE.offer(new Caught(how, in));
    }

    static Caught take(long ms) throws InterruptedException {
        return QUEUE.poll(ms, TimeUnit.MILLISECONDS);
    }
}
