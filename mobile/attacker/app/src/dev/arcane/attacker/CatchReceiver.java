package dev.arcane.attacker;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

/** Receives broadcasts. Its filters are registered while a scenario runs, never in the manifest. */
public final class CatchReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context c, Intent in) {
        Runner.start(c, false);
        Caught.add("a broadcast arrived" + (isOrderedBroadcast() ? " (ordered)" : ""), in);
    }
}
