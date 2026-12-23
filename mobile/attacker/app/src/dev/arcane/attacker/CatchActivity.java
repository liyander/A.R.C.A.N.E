package dev.arcane.attacker;

import android.content.Intent;
import android.os.Bundle;

/** Receives intents meant for another app: links and actions the scenario claims, or redirected intents. */
public class CatchActivity extends BaseActivity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        caught(getIntent());
    }

    @Override
    protected void onNewIntent(Intent in) {
        super.onNewIntent(in);
        setIntent(in);
        caught(in);
    }

    private void caught(Intent in) {
        Runner.start(this, false);
        Out o = new Out();
        Intents.describe(o, "", in);
        show("This window received an intent:\n\n" + o);
        try {
            if (in != null && in.getBooleanExtra(Intents.OWN, false)) return;
        } catch (RuntimeException e) { // extras this app cannot read are not its own
        }
        String from = getCallingPackage() != null ? getCallingPackage() : String.valueOf(getReferrer());
        Caught.add("activity " + getClass().getSimpleName() + " was opened by " + from, in);
    }
}
