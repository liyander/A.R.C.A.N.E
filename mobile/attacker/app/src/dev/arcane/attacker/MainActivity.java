package dev.arcane.attacker;

import android.os.Bundle;

/** The window the user opens. It starts the scenario once and shows how far it is. */
public final class MainActivity extends BaseActivity {
    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        Runner.start(this, true);
    }

    @Override
    protected void onResume() {
        super.onResume();
        refresh();
    }

    void refresh() {
        Runner r = Runner.current();
        show(r == null ? "" : r.summary());
    }
}
