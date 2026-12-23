package dev.arcane.attacker;

import android.app.ActivityManager;

/**
 * Only in the manifest when the scenario sets a task affinity. It carries the other app's affinity, so Android
 * may place it in that app's task; every time it comes back to the front is reported to wait_intent.
 */
public final class HijackActivity extends CatchActivity {
    private int resumes;

    @Override
    protected void onResume() {
        super.onResume();
        if (resumes++ == 0) return;
        boolean own = false;
        for (ActivityManager.AppTask t : ((ActivityManager) getSystemService(ACTIVITY_SERVICE)).getAppTasks()) {
            try {
                own |= t.getTaskInfo().id == getTaskId();
            } catch (RuntimeException e) { // the task ended meanwhile
            }
        }
        String where = "task " + getTaskId() + (own ? " (started by the test app" : " (started by another app") + (isTaskRoot() ? ", at its root)" : ", on top of other windows)");
        show("This window of the test app came to the front in " + where);
        Caught.add("the task-affinity window came to the front in " + where, null);
    }
}
