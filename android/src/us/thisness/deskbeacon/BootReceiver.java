package us.thisness.deskbeacon;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

public class BootReceiver extends BroadcastReceiver {
    @Override
    public void onReceive(Context context, Intent intent) {
        if (intent == null) return;
        String action = intent.getAction();
        // Not direct-boot aware: the beacon (and its key) only come up after the user's first unlock,
        // so a just-rebooted, never-unlocked phone advertises nothing.
        if (Intent.ACTION_BOOT_COMPLETED.equals(action)
                || Intent.ACTION_MY_PACKAGE_REPLACED.equals(action)) {
            DeskBeaconService.start(context);
        }
    }
}
