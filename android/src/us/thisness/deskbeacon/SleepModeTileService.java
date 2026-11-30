package us.thisness.deskbeacon;

import android.content.ComponentName;
import android.content.Context;
import android.graphics.drawable.Icon;
import android.service.quicksettings.Tile;
import android.service.quicksettings.TileService;

public class SleepModeTileService extends TileService {
    @Override
    public void onStartListening() {
        super.onStartListening();
        syncTile(DeskBeaconService.isSleepModeActive(this));
    }

    @Override
    public void onClick() {
        super.onClick();
        boolean nextState = !DeskBeaconService.isSleepModeActive(this);
        DeskBeaconService.toggleSleepMode(this);
        syncTile(nextState);
    }

    private void syncTile(boolean sleepOn) {
        Tile tile = getQsTile();
        if (tile == null) return;
        tile.setState(sleepOn ? Tile.STATE_ACTIVE : Tile.STATE_INACTIVE);
        tile.setLabel("Desk Sleep");
        tile.setSubtitle(sleepOn ? "Screens off · Muted" : "Awake");
        tile.setIcon(Icon.createWithResource(
                this, sleepOn ? R.drawable.ic_sleep_active : R.drawable.ic_sleep_moon));
        tile.updateTile();
    }

    public static void requestSync(Context context) {
        try {
            TileService.requestListeningState(
                    context, new ComponentName(context, SleepModeTileService.class));
        } catch (Exception ignored) {
        }
    }
}
