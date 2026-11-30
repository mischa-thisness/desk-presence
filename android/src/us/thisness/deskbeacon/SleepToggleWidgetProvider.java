package us.thisness.deskbeacon;

import android.app.PendingIntent;
import android.appwidget.AppWidgetManager;
import android.appwidget.AppWidgetProvider;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.widget.RemoteViews;

public class SleepToggleWidgetProvider extends AppWidgetProvider {
    @Override
    public void onUpdate(Context context, AppWidgetManager appWidgetManager, int[] appWidgetIds) {
        if (appWidgetIds == null) return;
        for (int appWidgetId : appWidgetIds) {
            updateWidgetInstance(context, appWidgetManager, appWidgetId);
        }
    }

    public static void updateAllWidgets(Context context) {
        try {
            AppWidgetManager mgr = AppWidgetManager.getInstance(context);
            if (mgr == null) return;
            ComponentName cn = new ComponentName(context, SleepToggleWidgetProvider.class);
            int[] ids = mgr.getAppWidgetIds(cn);
            if (ids == null || ids.length == 0) return;
            for (int id : ids) {
                updateWidgetInstance(context, mgr, id);
            }
        } catch (Exception ignored) {
        }
    }

    private static void updateWidgetInstance(Context context, AppWidgetManager mgr, int appWidgetId) {
        boolean sleepOn = DeskBeaconService.isSleepModeActive(context);
        int peers = DeskBeaconService.getProximalPeerCount(context);

        RemoteViews views = new RemoteViews(context.getPackageName(), R.layout.widget_sleep_toggle);

        if (sleepOn) {
            views.setInt(R.id.widget_root, "setBackgroundResource", R.drawable.widget_bg_sleep);
            views.setImageViewResource(R.id.widget_icon, R.drawable.ic_sleep_active);
            views.setTextViewText(R.id.widget_title, "SLEEP MODE ON");
            views.setTextColor(R.id.widget_title, 0xFFFEF3C7);
            views.setTextViewText(R.id.widget_subtitle, "Screens off · Muted · Tap to wake");
            views.setTextColor(R.id.widget_subtitle, 0xFFC7D2FE);
        } else {
            views.setInt(R.id.widget_root, "setBackgroundResource", R.drawable.widget_bg_awake);
            views.setImageViewResource(R.id.widget_icon, R.drawable.ic_sleep_moon);
            views.setTextViewText(R.id.widget_title, "Desk Awake");
            views.setTextColor(R.id.widget_title, 0xFFF1F5F9);
            String sub = peers > 0
                    ? (peers == 1 ? "1 PC nearby · Tap to sleep" : peers + " PCs nearby · Tap to sleep")
                    : "Tap to sleep & mute desk";
            views.setTextViewText(R.id.widget_subtitle, sub);
            views.setTextColor(R.id.widget_subtitle, 0xFF94A3B8);
        }

        // Direct PendingIntent to non-exported DeskBeaconService (prevents third-party spoofing & saves a hop)
        Intent toggleIntent = new Intent(context, DeskBeaconService.class);
        toggleIntent.setAction(DeskBeaconService.ACTION_TOGGLE_SLEEP_MODE);
        PendingIntent pi = PendingIntent.getForegroundService(
                context,
                4302,
                toggleIntent,
                PendingIntent.FLAG_IMMUTABLE | PendingIntent.FLAG_UPDATE_CURRENT);
        views.setOnClickPendingIntent(R.id.widget_root, pi);

        mgr.updateAppWidget(appWidgetId, views);
    }
}
