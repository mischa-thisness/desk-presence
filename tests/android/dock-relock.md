# DeskBeacon: dock, lift and re-lock (manual test plan)

These paths depend on Android keyguard behaviour and a real wireless dock, so they are checked by hand
on a phone before a release that touches `DeskBeaconService` lock handling. Use a test phone with a PIN,
`WRITE_SECURE_SETTINGS` granted and a workstation daemon running nearby.

Read the state with:

```sh
adb shell settings get secure lock_screen_lock_after_timeout
adb shell cat /sdcard/Android/data/us.thisness.deskbeacon/files/status.json
```

Before each case set the phone's own value to something recognisable, for example 30 s
(`adb shell settings put secure lock_screen_lock_after_timeout 30000`), with the phone off the dock.

## 1. Original value is restored

1. Dock the phone near the workstation; `dock_unlock_active` turns `true`, the setting reads `86400000`.
2. Lift it with the screen on. Expected: the setting reads `30000` again (not `5000`).

## 2. Restart while extended

1. Dock until `dock_unlock_active` is `true`.
2. `adb shell am force-stop us.thisness.deskbeacon` (or reboot, or `adb install -r` the APK).
3. Lift the phone, then open DeskBeacon so the service starts.
   Expected: the setting reads `30000`; it never stays at `86400000`.
4. Repeat with the Nearby devices permission revoked before the restart
   (`adb shell pm revoke us.thisness.deskbeacon android.permission.BLUETOOTH_ADVERTISE`, then reboot).
   Expected: the service cannot start in the foreground, but the setting still reads `30000`.

## 3. Lifted with the screen off, device admin active (default `relockAfterDockedSleep`)

1. Activate device admin (app button, or `adb shell dpm set-active-admin us.thisness.deskbeacon/.DeskAdminReceiver`).
2. Dock, unlock the phone, let the screen time out on the dock and wait longer than 30 s.
3. Lift the phone (or stop the workstation daemon) and wait about 10 s.
4. Press power. Expected: the lock screen asks for the PIN (biometrics are unavailable for this one unlock).

## 4. Same as 3 without device admin

1. `adb shell dpm remove-active-admin us.thisness.deskbeacon/.DeskAdminReceiver`
2. Repeat steps 2-3 of case 3.
   Expected: `status.json` shows `"relock_needs_device_admin": true` and `last_error` `relock_needs_device_admin`;
   the app shows the "Enable re-lock" button. (The phone wakes unlocked here; this is the known limitation the
   device admin removes.)

## 5. Lifted with the screen on

1. Dock, unlock, keep the screen on, lift the phone.
   Expected: no `lockNow` (biometrics still work); the screen locks 30 s after it next turns off.
