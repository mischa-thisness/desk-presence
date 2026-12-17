# Android BLE Proximity Beacon (Moved)

The legacy standalone `DeskBeacon` Java app (`us.thisness.deskbeacon`) has been retired and superseded by the unified **Homelab** Android app in [`mischa-thisness/pixel`](https://github.com/mischa-thisness/pixel):

- **Canonical Android BLE Beacon & Bridge Source:** [`mischa-thisness/pixel/android/Homelab`](https://github.com/mischa-thisness/pixel/tree/main/android/Homelab) (`us.thisness.sovereigndeck`, HTTP bridge on `:1822`)
- **Signed HMAC-SHA256 BLE Proximity Protocol:** Compatible with the `DeskPresence` macOS and Windows receivers in this repository (`DeskPresence` listens for signed `0x5350` BLE manufacturer payloads on both platforms).

Build and deploy the Android companion directly from `mischa-thisness/pixel/android/Homelab`:

```bash
./gradlew assembleDebug
```
