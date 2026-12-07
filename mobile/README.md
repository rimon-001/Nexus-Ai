# NEXUS AI Mobile Client (Flutter)

## API Configuration by Environment

| Target | Recommended `API_URL` | Transport Policy |
| :--- | :--- | :--- |
| Android Emulator | `http://10.0.2.2:8000/api/v1` | Loopback cleartext permitted via `network_security_config.xml` |
| Physical Android Device (Local LAN Dev) | `http://<MAC_LAN_IP>:8000/api/v1` | Use `flutter run` or `flutter build apk --debug` (debug manifest enables LAN cleartext) |
| Release / Production | `https://<YOUR_DOMAIN>/api/v1` | Release builds enforce HTTPS (`cleartextTrafficPermitted="false"`) |

Build example (local LAN debug APK):

    KEY=$(grep '^NEXUS_API_KEY=' ../backend/.env | tail -n 1 | cut -d '=' -f2-)
    flutter build apk --debug \
      --dart-define=API_URL=http://192.168.0.140:8000/api/v1 \
      --dart-define=NEXUS_API_KEY="$KEY"

## Credential Storage & Platform Limitations

* **API Key Storage:** `X-NEXUS-KEY` is stored in platform secure storage (`flutter_secure_storage`), not plaintext `SharedPreferences`. Legacy values are migrated automatically on launch.
* **Voice Scope:** Button-activated speech-to-text and text-to-speech only. Background wake-word and always-listening are intentionally not enabled in v0.2/v0.3.
* **Device Actions (`device.call` / `device.sms`):** Require explicit confirmation showing the exact recipient and message, and open the native Android dialer or SMS composer. Opening the dialer/composer is not reported as a completed call or sent message.
