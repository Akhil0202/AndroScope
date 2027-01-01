# AndroScope
AndroScope is an android vulnerability assessment tool that can find plenty of vulnerabilities present in the android app.

Each finding has a severity (High, Medium, Low or Info) and, where it helps, how to fix it.

  - Secrets: strings.xml, code, assets, resources and native libraries.
  - Network: TrustManagers, host name verifiers and WebViews that accept bad certificates; network security config.
  - Crypto: weak algorithms, ECB mode, hardcoded keys and IVs, predictable random numbers.
  - WebView: JavaScript interfaces, JavaScript and file URL access.
  - Manifest: risky flags and permissions, exposed components, deep links, weak custom permissions, old minSdkVersion.
  - Signature: V1-only or invalid signing.

Code checks are pattern based. They can miss issues and raise false alarms, so confirm findings by hand.

Expanding the vulnerabilities list slowly.

## Usage
Requires Python 3, with `apktool` and `apksigner` on your PATH.

    python source/main.py path/to/app.apk

Add `--json` for machine-readable output.

Or use the web page: run this, open http://127.0.0.1:8000 and upload an APK.

    python source/web.py

All checks run in one go. Common library folders (`androidx`, `kotlin`, `com/google` and so on) are not scanned.

Self-check:

    python source/test_checks.py
