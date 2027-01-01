# AndroScope
AndroScope is an android vulnerability assessment tool that can find plenty of vulnerabilities present in the android app.

Currently, it finds the following vulnerabilities:
  - Any hardcoded secrets, firebase URL, or API key present in strings.xml (matched by resource name, and by value for common key formats).
  - Finds common key formats hardcoded in the app's code.
  - Flags risky application settings: debuggable, allowBackup and usesCleartextTraffic.
  - Lists permissions present in the APK's manifest file and lists the exported components.
  - Checks if the app has implemented any weak cryptographic or hashing algorithm like DES, XOR, AES in ECB mode, MD5, or SHA1 just to name a few.
  - Analyzes if the app is signed using only V1, or V2 and later.

Expanding the vulnerabilities list slowly.

## Usage
Requires Python 3, with `apktool` and `apksigner` on your PATH.

    python source/main.py path/to/app.apk

Or use the web page: run this, open http://127.0.0.1:8000 and upload an APK.

    python source/web.py

All checks run in one go. Common library folders (`androidx`, `kotlin`, `com/google` and so on) are not scanned.

Self-check:

    python source/test_checks.py
