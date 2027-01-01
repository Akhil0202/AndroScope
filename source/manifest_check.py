import os
import re
import xml.etree.ElementTree as ET

ANDROID_NS = '{http://schemas.android.com/apk/res/android}'

def check_application_flags(root):
    """
    Check the <application> element for risky settings.
    """
    application = root.find('application')
    if application is None:
        return

    if application.get(ANDROID_NS + 'debuggable') == "true":
        print("Warning: android:debuggable is true. A debugger can be attached and app data read.")

    # allowBackup is true when the attribute is absent.
    if application.get(ANDROID_NS + 'allowBackup') != "false":
        print("Warning: android:allowBackup is not disabled. App data may be copied out through backups.")

    cleartext = application.get(ANDROID_NS + 'usesCleartextTraffic')
    if cleartext == "true":
        print("Warning: android:usesCleartextTraffic is true. The app allows unencrypted traffic such as HTTP.")
    elif cleartext is None:
        print("Info: android:usesCleartextTraffic is not set. Cleartext traffic is allowed by default "
              "if the app targets Android 8.1 (API 27) or lower.")
    if application.get(ANDROID_NS + 'networkSecurityConfig'):
        print("Info: A network security config is present and can override the cleartext setting. Review it.")

RISKY_PERMISSIONS = {'android.permission.' + name for name in (
    'READ_EXTERNAL_STORAGE', 'WRITE_EXTERNAL_STORAGE', 'SEND_SMS', 'READ_SMS', 'RECEIVE_SMS',
    'READ_CONTACTS', 'WRITE_CONTACTS', 'READ_PHONE_STATE', 'READ_CALL_LOG', 'WRITE_CALL_LOG',
    'ACCESS_FINE_LOCATION', 'ACCESS_COARSE_LOCATION', 'SYSTEM_ALERT_WINDOW', 'CAMERA', 'RECORD_AUDIO')}

def get_target_sdk(manifest_path, root):
    """
    Apktool usually moves targetSdkVersion out of the manifest into apktool.yml.
    """
    uses_sdk = root.find('uses-sdk')
    if uses_sdk is not None and uses_sdk.get(ANDROID_NS + 'targetSdkVersion', '').isdigit():
        return int(uses_sdk.get(ANDROID_NS + 'targetSdkVersion'))
    try:
        with open(os.path.join(os.path.dirname(manifest_path), 'apktool.yml'), encoding='utf-8', errors='ignore') as f:
            match = re.search(r"targetSdkVersion:\D*(\d+)", f.read())
    except OSError:
        return None
    return int(match.group(1)) if match else None

def analyze_manifest(manifest_path):
    try:
        tree = ET.parse(manifest_path)
        root = tree.getroot()
    except Exception as e:
        print("Error parsing AndroidManifest.xml:", e)
        return

    print("\nAnalyzing AndroidManifest.xml for misconfigurations...\n")

    print("List of permission granted:")
    permissions = [perm.get(ANDROID_NS + 'name', '') for perm in root.findall('uses-permission')]
    for perm_name in permissions:
        print(perm_name)
    for perm_name in permissions:
        if perm_name in RISKY_PERMISSIONS:
            print(f"\nWarning: Overly permissive permission detected: {perm_name}")

    check_application_flags(root)

    target_sdk = get_target_sdk(manifest_path, root)
    for tag in ('activity', 'activity-alias', 'service', 'receiver', 'provider'):
        for comp in root.findall('.//' + tag):
            comp_name = comp.get(ANDROID_NS + 'name', 'unknown')
            exported = comp.get(ANDROID_NS + 'exported')
            if exported == "true":
                print(f"Warning: Component '{comp_name}' is exported.")
            elif exported is None:
                # Without the attribute, only an intent filter exports a component,
                # except providers in apps targeting API 16 or lower.
                if tag == 'provider':
                    implicit = target_sdk is not None and target_sdk <= 16
                else:
                    implicit = comp.find('intent-filter') is not None
                if implicit:
                    print(f"Warning: Component '{comp_name}' is exported by default "
                          "(no 'android:exported' attribute).")
