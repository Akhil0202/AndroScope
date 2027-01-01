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

def analyze_manifest(manifest_path):
    try:
        tree = ET.parse(manifest_path)
        root = tree.getroot()
    except Exception as e:
        print("Error parsing AndroidManifest.xml:", e)
        return

    print("\nAnalyzing AndroidManifest.xml for misconfigurations...\n")

    # Example: Check for overly permissive permissions
    print("List of permission granted:")
    for perm in root.findall('uses-permission'):
        perm_name = perm.attrib.get('{http://schemas.android.com/apk/res/android}name', '')
        print(perm_name)
    for perm in root.findall('uses-permission'):
        perm_name = perm.attrib.get('{http://schemas.android.com/apk/res/android}name', '')
        overly_permissive = ['android.permission.READ_EXTERNAL_STORAGE',
                             'android.permission.WRITE_EXTERNAL_STORAGE',
                             'android.permission.INTERNET',
                             'android.permission.SEND_SMS',
                             'android.permission.READ_SMS',
                             'android.permission.RECEIVE_SMS',
                             'android.permission.READ_CONTACTS',
                             'android.permission.WRITE_CONTACTS',
                             'android.permission.READ_PHONE_STATE',
                             'android.permission.READ_CALL_LOG',
                             'android.permission.WRITE_CALL_LOG',
                             'android.permission.ACCESS_FINE_LOCATION',
                             'android.permission.ACCESS_COARSE_LOCATION',
                             'android.permission.SYSTEM_ALERT_WINDOW',
                             'android.permission.CAMERA',
                             'android.permission.RECORD_AUDIO']
        if perm_name in overly_permissive:
            print(f"\nWarning: Overly permissive permission detected: {perm_name}")

    check_application_flags(root)

    # Example: Check for exported components
    components = []
    components.extend(root.findall('.//activity'))
    components.extend(root.findall('.//activity-alias'))
    components.extend(root.findall('.//service'))
    components.extend(root.findall('.//receiver'))
    components.extend(root.findall('.//provider'))

    for comp in components:
        comp_name = comp.attrib.get('{http://schemas.android.com/apk/res/android}name', 'unknown')
        exported = comp.attrib.get('{http://schemas.android.com/apk/res/android}exported')
        if exported == "true":
            print(f"Warning: Component '{comp_name}' is exported.")
        elif exported is None:
            print(f"Warning: Component '{comp_name}' is missing the 'android:exported' attribute.")

    # Example: Check for insecure intent filters (this can be expanded with more logic)
    for activity in root.findall('.//activity') + root.findall('.//activity-alias'):
        intent_filters = activity.findall('intent-filter')
        if intent_filters:
            for i_filter in intent_filters:
                # Custom logic to detect insecure intent filters goes here.
                print(f"Info: Activity '{activity.attrib.get('{http://schemas.android.com/apk/res/android}name', 'unknown')}' has intent filters.")


