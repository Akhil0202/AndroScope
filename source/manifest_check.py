import os
import re
import xml.etree.ElementTree as ET

from findings import finding

ANDROID_NS = '{http://schemas.android.com/apk/res/android}'

RISKY_PERMISSIONS = {'android.permission.' + name for name in (
    'READ_EXTERNAL_STORAGE', 'WRITE_EXTERNAL_STORAGE', 'SEND_SMS', 'READ_SMS', 'RECEIVE_SMS',
    'READ_CONTACTS', 'WRITE_CONTACTS', 'READ_PHONE_STATE', 'READ_CALL_LOG', 'WRITE_CALL_LOG',
    'ACCESS_FINE_LOCATION', 'ACCESS_COARSE_LOCATION', 'SYSTEM_ALERT_WINDOW', 'CAMERA', 'RECORD_AUDIO')}

def get_sdk(manifest_path, root, name):
    """
    Read minSdkVersion or targetSdkVersion. Apktool usually moves them into apktool.yml.
    """
    uses_sdk = root.find('uses-sdk')
    if uses_sdk is not None and uses_sdk.get(ANDROID_NS + name, '').isdigit():
        return int(uses_sdk.get(ANDROID_NS + name))
    try:
        with open(os.path.join(os.path.dirname(manifest_path), 'apktool.yml'), encoding='utf-8', errors='ignore') as f:
            match = re.search(name + r":\D*(\d+)", f.read())
    except OSError:
        return None
    return int(match.group(1)) if match else None

def report(severity, title, fix="", location="AndroidManifest.xml"):
    return finding(severity, "Manifest", title, location, fix)

def check_application_flags(root):
    """
    Check the <application> element for risky settings.
    """
    application = root.find('application')
    if application is None:
        return []

    results = []
    if application.get(ANDROID_NS + 'debuggable') == "true":
        results.append(report("High", "android:debuggable is true. A debugger can be attached and app data read.",
                              "Ship release builds with debuggable off."))

    # allowBackup is true when the attribute is absent.
    if application.get(ANDROID_NS + 'allowBackup') != "false":
        results.append(report("Low", "android:allowBackup is not disabled. App data may be copied out through backups.",
                              'Set android:allowBackup="false" or exclude sensitive files.'))

    cleartext = application.get(ANDROID_NS + 'usesCleartextTraffic')
    if cleartext == "true":
        results.append(report("Medium", "android:usesCleartextTraffic is true. Unencrypted traffic such as HTTP is allowed.",
                              "Set it to false and use HTTPS."))
    elif cleartext is None:
        results.append(report("Info", "android:usesCleartextTraffic is not set. Cleartext traffic is allowed by "
                              "default if the app targets Android 8.1 (API 27) or lower."))
    return results

def check_network_config(manifest_path, root):
    """
    Read the network security config file named by the manifest.
    """
    application = root.find('application')
    reference = application.get(ANDROID_NS + 'networkSecurityConfig') if application is not None else None
    if not reference:
        return []
    location = f"res/xml/{reference.rsplit('/', 1)[-1]}.xml"
    try:
        config = ET.parse(os.path.join(os.path.dirname(manifest_path), *location.split('/'))).getroot()
    except Exception:
        return [report("Medium", f"Network security config {reference} could not be read. Review it by hand.")]

    results = []
    # <debug-overrides> only applies to debuggable builds, so it is not looked at.
    for block in config.findall('base-config') + config.findall('.//domain-config'):
        domains = ', '.join((d.text or '').strip() for d in block.findall('domain')) or 'all domains'
        if block.get('cleartextTrafficPermitted') == 'true':
            results.append(report("Medium", f"Unencrypted traffic is allowed for {domains}",
                                  'Set cleartextTrafficPermitted="false".', location))
        if any(c.get('src') == 'user' for c in block.findall('trust-anchors/certificates')):
            results.append(report("Medium", f"User-installed certificates are trusted for {domains}",
                                  'Remove <certificates src="user"/> outside <debug-overrides>.', location))
    return results

def check_permissions(root):
    permissions = [perm.get(ANDROID_NS + 'name', '') for perm in root.findall('uses-permission')]
    results = [report("Info", "Permissions requested: " + (', '.join(permissions) or 'none'))]
    for name in permissions:
        if name in RISKY_PERMISSIONS:
            results.append(report("Low", f"Sensitive permission: {name}", "Remove it if the app does not need it."))
    for permission in root.findall('permission'):
        if protection(permission) != 'signature':
            results.append(report("Low", f"Custom permission '{permission.get(ANDROID_NS + 'name')}' can be "
                                  "obtained by other apps", 'Set android:protectionLevel="signature".'))
    return results

def protection(permission):
    """
    Return 'signature' or 'weak'. A missing level means 'normal'.
    """
    level = permission.get(ANDROID_NS + 'protectionLevel', 'normal')
    if level.startswith('0x'):
        # The low four bits hold the base level: 2 and 3 are signature levels.
        return 'signature' if int(level, 16) & 0xf in (2, 3) else 'weak'
    return 'signature' if level.startswith('signature') else 'weak'

def is_launcher(component):
    for intent in component.findall('intent-filter'):
        actions = {e.get(ANDROID_NS + 'name') for e in intent.findall('action')}
        categories = {e.get(ANDROID_NS + 'name') for e in intent.findall('category')}
        if 'android.intent.action.MAIN' in actions and 'android.intent.category.LAUNCHER' in categories:
            return True
    return False

def check_components(root, target_sdk):
    application = root.find('application')
    if application is None:
        return []
    levels = {p.get(ANDROID_NS + 'name'): protection(p) for p in root.findall('permission')}
    results = []
    for tag in ('activity', 'activity-alias', 'service', 'receiver', 'provider'):
        for comp in application.findall(tag):
            name = comp.get(ANDROID_NS + 'name', 'unknown')
            exported = comp.get(ANDROID_NS + 'exported')
            if exported is None:
                # Without the attribute, only an intent filter exports a component,
                # except providers in apps targeting API 16 or lower.
                if tag == 'provider':
                    implicit = target_sdk is not None and target_sdk <= 16
                else:
                    implicit = comp.find('intent-filter') is not None
                if not implicit:
                    continue
            elif exported != "true":
                continue
            # The launcher entry has to be exported.
            if is_launcher(comp):
                continue
            own = comp.get(ANDROID_NS + 'permission') or application.get(ANDROID_NS + 'permission')
            guards = [own]
            if tag == 'provider':
                # Reading and writing must both be guarded.
                guards = [comp.get(ANDROID_NS + kind) or own for kind in ('readPermission', 'writePermission')]
            how = "exported" if exported else "exported by default (no 'android:exported' attribute)"
            if all(guard and levels.get(guard) == 'signature' for guard in guards):
                results.append(report("Info", f"Component '{name}' is {how}, protected by a signature permission"))
            elif all(guards):
                results.append(report("Low", f"Component '{name}' is {how}, behind permission {', '.join(sorted(set(guards)))}",
                                      "Check that other apps cannot obtain that permission."))
            else:
                results.append(report("Medium", f"Component '{name}' is {how} with no permission",
                                      'Set android:exported="false" or require a signature permission.'))
    return results

def check_deep_links(root):
    results = []
    for comp in root.findall('application/activity') + root.findall('application/activity-alias'):
        name = comp.get(ANDROID_NS + 'name', 'unknown')
        for intent in comp.findall('intent-filter'):
            categories = {e.get(ANDROID_NS + 'name') for e in intent.findall('category')}
            schemes = {d.get(ANDROID_NS + 'scheme') for d in intent.findall('data')} - {None}
            if 'android.intent.category.BROWSABLE' not in categories or not schemes:
                continue
            web = schemes & {'http', 'https'}
            if schemes - web:
                results.append(report("Low", f"Deep link scheme {', '.join(sorted(schemes - web))} opens '{name}'. "
                                      "Any app or web page can send data to it.", "Validate every value in the link."))
            if web and intent.get(ANDROID_NS + 'autoVerify') != 'true':
                results.append(report("Low", f"Web link to '{name}' is not verified, so other apps can claim it",
                                      'Add android:autoVerify="true" and publish assetlinks.json.'))
    return results

def analyze_manifest(manifest_path):
    try:
        root = ET.parse(manifest_path).getroot()
    except Exception as e:
        return [report("Medium", f"AndroidManifest.xml could not be checked: {e}")]

    results = check_permissions(root) + check_application_flags(root)
    min_sdk = get_sdk(manifest_path, root, 'minSdkVersion')
    if min_sdk is not None and min_sdk < 24:
        results.append(report("Low", f"minSdkVersion is {min_sdk}: the app runs on old Android versions "
                              "without recent security fixes", "Raise minSdkVersion to 24 or higher."))
    results += check_components(root, get_sdk(manifest_path, root, 'targetSdkVersion'))
    return results + check_deep_links(root) + check_network_config(manifest_path, root)
