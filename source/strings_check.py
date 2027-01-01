import os
import re
import xml.etree.ElementTree as ET

from findings import finding

# Values that look like secrets, whatever the resource is called.
SECRET_VALUE_PATTERNS = {
    'Google API key': re.compile(r'AIza[0-9A-Za-z_-]{35}'),
    'Firebase database URL': re.compile(r'https://[a-z0-9.-]+\.(?:firebaseio\.com|firebasedatabase\.app)', re.IGNORECASE),
    'AWS access key ID': re.compile(r'AKIA[0-9A-Z]{16}'),
    'Stripe live secret key': re.compile(r'sk_live_[0-9A-Za-z]{16,}'),
    # The key body is required: libraries contain the bare header as a plain string.
    'private key': re.compile(r'-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----(?:\s|\\r|\\n)*[A-Za-z0-9+/]{16,}'),
}
SECRET_FIX = "Remove it from the app, revoke it, and keep secrets on a server."
# shortcut: larger files are skipped and reported; read in chunks if that ever hides something.
MAX_FILE_BYTES = 50 * 1024 * 1024

def is_credential_tag(resource_name):
    """
    Determines if a resource name likely represents a credential.
    Flags names containing 'api_key', 'secret', 'token', or 'username'.
    For 'password', excludes entries that appear to be UI-related or vector paths.
    """
    resource_name_lower = resource_name.lower()
    if any(keyword in resource_name_lower for keyword in ['api_key', 'secret', 'token', 'username', 'firebase']):
        return True
    if 'password' in resource_name_lower:
        if resource_name_lower.startswith('path_'):
            return False
        if 'toggle' in resource_name_lower or 'content_description' in resource_name_lower:
            return False
        return True
    return False

def scan_strings_xml(strings_xml_path):
    """
    Parse strings.xml and scan for potential hardcoded credentials by examining
    both the resource names and their values.
    """
    try:
        root = ET.parse(strings_xml_path).getroot()
    except Exception as e:
        return [finding("Medium", "Secrets", f"strings.xml could not be checked: {e}")]

    results = []
    for string in root.findall('string'):
        resource_name = string.attrib.get('name', '')
        value = ''.join(string.itertext())
        labels = [label for label, regex in SECRET_VALUE_PATTERNS.items() if regex.search(value)]
        suspicious = bool(resource_name) and is_credential_tag(resource_name)
        if labels or suspicious:
            results.append(finding(
                "High" if labels else "Medium", "Secrets",
                f"{', '.join(labels) or 'Suspicious name'} in '{resource_name}': {value}",
                "res/values/strings.xml", SECRET_FIX))
    return results

def scan_files(decompile_output_dir):
    """
    Search assets, resources, native libraries and other packaged files for key formats.
    """
    results = []
    for folder in ('assets', 'res', 'lib', 'unknown'):
        for root_dir, _, files in os.walk(os.path.join(decompile_output_dir, folder)):
            for name in files:
                path = os.path.join(root_dir, name)
                location = os.path.relpath(path, decompile_output_dir).replace("\\", "/")
                if location == 'res/values/strings.xml':
                    continue
                try:
                    if os.path.getsize(path) > MAX_FILE_BYTES:
                        results.append(finding("Info", "Secrets", "File too large, not searched", location))
                        continue
                    with open(path, 'rb') as f:
                        # latin-1 maps every byte to one character, so binaries can be searched.
                        text = f.read().decode('latin-1')
                except OSError as e:
                    results.append(finding("Info", "Secrets", f"File could not be read: {e}", location))
                    continue
                for label, regex in SECRET_VALUE_PATTERNS.items():
                    for value in sorted(set(regex.findall(text))):
                        results.append(finding("High", "Secrets", f"{label}: {value}", location, SECRET_FIX))
    return results
