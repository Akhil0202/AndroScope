import re
import xml.etree.ElementTree as ET

# Values that look like secrets, whatever the resource is called.
SECRET_VALUE_PATTERNS = {
    'Google API key': re.compile(r'AIza[0-9A-Za-z_-]{35}'),
    'Firebase database URL': re.compile(r'https://[a-z0-9.-]+\.(?:firebaseio\.com|firebasedatabase\.app)', re.IGNORECASE),
    'AWS access key ID': re.compile(r'AKIA[0-9A-Z]{16}'),
    'Stripe live secret key': re.compile(r'sk_live_[0-9A-Za-z]{16,}'),
    'private key': re.compile(r'-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----'),
}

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
        tree = ET.parse(strings_xml_path)
        root = tree.getroot()
    except Exception as e:
        print("Error parsing strings.xml:", e)
        return

    vulnerabilities_found = False
    print("\nScanning strings.xml for potential hardcoded credentials (names and values):")
    for string in root.findall('string'):
        resource_name = string.attrib.get('name', '')
        value = ''.join(string.itertext())
        reasons = [label for label, regex in SECRET_VALUE_PATTERNS.items() if regex.search(value)]
        if resource_name and is_credential_tag(resource_name):
            reasons.insert(0, 'suspicious name')
        if reasons:
            vulnerabilities_found = True
            print(f"  - Potential issue in '{resource_name}' ({', '.join(reasons)}): {value}")
    if not vulnerabilities_found:
        print("No hardcoded credentials found in strings.xml.")
