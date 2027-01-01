import os
import re
import shutil
import subprocess

WEAK_ALGOS = {
    'md5': 'MD5 is weak due to collision vulnerabilities. An attacker might generate collisions to forge data or signatures.',
    'sha1': 'SHA1 is vulnerable to collision attacks. Exploitation may allow signature forgery or data tampering.',
    '3des': '3DES (DESede) is deprecated: its 64-bit block size allows birthday attacks.',
    'des': 'DES has a short key length (56 bits) making it susceptible to brute-force attacks.',
    'rc4': 'RC4 has biases in its output stream, leading to vulnerabilities in certain protocols.',
    'md5withrsa': 'Using MD5 with RSA is insecure because MD5 is compromised, potentially allowing forged signatures.',
    'sha1withrsa': 'SHA1withRSA is considered weak due to SHA1 vulnerabilities, risking signature forgery.',
    'xor': 'XOR encryption is insecure if the key is reused or predictable. An attacker can use known-plaintext or frequency analysis to recover the plaintext and potentially the key.',
    'caesar': 'Caesar cipher is a basic substitution cipher that is trivially breakable by brute force (only 25 shifts exist).'
}

# Regex to detect potential key strings (e.g., hexadecimal keys)
KEY_REGEX = re.compile(r'["\']([A-Fa-f0-9]{16,64})["\']')

# Each name must stand alone, so 'des' does not match 'description'.
ALGO_PATTERNS = {
    algo: re.compile(rf'(?<![a-z0-9])(?:{pattern})(?![a-z0-9])', re.IGNORECASE)
    for algo, pattern in {
        'md5': 'md5',
        'sha1': 'sha-?1',
        '3des': 'desede|3des|triple-?des',
        'des': 'des',
        'rc4': 'rc4|arcfour',
        'md5withrsa': 'md5 ?withrsa',
        'sha1withrsa': 'sha1 ?withrsa',
        'xor': 'xor',
        'caesar': 'caesar',
    }.items()
}
STRING_REGEX = re.compile(r'"((?:[^"\\]|\\.)*)"')
CAMEL_CASE_REGEX = re.compile(r'(?<=[a-z])(?=[A-Z])')

def find_weak_algos(line):
    """
    Return the weak algorithms named in one line of smali. Only string literals and
    class or method names are searched, so opcodes such as xor-int are ignored.
    """
    parts = line.split(None, 1)
    texts = STRING_REGEX.findall(line)
    if not texts and len(parts) == 2 and parts[0].startswith(('invoke-', '.method', '.class')):
        texts = [parts[1]]
    # Search each text as written and with camelCase split: 'xorEncrypt' -> 'xor Encrypt'.
    texts += [CAMEL_CASE_REGEX.sub(' ', text) for text in texts]
    return [algo for algo, regex in ALGO_PATTERNS.items()
            if any(regex.search(text) for text in texts)]

def analyze_crypto(smali_dirs, app_package_prefix=None):
    """
    Recursively scan the smali directories for weak cryptographic algorithms.
    If app_package_prefix is provided, only scan files whose path contains that string.
    """
    print("\n[Crypto Check] Analyzing smali code for weak cryptographic algorithms...")
    found = False
    walk = (entry for smali_dir in smali_dirs for entry in os.walk(smali_dir))
    for root_dir, dirs, files in walk:
        for file in files:
            if not file.endswith(".smali"):
                continue
            file_path = os.path.join(root_dir, file)
            # If an app package prefix is provided, only scan files that belong to the app.
            if app_package_prefix and app_package_prefix not in file_path.replace("\\", "/"):
                continue
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    lines = f.readlines()
            except Exception as e:
                print(f"Error reading file {file_path}: {e}")
                continue
            for idx, line in enumerate(lines):
                for algo in find_weak_algos(line):
                    found = True
                    print(f"\n[Weak Crypto Detected] '{algo.upper()}' found in file: {file_path} (line {idx+1})")
                    print(f"   Explanation: {WEAK_ALGOS[algo]}")
                    keys = KEY_REGEX.findall(line)
                    if keys:
                        print("   Potential key(s) found:")
                        for k in keys:
                            print(f"      {k}")
    if not found:
        print("No weak cryptographic algorithms were detected in the smali code.")

def check_apk_signing(apk_path):
    """
    Uses the 'apksigner' tool to check the APK's signing scheme.
    Reports if only V1 signing is used, which is less secure than V2/V3.
    """
    print("\n[Signature Check] Checking APK signing scheme...")
    apksigner = shutil.which('apksigner')
    if apksigner is None:
        print("Error: apksigner tool not found. Please ensure it is installed and available in your PATH.")
        return
    try:
        result = subprocess.run(
            [apksigner, 'verify', '--verbose', os.path.abspath(apk_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors='replace'
        )
        if result.returncode != 0:
            print("Warning: APK signature verification failed:")
            print((result.stdout + result.stderr).strip())
            return

        # Lines look like: "Verified using v2 scheme (APK Signature Scheme v2): true"
        schemes = set(re.findall(r'^Verified using (v[\d.]+) scheme.*: true\s*$',
                                 result.stdout, re.MULTILINE))

        if schemes & {'v2', 'v3', 'v3.1'}:
            print("APK uses V2 (or later) signing, which is considered secure.")
        elif 'v1' in schemes:
            print("Warning: APK uses only V1 signing, which is insecure compared to V2/V3.")
        else:
            print("Unable to determine the signature scheme from apksigner output.")
    except Exception as e:
        print(f"Error checking APK signature: {e}")
