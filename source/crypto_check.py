import os
import re
import shutil
import subprocess

from code_check import check_methods
from findings import finding
from strings_check import SECRET_FIX, SECRET_VALUE_PATTERNS

WEAK_ALGOS = {
    'md5': 'MD5 is weak due to collision vulnerabilities. An attacker might generate collisions to forge data or signatures.',
    'sha1': 'SHA1 is vulnerable to collision attacks. Exploitation may allow signature forgery or data tampering.',
    '3des': '3DES (DESede) is deprecated: its 64-bit block size allows birthday attacks.',
    'des': 'DES has a short key length (56 bits) making it susceptible to brute-force attacks.',
    'rc4': 'RC4 has biases in its output stream, leading to vulnerabilities in certain protocols.',
    'md5withrsa': 'Using MD5 with RSA is insecure because MD5 is compromised, potentially allowing forged signatures.',
    'sha1withrsa': 'SHA1withRSA is considered weak due to SHA1 vulnerabilities, risking signature forgery.',
    'xor': 'XOR encryption is insecure if the key is reused or predictable. An attacker can use known-plaintext or frequency analysis to recover the plaintext and potentially the key.',
    'caesar': 'Caesar cipher is a basic substitution cipher that is trivially breakable by brute force (only 25 shifts exist).',
    'aes-ecb': 'ECB mode encrypts equal blocks to equal output, so patterns in the data stay visible.'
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
        'aes-ecb': r'aes(?:_\d+)?/ecb',
    }.items()
}
# Only as a cipher name: 'des' is also an ordinary word in French and Spanish.
ALGO_PATTERNS['des'] = re.compile(r'^des(?=$|/)|anddes(?![a-z0-9])|\bdeskeyspec\b', re.IGNORECASE)
STRING_REGEX = re.compile(r'"((?:[^"\\]|\\.)*)"')
CAMEL_CASE_REGEX = re.compile(r'(?<=[a-z])(?=[A-Z])')
# shortcut: library code is recognised by folder only, so code hidden under these
# names is missed; match known libraries by content if that matters.
LIBRARY_DIRS = ('android/', 'androidx/', 'kotlin/', 'kotlinx/', 'com/google/')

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
    algos = [algo for algo, regex in ALGO_PATTERNS.items()
             if any(regex.search(text) for text in texts)]
    # Platform methods such as BigInteger.xor are arithmetic, not encryption.
    if 'xor' in algos and parts[0].startswith('invoke-') and '}, Ljava/' in line:
        algos.remove('xor')
    return algos

def find_secrets(line):
    """
    Return (kind, value) for each string literal in a smali line that looks like a secret.
    """
    return [(label, value) for value in STRING_REGEX.findall(line)
            for label, regex in SECRET_VALUE_PATTERNS.items() if regex.search(value)]

def analyze_crypto(smali_dirs, app_package_prefix=None):
    """
    Scan the app's smali code. Library folders are skipped, except the app's own package.
    """
    results = []
    scanned = skipped = 0
    walk = ((smali_dir, entry) for smali_dir in smali_dirs for entry in os.walk(smali_dir))
    for smali_dir, (root_dir, dirs, files) in walk:
        for file in files:
            if not file.endswith(".smali"):
                continue
            file_path = os.path.join(root_dir, file)
            relative = os.path.relpath(file_path, smali_dir).replace("\\", "/")
            own = app_package_prefix and relative.startswith(app_package_prefix + "/")
            if relative.startswith(LIBRARY_DIRS) and not own:
                skipped += 1
                continue
            name = f"{os.path.basename(smali_dir)}/{relative}"
            try:
                with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                    lines = f.readlines()
            except Exception as e:
                results.append(finding("Medium", "Code", f"File could not be checked: {e}", name))
                continue
            scanned += 1
            for idx, line in enumerate(lines, 1):
                for label, value in find_secrets(line):
                    results.append(finding("High", "Secrets", f"{label}: {value}", f"{name}:{idx}", SECRET_FIX))
                for algo in find_weak_algos(line):
                    keys = KEY_REGEX.findall(line)
                    title = WEAK_ALGOS[algo] + (f" Potential key(s): {', '.join(keys)}" if keys else "")
                    results.append(finding("Medium", "Crypto", f"{algo.upper()}: {title}", f"{name}:{idx}",
                                           "Use AES-GCM for encryption and SHA-256 or better for hashing."))
            results += check_methods(lines, name)
    if scanned:
        results.append(finding("Info", "Code", f"Scanned {scanned} smali files, skipped {skipped} library files."))
    else:
        results.append(finding("Medium", "Code", "No app code was scanned, so this is not a clean result."))
    return results

def check_apk_signing(apk_path):
    """
    Uses the 'apksigner' tool to check the APK's signing scheme.
    Reports if only V1 signing is used, which is less secure than V2/V3.
    """
    def result_of(severity, title, fix=""):
        return [finding(severity, "Signature", title, "", fix)]

    apksigner = shutil.which('apksigner')
    if apksigner is None:
        return result_of("Medium", "Signature not checked: apksigner was not found on your PATH.")
    try:
        result = subprocess.run(
            [apksigner, 'verify', '--verbose', os.path.abspath(apk_path)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            errors='replace'
        )
        if result.returncode != 0:
            return result_of("High", "APK signature verification failed: "
                             + (result.stdout + result.stderr).strip())

        # Lines look like: "Verified using v2 scheme (APK Signature Scheme v2): true"
        schemes = set(re.findall(r'^Verified using (v[\d.]+) scheme.*: true\s*$',
                                 result.stdout, re.MULTILINE))

        if schemes & {'v2', 'v3', 'v3.1'}:
            return result_of("Info", "APK uses V2 (or later) signing, which is considered secure.")
        if 'v1' in schemes:
            return result_of("High", "APK uses only V1 signing, which is insecure compared to V2/V3.",
                             "Sign with APK Signature Scheme v2 or later.")
        return result_of("Medium", "Unable to determine the signature scheme from apksigner output.")
    except Exception as e:
        return result_of("Medium", f"Signature not checked: {e}")
