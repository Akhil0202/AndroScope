"""Self-check: python source/test_checks.py"""
import os
import shutil
import tempfile
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import code_check
import crypto_check
import manifest_check
import resign
import strings_check
import web

def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w') as f:
        f.write(text)

for literal, expected in [
    ('DES', ['des']), ('DES/CBC/PKCS5Padding', ['des']), ('PBEWithMD5AndDES', ['des']),
    ('Liste des fichiers', []), ('DESede/CBC', ['3des']), ('SHA-1', ['sha1']),
    ('AES/ECB/PKCS5Padding', ['aes-ecb']), ('RSA/ECB/OAEPPadding', []), ('AES/GCM/NoPadding', []),
]:
    found = crypto_check.find_weak_algos(f'const-string v0, "{literal}"')
    assert found == expected, (literal, found)
assert crypto_check.find_weak_algos('new-instance v0, Ljavax/crypto/spec/DESKeySpec;') == []
assert crypto_check.find_weak_algos(
    'invoke-direct {v0}, Ljavax/crypto/spec/DESKeySpec;-><init>([B)V') == ['des']
assert crypto_check.find_weak_algos('invoke-virtual {v0, v1}, Ljava/math/BigInteger;->xor(I)I') == []
assert crypto_check.find_weak_algos('invoke-static {v0}, Lcom/a/B;->xorEncrypt(I)I') == ['xor']

with tempfile.TemporaryDirectory() as temp:
    smali = os.path.join(temp, 'smali')
    write(os.path.join(smali, 'com', 'other', 'A.smali'), 'const-string v0, "AKIAABCDEFGHIJKLMNOP"\n')
    write(os.path.join(smali, 'androidx', 'B.smali'), 'const-string v0, "MD5"\n')
    def text(results):
        return '\n'.join(f"{r['severity']} {r['title']}" for r in results)

    result = text(crypto_check.analyze_crypto([smali], 'com/example/app'))
    assert 'AWS access key ID' in result and 'MD5:' not in result, result
    assert 'MD5:' in text(crypto_check.analyze_crypto([smali], 'androidx'))
    assert 'not a clean result' in text(crypto_check.analyze_crypto([os.path.join(temp, 'none')]))

    write(os.path.join(temp, 'assets', 'config.json'), '{"k": "AKIAABCDEFGHIJKLMNOP"}')
    write(os.path.join(temp, 'lib', 'x.so'), '\x00-----BEGIN PRIVATE KEY-----\x00')
    result = strings_check.scan_files(temp)
    assert [r['location'] for r in result] == ['assets/config.json'], result

    manifest = os.path.join(temp, 'AndroidManifest.xml')
    write(manifest, '<manifest xmlns:android="http://schemas.android.com/apk/res/android">'
                    '<permission android:name="p.SIG" android:protectionLevel="signature"/>'
                    '<permission android:name="p.WEAK"/>'
                    '<application android:networkSecurityConfig="@xml/net">'
                    '<service android:name="Private"/><provider android:name="Old"/>'
                    '<receiver android:name="Filtered"><intent-filter/></receiver>'
                    '<service android:name="Guarded" android:exported="true" android:permission="p.SIG"/>'
                    '<activity android:name="Main" android:exported="true"><intent-filter>'
                    '<action android:name="android.intent.action.MAIN"/>'
                    '<category android:name="android.intent.category.LAUNCHER"/></intent-filter></activity>'
                    '<activity android:name="Link" android:exported="true"><intent-filter>'
                    '<category android:name="android.intent.category.BROWSABLE"/>'
                    '<data android:scheme="myapp"/></intent-filter></activity>'
                    '</application></manifest>')
    write(os.path.join(temp, 'res', 'xml', 'net.xml'),
          '<network-security-config><base-config cleartextTrafficPermitted="true"><trust-anchors>'
          '<certificates src="user"/></trust-anchors></base-config></network-security-config>')
    write(os.path.join(temp, 'apktool.yml'), "sdkInfo:\n  minSdkVersion: '19'\n  targetSdkVersion: '30'\n")
    result = text(manifest_check.analyze_manifest(manifest))
    for expected in ["Medium Component 'Filtered'", "Info Component 'Guarded'", 'p.WEAK', 'Deep link scheme myapp',
                     'Unencrypted traffic', 'User-installed certificates', 'minSdkVersion is 19']:
        assert expected in result, (expected, result)
    for unwanted in ["'Private'", "'Old'", "'Main'", 'p.SIG\' can be']:
        assert unwanted not in result, (unwanted, result)
    write(os.path.join(temp, 'apktool.yml'), "sdkInfo:\n  targetSdkVersion: '16'\n")
    assert "'Old' is exported" in text(manifest_check.analyze_manifest(manifest))

def titles(source):
    return [r['title'] for r in code_check.check_methods(source.split('\n'), 'TokenMaker.smali')]

def method(header, *body):
    return '\n'.join([f'.method public {header}', *body, '.end method'])

assert titles(method('checkServerTrusted()V', '.registers 1', 'return-void'))
assert not titles(method('checkServerTrusted()V', 'invoke-static {}, La;->check()V', 'return-void'))
verify = 'verify(Ljava/lang/String;Ljavax/net/ssl/SSLSession;)Z'
assert titles(method(verify, 'const/4 v0, 0x1', 'return v0'))
assert not titles(method(verify, 'const/4 v0, 0x0', 'return v0'))
key = ['const-string v0, "secret"', 'invoke-virtual {v0}, Ljava/lang/String;->getBytes()[B',
       'move-result-object v1']
spec = 'invoke-direct {v2, v1, v0}, Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V'
assert titles(method('a()V', *key, spec)) == ['Encryption key is hardcoded']
assert not titles(method('a()V', *key, 'invoke-static {}, La;->random()[B', 'move-result-object v1', spec))
enable = 'invoke-virtual {v0, v1}, Landroid/webkit/WebSettings;->setJavaScriptEnabled(Z)V'
assert titles(method('a()V', 'const/4 v1, 0x1', enable))
assert not titles(method('a()V', 'const/4 v1, 0x0', enable))
assert titles(method('a()V', 'invoke-direct {v0}, Ljava/util/Random;-><init>()V'))

# The signing key is created once and never replaced.
if shutil.which('keytool'):
    os.environ.setdefault(resign.PASSWORD_VARIABLE, resign.DEFAULT_PASSWORD)
    with tempfile.TemporaryDirectory() as temp:
        keystore = os.path.join(temp, 'new', 'k.keystore')
        resign.ensure_keystore(keystore)
        with open(keystore, 'rb') as f:
            first = f.read()
        resign.ensure_keystore(keystore)
        with open(keystore, 'rb') as f:
            assert first and f.read() == first

# The web page must refuse requests that another website could make.
web.scan = lambda apk_path: (True, open(apk_path).read())  # stub
web.Handler.log_message = lambda *args: None
server = ThreadingHTTPServer(('127.0.0.1', 0), web.Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()

def post(headers):
    url = f'http://127.0.0.1:{server.server_address[1]}/scan'
    try:
        with urllib.request.urlopen(urllib.request.Request(url, b'apk bytes', headers)) as response:
            return response.status, response.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, ''

# Skip any proxy set in the environment for these local requests.
urllib.request.install_opener(urllib.request.build_opener(urllib.request.ProxyHandler({})))
assert post({'X-AndroScope': '1'}) == (200, 'apk bytes')
assert post({})[0] == 403
assert post({'X-AndroScope': '1', 'Host': 'evil.example'})[0] == 403
server.shutdown()
server.server_close()

print("OK")
