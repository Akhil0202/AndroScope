"""Self-check: python source/test_checks.py"""
import contextlib
import io
import os
import tempfile
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import crypto_check
import manifest_check
import web

def output(function, *args):
    buffer = io.StringIO()
    with contextlib.redirect_stdout(buffer):
        function(*args)
    return buffer.getvalue()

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
    result = output(crypto_check.analyze_crypto, [smali], 'com/example/app')
    assert 'AWS access key ID' in result and "'MD5'" not in result, result
    assert "'MD5'" in output(crypto_check.analyze_crypto, [smali], 'androidx')
    assert 'not a clean result' in output(crypto_check.analyze_crypto, [os.path.join(temp, 'none')])

    manifest = os.path.join(temp, 'AndroidManifest.xml')
    write(manifest, '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application>'
                    '<service android:name="Private"/><provider android:name="Old"/>'
                    '<receiver android:name="Filtered"><intent-filter/></receiver>'
                    '</application></manifest>')
    result = output(manifest_check.analyze_manifest, manifest)
    assert 'Filtered' in result and 'Private' not in result and 'Old' not in result, result
    write(os.path.join(temp, 'apktool.yml'), "sdkInfo:\n  targetSdkVersion: '16'\n")
    assert "'Old' is exported" in output(manifest_check.analyze_manifest, manifest)

# The web page must refuse requests that another website could make.
web.scan = lambda apk_path: (True, open(apk_path).read())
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
