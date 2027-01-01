#!/usr/bin/env python3
"""
Decompile an APK, rebuild it and sign it with your own key:
    python source/resign.py app.apk [-o out.apk] [--keystore my.keystore]

The keystore is created on first use. For your own keystore, put its password
in the ANDROSCOPE_KEYSTORE_PASSWORD environment variable.
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile

from main import decompile_apk

PASSWORD_VARIABLE = "ANDROSCOPE_KEYSTORE_PASSWORD"
# Only protects the generated test key, which is not meant for releasing apps.
DEFAULT_PASSWORD = "androscope"
DEFAULT_KEYSTORE = os.path.join(os.path.expanduser("~"), ".androscope", "resign.keystore")
TOOLS = ("apktool", "zipalign", "apksigner", "keytool")

def run(tool, *args):
    """
    Run one build tool without a shell and stop with its output if it fails.
    """
    result = subprocess.run(
        [shutil.which(tool), *args],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT
    )
    if result.returncode != 0:
        sys.exit(f"Error: {tool} failed:\n{result.stdout.decode(errors='replace')}")

def ensure_keystore(path):
    """
    Generate a signing key at path if there is none. An existing file is never replaced.
    """
    if os.path.exists(path):
        return
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, mode=0o700, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=folder) as temp_dir:
        new_key = os.path.join(temp_dir, "new.keystore")
        run("keytool", "-genkeypair", "-keystore", new_key, "-storetype", "PKCS12",
            "-storepass:env", PASSWORD_VARIABLE, "-alias", "androscope",
            "-keyalg", "RSA", "-keysize", "2048", "-validity", "10000", "-dname", "CN=AndroScope")
        os.chmod(new_key, 0o600)
        try:
            # Unlike a rename, a link fails if another run created the key meanwhile.
            os.link(new_key, path)
        except FileExistsError:
            return
    print(f"Generated a new signing key: {path}", file=sys.stderr)

def resign(apk_path, output_path, keystore):
    missing = [tool for tool in TOOLS if shutil.which(tool) is None]
    if missing:
        sys.exit("Error: not found on PATH: " + ", ".join(missing))
    os.environ.setdefault(PASSWORD_VARIABLE, DEFAULT_PASSWORD)
    ensure_keystore(keystore)

    with tempfile.TemporaryDirectory() as temp_dir:
        # Fixed names, for the same Windows .bat reason as in main.py.
        original, built, aligned = (os.path.join(temp_dir, name)
                                    for name in ("app.apk", "built.apk", "aligned.apk"))
        shutil.copyfile(apk_path, original)
        source_dir = os.path.join(temp_dir, "decompiled_app")
        decompile_apk(original, source_dir)
        run("apktool", "b", source_dir, "-o", built)
        # Alignment has to happen before signing, or the signature breaks.
        run("zipalign", "-p", "-f", "4", built, aligned)
        run("apksigner", "sign", "--ks", os.path.abspath(keystore),
            "--ks-pass", f"env:{PASSWORD_VARIABLE}", aligned)
        shutil.copyfile(aligned, output_path)

def main():
    parser = argparse.ArgumentParser(description="Rebuild an APK and sign it with your own key")
    parser.add_argument("apk", help="Path to the APK file")
    parser.add_argument("-o", "--output", help="where to write the result (default: <name>-resigned.apk)")
    parser.add_argument("--keystore", default=DEFAULT_KEYSTORE, help="signing keystore, created if missing")
    args = parser.parse_args()

    if not os.path.isfile(args.apk):
        sys.exit(f"Error: cannot read APK: {args.apk}")
    output = args.output or os.path.splitext(args.apk)[0] + "-resigned.apk"
    if os.path.exists(output) and os.path.samefile(args.apk, output):
        sys.exit("Error: the output must not be the input file.")
    resign(args.apk, output, args.keystore)
    print(f"Re-signed APK written to {output}")

if __name__ == "__main__":
    main()
