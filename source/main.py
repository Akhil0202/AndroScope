#!/usr/bin/env python3
import argparse
import json
import shutil
import subprocess
import sys
import tempfile
import os
import xml.etree.ElementTree as ET

import manifest_check
import strings_check
import crypto_check
from findings import SEVERITIES, finding

def decompile_apk(apk_path, output_dir):
    """
    Decompile the APK using Apktool.
    """
    apktool = shutil.which("apktool")
    if apktool is None:
        print("Error: apktool not found. Please ensure it is installed and available in your PATH.", file=sys.stderr)
        sys.exit(1)
    # No shell, so characters in the APK's file name are never run as commands.
    # The absolute path stops a name starting with '-' being read as an option.
    command = [apktool, "d", os.path.abspath(apk_path), "-o", output_dir, "-f"]
    try:
        subprocess.run(
            command,
            check=True,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE
        )
        print(f"APK decompiled successfully into {output_dir}", file=sys.stderr)
    except subprocess.CalledProcessError as e:
        print("Error during APK decompilation:", file=sys.stderr)
        print(e.stderr.decode(errors="replace"), file=sys.stderr)
        sys.exit(1)

def get_smali_dirs(decompile_output_dir):
    """
    Return every smali folder: smali, plus smali_classes2 and so on for multidex apps.
    """
    return sorted(
        os.path.join(decompile_output_dir, name)
        for name in os.listdir(decompile_output_dir)
        if name == "smali" or name.startswith("smali_classes")
    )

def get_app_package_prefix(manifest_path):
    """
    Extracts the package name from AndroidManifest.xml and converts it to a directory path format.
    For example, 'com.example.myapp' becomes 'com/example/myapp'.
    """
    try:
        tree = ET.parse(manifest_path)
        root = tree.getroot()
        package_name = root.attrib.get("package")
        if package_name:
            return package_name.replace('.', '/')
    except Exception as e:
        print("Error extracting package prefix from manifest:", e, file=sys.stderr)
    return None

def run_checks(apk_path, output_dir):
    """
    Run every check on a decompiled APK and return the findings, most severe first.
    """
    manifest_path = os.path.join(output_dir, "AndroidManifest.xml")
    strings_xml_path = os.path.join(output_dir, "res", "values", "strings.xml")
    smali_dirs = get_smali_dirs(output_dir)

    results = []
    if os.path.exists(strings_xml_path):
        results += strings_check.scan_strings_xml(strings_xml_path)
    else:
        results.append(finding("Info", "Secrets", "No strings.xml file was found."))
    results += strings_check.scan_files(output_dir)

    app_package_prefix = None
    if os.path.exists(manifest_path):
        app_package_prefix = get_app_package_prefix(manifest_path)
        results += manifest_check.analyze_manifest(manifest_path)
    else:
        results.append(finding("Medium", "Manifest", "AndroidManifest.xml was not found."))

    results += crypto_check.analyze_crypto(smali_dirs, app_package_prefix)
    results += crypto_check.check_apk_signing(apk_path)
    return sorted(results, key=lambda item: SEVERITIES.index(item["severity"]))

def print_report(results):
    for item in results:
        print(f"[{item['severity']}] {item['section']}: {item['title']}")
        if item["location"]:
            print(f"    Where: {item['location']}")
        if item["fix"]:
            print(f"    Fix: {item['fix']}")

def main():
    parser = argparse.ArgumentParser(
        description="APK Vulnerability Scanner with Modular Checks"
    )
    parser.add_argument("apk", help="Path to the APK file")
    parser.add_argument("--json", action="store_true", help="print the findings as JSON")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory() as temp_dir:
        # Tools only see this fixed name: on Windows they are .bat files, where
        # characters like '&' in the user's file name could run commands.
        apk_path = os.path.join(temp_dir, "app.apk")
        try:
            shutil.copyfile(args.apk, apk_path)
        except OSError as e:
            print(f"Error: cannot read APK: {e}", file=sys.stderr)
            sys.exit(1)

        decompile_output_dir = os.path.join(temp_dir, "decompiled_app")
        print("Decompiling APK...", file=sys.stderr)
        decompile_apk(apk_path, decompile_output_dir)
        results = run_checks(apk_path, decompile_output_dir)

    if args.json:
        print(json.dumps(results))
    else:
        print_report(results)

if __name__ == "__main__":
    main()
