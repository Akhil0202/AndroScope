#!/usr/bin/env python3
"""Local web page for AndroScope: python source/web.py, then open http://127.0.0.1:8000"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAIN = os.path.join(os.path.dirname(os.path.abspath(__file__)), "main.py")
MAX_APK_BYTES = 500 * 1024 * 1024
SCAN_TIMEOUT = 600

PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AndroScope</title>
<style>
  :root { color-scheme: light dark; }
  body { font: 16px/1.5 system-ui, sans-serif; max-width: 60rem; margin: 2rem auto; padding: 0 1rem; }
  section { border: 1px solid #8886; border-radius: 8px; padding: 0 1rem 1rem; margin-top: 1rem; }
  p { margin: .25rem 0; overflow-wrap: anywhere; white-space: pre-wrap; }
  .finding { background: #f59e0b33; border-left: 4px solid #d97706; padding: .25rem .5rem; }
</style>
</head>
<body>
<h1>AndroScope</h1>
<form>
  <label>APK file <input type="file" accept=".apk" required></label>
  <button>Scan</button>
</form>
<p id="status" role="status"></p>
<main></main>
<script>
const form = document.querySelector('form'), input = form.querySelector('input'),
      button = form.querySelector('button'), status = document.getElementById('status'),
      results = document.querySelector('main');
const SECTIONS = [['Scanning strings.xml', 'Strings'], ['Analyzing AndroidManifest', 'Manifest'],
                  ['[Crypto Check]', 'Code'], ['[Signature Check]', 'Signature']];
const FINDING = /^(Warning|Error)|Potential issue|\\[Weak Crypto|\\[Hardcoded Secret/;

// textContent only: the report holds text taken from the APK, which is untrusted.
function add(parent, tag, text) {
  const element = parent.appendChild(document.createElement(tag));
  element.textContent = text;
  return element;
}

function show(report) {
  let box;
  const progress = /^(Decompiling APK|APK decompiled)/;
  for (const line of report.split('\\n').filter(line => line.trim() && !progress.test(line))) {
    const section = SECTIONS.find(([start]) => line.startsWith(start));
    if (section || !box) {
      box = add(results, 'section', '');
      add(box, 'h2', section ? section[1] : 'General');
    }
    const p = add(box, 'p', line);
    if (FINDING.test(line.trim())) p.className = 'finding';
  }
}

form.onsubmit = async event => {
  event.preventDefault();
  results.replaceChildren();
  button.disabled = true;
  status.textContent = 'Scanning. Large apps can take a few minutes.';
  try {
    const response = await fetch('/scan', {method: 'POST', headers: {'X-AndroScope': '1'}, body: input.files[0]});
    const text = await response.text();
    if (!response.ok) throw new Error(text);
    show(text);
    status.textContent = results.querySelectorAll('.finding').length + ' highlighted findings.';
  } catch (error) {
    status.textContent = 'Scan failed: ' + error.message;
  }
  button.disabled = false;
};
</script>
</body>
</html>
"""

def scan(apk_path):
    """
    Run the command line scanner and return (succeeded, report).
    """
    try:
        result = subprocess.run(
            [sys.executable, MAIN, apk_path],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            env={**os.environ, "PYTHONIOENCODING": "utf-8"},
            encoding="utf-8", errors="replace",
            # shortcut: kills main.py only, a hung apktool may live on; kill the process group if seen.
            timeout=SCAN_TIMEOUT
        )
    except subprocess.TimeoutExpired:
        return False, "The scan took too long and was stopped."
    # Drop the temporary folder from file paths.
    report = re.sub(r"(?<=found in file: ).*?decompiled_app[\\/]", "", result.stdout)
    return result.returncode == 0, report

class Handler(BaseHTTPRequestHandler):
    def reply(self, status, text, content_type="text/plain"):
        body = text.encode("utf-8", errors="replace")
        self.send_response(status)
        self.send_header("Content-Type", content_type + "; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def local_host(self):
        # Stops another website from reaching this server through its own domain name.
        port = self.server.server_address[1]
        return self.headers.get("Host") in (f"127.0.0.1:{port}", f"localhost:{port}")

    def do_GET(self):
        if not self.local_host() or self.path != "/":
            return self.reply(404, "Not found")
        self.reply(200, PAGE, "text/html")

    def do_POST(self):
        # Other websites cannot send this header without permission, which is never given.
        if not self.local_host() or self.path != "/scan" or self.headers.get("X-AndroScope") != "1":
            return self.reply(403, "Forbidden")
        length = self.headers.get("Content-Length", "")
        if not length.isdigit() or not 0 < int(length) <= MAX_APK_BYTES:
            return self.reply(413, "The APK is empty or larger than 500 MB.")
        with tempfile.TemporaryDirectory() as temp_dir:
            apk_path = os.path.join(temp_dir, "upload.apk")
            remaining = int(length)
            with open(apk_path, "wb") as f:
                while remaining:
                    chunk = self.rfile.read(min(remaining, 1 << 20))
                    if not chunk:
                        return self.reply(400, "The upload was cut off.")
                    f.write(chunk)
                    remaining -= len(chunk)
            succeeded, report = scan(apk_path)
        self.reply(200 if succeeded else 500, report)

def main():
    parser = argparse.ArgumentParser(description="Local web page for AndroScope")
    parser.add_argument("--port", type=int, default=8000)
    port = parser.parse_args().port
    missing = [tool for tool in ("apktool", "apksigner") if shutil.which(tool) is None]
    if missing:
        print("Warning: not found on PATH:", ", ".join(missing))
    # 127.0.0.1 only: this must not be reachable from the network.
    with ThreadingHTTPServer(("127.0.0.1", port), Handler) as server:
        print(f"Open http://127.0.0.1:{port} (Ctrl+C to stop)")
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass

if __name__ == "__main__":
    main()
