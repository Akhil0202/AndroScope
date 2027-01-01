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

PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>AndroScope</title>
<style>
  :root { color-scheme: light dark; --bg: #f5f6f8; --card: #fff; --text: #17191c; --muted: #646b75;
          --line: #e3e6ea; --accent: #4f46e5; --warn: #d97706; --secret: #dc2626; }
  @media (prefers-color-scheme: dark) {
    :root { --bg: #0f1115; --card: #181b21; --text: #e8eaed; --muted: #9aa2ad; --line: #2a2f37; --accent: #818cf8; }
  }
  body { font: 15px/1.5 system-ui, sans-serif; background: var(--bg); color: var(--text);
         max-width: 44rem; margin: 0 auto; padding: 3rem 1rem; }
  header { text-align: center; }
  h1 { margin: 0; font-size: 2rem; letter-spacing: -.02em; }
  header p, .note { color: var(--muted); }
  .drop { position: relative; display: block; margin: 2rem 0 1rem; padding: 2.5rem 1rem; text-align: center;
          background: var(--card); border: 2px dashed var(--line); border-radius: 16px; }
  .drop:hover, .drop:focus-within { border-color: var(--accent); }
  .drop strong { display: block; color: var(--accent); font-size: 1.1rem; }
  .drop input { position: absolute; inset: 0; width: 100%; height: 100%; opacity: 0; cursor: pointer; }
  #status { text-align: center; font-weight: 600; min-height: 1.5em; }
  section { background: var(--card); border: 1px solid var(--line); border-radius: 12px;
            padding: .5rem 1.25rem 1rem; margin-top: 1rem; }
  h2 { display: flex; justify-content: space-between; align-items: center; font-size: 1.05rem; }
  h2 span { font-size: .8rem; font-weight: 600; color: var(--muted); border: 1px solid var(--line);
            border-radius: 99px; padding: .1rem .6rem; }
  p { margin: .4rem 0; overflow-wrap: anywhere; white-space: pre-wrap; }
  .finding { border-left: 3px solid var(--warn); border-radius: 4px; padding: .4rem .75rem;
             background: color-mix(in srgb, var(--warn) 9%, transparent); }
  .finding.secret { border-color: var(--secret); background: color-mix(in srgb, var(--secret) 9%, transparent); }
  .finding small { display: block; color: var(--muted); }
</style>
</head>
<body>
<header>
  <h1>AndroScope</h1>
  <p>Check an Android app for common security problems.</p>
</header>
<label class="drop">
  <strong>Choose an APK or drop it here</strong>
  <span class="note">The scan starts right away. The file stays on this computer.</span>
  <input type="file" accept=".apk">
</label>
<p id="status" role="status"></p>
<main></main>
<script>
const input = document.querySelector('input'), status = document.getElementById('status'),
      results = document.querySelector('main');
const SECTIONS = [['Scanning strings.xml', 'Strings'], ['Analyzing AndroidManifest', 'Manifest'],
                  ['[Crypto Check]', 'Code'], ['[Signature Check]', 'Signature']];
const FINDING = /^(Warning|Error|Unable)|Potential issue|\[Weak Crypto|\[Hardcoded Secret/;
const SECRET = /Potential issue|\[Hardcoded Secret/;
const PROGRESS = /^(Decompiling APK|APK decompiled)/;

// textContent only: the report holds text taken from the APK, which is untrusted.
function add(parent, tag, text, className = '') {
  const element = parent.appendChild(document.createElement(tag));
  element.textContent = text;
  element.className = className;
  return element;
}

function show(report) {
  let box, badge, last, count;
  function open(title) {
    box = add(results, 'section', '');
    const heading = add(box, 'h2', title);
    badge = add(heading, 'span', '0 issues');
    count = 0;
    last = null;
  }
  for (const line of report.split('\n')) {
    const text = line.trim();
    if (!text || PROGRESS.test(text)) continue;
    const section = SECTIONS.find(([start]) => text.startsWith(start));
    if (section) {
      open(section[1]);
      continue;
    }
    if (!box) open('General');
    if (last && line.startsWith('   ')) {
      add(last, 'small', text);
    } else if (FINDING.test(text)) {
      const shown = text.replace(/^(- |Warning: |\[Weak Crypto Detected\] |\[Hardcoded Secret\] )/, '');
      last = add(box, 'p', shown, SECRET.test(text) ? 'finding secret' : 'finding');
      badge.textContent = ++count + (count === 1 ? ' issue' : ' issues');
    } else {
      add(box, 'p', text, 'note');
      last = null;
    }
  }
}

input.onchange = async () => {
  const file = input.files[0];
  if (!file) return;
  results.replaceChildren();
  input.disabled = true;
  status.textContent = 'Scanning ' + file.name + '. Large apps can take a few minutes.';
  try {
    const response = await fetch('/scan', {method: 'POST', headers: {'X-AndroScope': '1'}, body: file});
    const text = await response.text();
    if (!response.ok) throw new Error(text);
    show(text);
    const total = results.querySelectorAll('.finding').length;
    status.textContent = file.name + ': ' + total + (total === 1 ? ' issue found.' : ' issues found.');
  } catch (error) {
    status.textContent = 'Scan failed.';
    add(results, 'section', '').appendChild(document.createElement('p')).textContent = error.message;
  }
  input.disabled = false;
  input.value = '';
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
