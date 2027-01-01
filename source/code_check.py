"""
Checks that need to look at a whole method: TLS, WebView, keys and random numbers.

shortcut: register values are followed line by line inside one method, so values
passed through fields, other methods or branches are missed; use a real dataflow
tool (for example Semgrep on jadx output) if that matters.
"""
import re

from findings import finding

REGISTER = re.compile(r'\b[vp]\d+\b')
# Instructions that use their first register without changing it.
KEEPS_FIRST = ('invoke-', 'if-', 'iput', 'sput', 'aput', 'return', 'throw', 'monitor-',
               'check-cast', 'fill-array-data', 'packed-switch', 'sparse-switch')
SECURITY_WORDS = re.compile(r'key|token|passw|secret|otp|nonce|salt|crypt|auth|session', re.IGNORECASE)

def invoke_registers(line):
    """
    Return the registers passed to an invoke line, including 'v0 .. v5' ranges.
    """
    inside = line[line.find('{') + 1:line.find('}')]
    if '..' in inside:
        first, last = (part.strip() for part in inside.split('..'))
        return [f'{first[0]}{n}' for n in range(int(first[1:]), int(last[1:]) + 1)]
    return REGISTER.findall(inside)

def methods(lines):
    """
    Yield (header, [(line number, text)]) for every method in a smali file.
    """
    header, body = None, []
    for number, raw in enumerate(lines, 1):
        line = raw.strip()
        if line.startswith('.method'):
            header, body = line, []
        elif line == '.end method' and header:
            yield header, body
            header = None
        elif header and line and not line.startswith('#'):
            body.append((number, line))

def instructions(body):
    """
    Drop labels, directives and annotation contents.
    """
    result, annotation = [], False
    for _, line in body:
        if line.startswith(('.annotation', '.end annotation')):
            annotation = line.startswith('.annotation')
        elif not annotation and not line.startswith(('.', ':')) and line != 'nop':
            result.append(line)
    return result

def check_tls(header, body, location):
    code = instructions(body)
    results = []
    def report(title, fix, line=None):
        results.append(finding("High", "Network", title, location(line or body[0][0] if body else 0), fix))

    if ' abstract ' in header or ' native ' in header:
        return results
    if 'checkServerTrusted(' in header and code == ['return-void']:
        report("TrustManager accepts any server certificate (empty checkServerTrusted)",
               "Delete the custom TrustManager and use the system default.")
    if header.endswith('verify(Ljava/lang/String;Ljavax/net/ssl/SSLSession;)Z') and len(code) == 2 \
            and re.match(r'const(/4)? [vp]\d+, 0x1$', code[0]) and code[1].startswith('return '):
        report("HostnameVerifier accepts any host name",
               "Delete the custom HostnameVerifier and use the default.")
    for number, line in body:
        if 'onReceivedSslError(' in header and 'Landroid/webkit/SslErrorHandler;->proceed()V' in line:
            report("WebView ignores certificate errors (onReceivedSslError calls proceed)",
                   "Call handler.cancel() instead.", number)
        if 'ALLOW_ALL_HOSTNAME_VERIFIER' in line or 'Lorg/apache/http/conn/ssl/AllowAllHostnameVerifier;' in line:
            report("Host name verification is switched off", "Use the default verifier.", number)
    return results

def check_calls(header, body, location):
    """
    Follow constants through registers to see what reaches sensitive calls.
    A register holds an int, ('text', value) for a string literal, or
    ('fixed', None) for bytes made only from constants.
    """
    results = []
    values, pending = {}, None
    def report(severity, section, title, fix):
        results.append(finding(severity, section, title, location(number), fix))

    for number, line in body:
        opcode = line.split(None, 1)[0]
        registers = REGISTER.findall(line.split('"', 1)[0])
        if line.startswith((':cond', ':goto', ':pswitch', ':sswitch', ':catch')):
            values.clear()
        elif opcode.startswith('const-string'):
            values[registers[0]] = ('text', line.split('"', 1)[1].rsplit('"', 1)[0])
        elif opcode.startswith('const'):
            number_text = re.search(r', (-?0x[0-9a-fA-F]+)', line)
            values.pop(registers[0], None)
            if number_text:
                values[registers[0]] = int(number_text.group(1), 16)
        elif opcode == 'fill-array-data':
            values[registers[0]] = ('fixed', None)
        elif opcode.startswith('move-result'):
            values.pop(registers[0], None)
            if pending:
                values[registers[0]] = pending
            pending = None
        elif opcode.startswith('move') and len(registers) == 2:
            values.pop(registers[0], None)
            if registers[1] in values:
                values[registers[0]] = values[registers[1]]
        elif opcode.startswith('invoke-'):
            args = invoke_registers(line)
            seen = [values.get(register) for register in args]
            target = line.split('}, ', 1)[-1]
            pending = None
            literal = [isinstance(value, tuple) for value in seen]
            if ('->getBytes(' in target or '->toCharArray(' in target) and literal[:1] == [True]:
                pending = ('fixed', None)
            elif re.search(r'Base64[^;]*;->decode', target) and any(literal):
                pending = ('fixed', None)
            elif target.startswith('Ljavax/crypto/Cipher;->getInstance(') and seen[:1] == [('text', 'AES')]:
                report("Medium", "Crypto", 'Cipher.getInstance("AES") normally means ECB mode',
                       'Ask for "AES/GCM/NoPadding".')
            elif target.startswith('Ljavax/crypto/spec/SecretKeySpec;-><init>') and seen[1:2] == [('fixed', None)]:
                report("High", "Crypto", "Encryption key is hardcoded",
                       "Generate keys on the device and keep them in the Android Keystore.")
            elif target.startswith('Ljavax/crypto/spec/IvParameterSpec;-><init>') and seen[1:2] == [('fixed', None)]:
                report("Medium", "Crypto", "IV (starting value for encryption) is hardcoded",
                       "Use a new random IV from SecureRandom for every message.")
            elif target.startswith('Ljava/util/Random;-><init>') and SECURITY_WORDS.search(location(0) + header):
                report("Medium", "Crypto", "java.util.Random in security-related code is predictable",
                       "Use java.security.SecureRandom.")
            elif '->addJavascriptInterface(' in target:
                report("Medium", "WebView", "JavaScript interface exposes app code to web pages",
                       "Load only your own HTTPS pages in this WebView, or remove the interface.")
            elif seen[1:2] == [1]:
                if '->setJavaScriptEnabled(Z)' in target:
                    report("Low", "WebView", "JavaScript is enabled in a WebView",
                           "Turn it off unless the pages need it.")
                elif re.search(r'->setAllow(UniversalAccess|FileAccess)FromFileURLs\(Z\)', target):
                    report("High", "WebView", "Local files in a WebView can read other content",
                           "Do not enable file URL access.")
        elif registers and not opcode.startswith(KEEPS_FIRST):
            values.pop(registers[0], None)
    return results

def check_methods(lines, file_name):
    """
    Run the method level checks on one smali file.
    """
    results = []
    def location(number):
        return f"{file_name}:{number}"
    for header, body in methods(lines):
        results += check_tls(header, body, location)
        results += check_calls(header, body, location)
    return results
