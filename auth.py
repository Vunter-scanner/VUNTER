import subprocess
import tempfile
import os
import re
import http.cookiejar
import requests

import sqli


HIDDEN_INPUT_RE = re.compile(r'<input[^>]*type=["\']hidden["\'][^>]*>', re.IGNORECASE)
NAME_ATTR_RE = re.compile(r'name=["\']([^"\']+)["\']', re.IGNORECASE)
VALUE_ATTR_RE = re.compile(r'value=["\']([^"\']*)["\']', re.IGNORECASE)


class LoginResult:
    def __init__(self, success, cookiejar_path, requests_jar, reason=""):
        self.success = success
        self.cookiejar_path = cookiejar_path
        self.requests_jar = requests_jar
        self.reason = reason


def mask_secret(value):
    if not value:
        return value
    return "*" * len(value)


def extract_hidden_fields(html_text):
    fields = {}
    for tag in HIDDEN_INPUT_RE.findall(html_text):
        name_m = NAME_ATTR_RE.search(tag)
        if not name_m:
            continue
        value_m = VALUE_ATTR_RE.search(tag)
        fields[name_m.group(1)] = value_m.group(1) if value_m else ""
    return fields


def _split_curl_body(raw_output):
    parts = raw_output.split("\r\n\r\n")
    if len(parts) == 1:
        parts = raw_output.split("\n\n")
    return parts[-1] if parts else raw_output


def _parse_curl_i_output(raw_output):
    remaining = raw_output
    status_code = None
    headers = {}
    while True:
        m = re.match(r'^HTTP/\S+\s+(\d+)[^\r\n]*\r?\n', remaining)
        if not m:
            break
        status_code = int(m.group(1))
        rest = remaining[m.end():]
        sep_match = re.search(r'\r?\n\r?\n', rest)
        if not sep_match:
            headers_block = rest
            remaining = ""
            break
        headers_block = rest[:sep_match.start()]
        remaining = rest[sep_match.end():]
        headers = {}
        for line in headers_block.splitlines():
            if ':' in line:
                k, v = line.split(':', 1)
                headers[k.strip()] = v.strip()
    return status_code, headers, remaining


class _FakeResponse:
    def __init__(self, text, status_code, headers, cookies):
        self.text = text
        self.status_code = status_code or 0
        self.headers = headers
        self.cookies = cookies


def _mozilla_jar_to_requests_jar(path):
    requests_jar = requests.cookies.RequestsCookieJar()
    if not path or not os.path.exists(path):
        return requests_jar
    mozilla_jar = http.cookiejar.MozillaCookieJar(path)
    try:
        mozilla_jar.load(ignore_discard=True, ignore_expires=True)
    except Exception:
        return requests_jar
    for cookie in mozilla_jar:
        if cookie.expires == 0:
            cookie.expires = None
        requests_jar.set_cookie(cookie)
    return requests_jar


def perform_login(login_page, login_method, username, password,
                   username_field, password_field, verbose=False, timeout=15):
    cookiejar_fd, cookiejar_path = tempfile.mkstemp(prefix="vunter_auth_", suffix=".cookiejar")
    os.close(cookiejar_fd)
    os.remove(cookiejar_path)

    if verbose:
        print(f"[*] Fetching login page: {login_page}")

    try:
        prime_cmd = ["curl", "-s", "-i", "--max-time", str(timeout), "-c", cookiejar_path, login_page]
        prime = subprocess.run(prime_cmd, capture_output=True, text=True, timeout=timeout + 5)
    except Exception as e:
        return LoginResult(False, None, None, reason=f"Could not reach login page: {e}")

    prime_body = _split_curl_body(prime.stdout)
    hidden_fields = extract_hidden_fields(prime_body)

    payload_fields = dict(hidden_fields)
    payload_fields[username_field] = username
    payload_fields[password_field] = password

    if verbose:
        masked_keys = ", ".join(payload_fields.keys())
        print(f"[*] Submitting login via {login_method} as '{username}' (fields: {masked_keys})")

    cmd = ["curl", "-s", "-i", "-L", "--max-time", str(timeout), "-b", cookiejar_path, "-c", cookiejar_path]
    if login_method.upper() == "POST":
        cmd += ["-X", "POST"]
        for k, v in payload_fields.items():
            cmd += ["--data-urlencode", f"{k}={v}"]
        cmd += [login_page]
    else:
        cmd += ["-G"]
        for k, v in payload_fields.items():
            cmd += ["--data-urlencode", f"{k}={v}"]
        cmd += [login_page]

    try:
        submit = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout + 5)
    except Exception as e:
        return LoginResult(False, cookiejar_path, None, reason=f"Login request failed: {e}")

    requests_jar = _mozilla_jar_to_requests_jar(cookiejar_path)

    submit_status, submit_headers, submit_body = _parse_curl_i_output(submit.stdout)
    prime_status, prime_headers, _ = _parse_curl_i_output(prime.stdout)

    baseline_resp = _FakeResponse(prime_body, prime_status, prime_headers, requests.cookies.RequestsCookieJar())
    post_login_resp = _FakeResponse(submit_body, submit_status, submit_headers, requests_jar)

    success, signals = sqli.evaluate_login_response(post_login_resp, baseline_resp)

    if not success and len(list(requests_jar)) > 0 and not sqli.has_login_form(submit_body):
        success = True
    if not success and len(list(requests_jar)) == 0 and not sqli.has_login_form(submit_body) and submit_body != prime_body:
        success = True

    reason = "Login verified successfully" if success else \
        "Login appears to have failed (login form still present, no session established)"

    if verbose:
        prefix = "[+]" if success else "[!]"
        print(f"{prefix} {reason}")

    return LoginResult(success, cookiejar_path, requests_jar, reason=reason)


def make_authenticated_session_factory(requests_jar):
    def factory():
        session = requests.Session()
        new_jar = requests.cookies.RequestsCookieJar()
        for cookie in requests_jar:
            new_jar.set_cookie(cookie)
        session.cookies = new_jar
        return session
    return factory


def cleanup_cookiejar(path):
    try:
        if path and os.path.exists(path):
            os.remove(path)
    except Exception:
        pass
