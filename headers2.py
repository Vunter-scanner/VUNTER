import argparse
import re
import sys
import os
import requests
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from colors import vuln, info as info_color

SECURITY_HEADERS_OWASP = "A02:2025"
SECURITY_HEADERS_OWASP_LABEL = "A02 — Security Misconfiguration"

HEADERS_TO_CHECK = [
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Referrer-Policy",
    "Permissions-Policy",
    "Cross-Origin-Opener-Policy",
    "Cross-Origin-Resource-Policy",
    "Cross-Origin-Embedder-Policy",
]

LEAKY_HEADERS = ["Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version"]


def info(msg):
    print(f"[*] {msg}")



def _validate_x_content_type_options(value):
    if value.strip().lower() == "nosniff":
        return {"status": "PASS", "reason": None, "severity": "LOW"}
    return {
        "status": "MISCONFIGURED",
        "reason": "Invalid value",
        "severity": "MEDIUM",
    }


def _validate_x_frame_options(value):
    v = value.strip().upper()
    if v in ("DENY", "SAMEORIGIN"):
        return {"status": "PASS", "reason": None, "severity": "LOW"}
    if v.startswith("ALLOW-FROM"):
        return {
            "status": "MISCONFIGURED",
            "reason": "ALLOW-FROM is obsolete and ignored by modern browsers",
            "severity": "MEDIUM",
        }
    return {
        "status": "MISCONFIGURED",
        "reason": "Invalid value",
        "severity": "MEDIUM",
    }


def _validate_strict_transport_security(value):
    directives = {}
    for part in value.split(";"):
        part = part.strip()
        if not part:
            continue
        if "=" in part:
            k, _, v = part.partition("=")
            directives[k.strip().lower()] = v.strip()
        else:
            directives[part.lower()] = True

    if "max-age" not in directives:
        return {
            "status": "MISCONFIGURED",
            "reason": "Missing max-age directive",
            "severity": "HIGH",
        }

    max_age_raw = directives["max-age"]
    if not (isinstance(max_age_raw, str) and re.fullmatch(r"\d+", max_age_raw)):
        return {
            "status": "MISCONFIGURED",
            "reason": "max-age is not a valid non-negative integer",
            "severity": "HIGH",
        }

    max_age = int(max_age_raw)
    if max_age == 0:
        return {
            "status": "DISABLED",
            "reason": "max-age=0 explicitly disables HSTS enforcement",
            "severity": "HIGH",
        }

    RECOMMENDED_MIN = 15552000
    has_subdomains = "includesubdomains" in directives

    if max_age < RECOMMENDED_MIN:
        reason = "max-age is below the recommended threshold"
        result = {"status": "WARNING", "reason": reason, "severity": "MEDIUM"}
        if not has_subdomains:
            result["missing_directive"] = "includeSubDomains"
        return result

    if not has_subdomains:
        return {
            "status": "WARNING",
            "reason": "includeSubDomains directive not set",
            "severity": "LOW",
            "missing_directive": "includeSubDomains",
        }

    return {"status": "PASS", "reason": None, "severity": "LOW"}


_CSP_UNSAFE_TOKENS = ("'unsafe-inline'", "'unsafe-eval'")


def _validate_content_security_policy(value):
    directives = {}
    for part in value.split(";"):
        part = part.strip()
        if not part:
            continue
        tokens = part.split()
        if not tokens:
            continue
        directives[tokens[0].lower()] = [t.lower() for t in tokens[1:]]

    if not directives:
        return {
            "status": "MISCONFIGURED",
            "reason": "Header is present but has an empty/unparseable value",
            "severity": "HIGH",
        }

    warnings = []

    if "default-src" not in directives and "script-src" not in directives:
        warnings.append("no default-src or script-src restricting script sources")

    if "object-src" not in directives and directives.get("default-src") != ["'none'"]:
        warnings.append("no object-src restriction (legacy plugin injection risk)")

    if "base-uri" not in directives:
        warnings.append("no base-uri restriction (base tag injection risk)")

    for directive_name in ("script-src", "default-src"):
        tokens = directives.get(directive_name, [])
        if "'unsafe-eval'" in tokens:
            warnings.append(f"{directive_name} allows 'unsafe-eval'")
        if "'unsafe-inline'" in tokens:
            warnings.append(f"{directive_name} allows 'unsafe-inline'")
        if "*" in tokens:
            warnings.append(f"{directive_name} allows wildcard '*' source")

    if warnings:
        return {
            "status": "WARNING",
            "reason": "Security configuration is weak: " + "; ".join(warnings),
            "severity": "MEDIUM",
        }

    return {"status": "PASS", "reason": None, "severity": "LOW"}


_REFERRER_POLICY_VALUES = {
    "no-referrer": "PASS",
    "no-referrer-when-downgrade": "WARNING",
    "same-origin": "PASS",
    "origin": "WARNING",
    "strict-origin": "PASS",
    "origin-when-cross-origin": "WARNING",
    "strict-origin-when-cross-origin": "PASS",
    "unsafe-url": "DISABLED",
}


def _validate_referrer_policy(value):
    candidates = [v.strip().lower() for v in value.split(",") if v.strip()]
    if not candidates:
        return {
            "status": "MISCONFIGURED",
            "reason": "Invalid value",
            "severity": "MEDIUM",
        }
    last = candidates[-1]
    if last not in _REFERRER_POLICY_VALUES:
        return {
            "status": "MISCONFIGURED",
            "reason": "Invalid value",
            "severity": "MEDIUM",
        }
    status = _REFERRER_POLICY_VALUES[last]
    if status == "DISABLED":
        return {
            "status": "DISABLED",
            "reason": "unsafe-url always sends the full referrer, including to cross-origin/downgraded destinations",
            "severity": "MEDIUM",
        }
    if status == "WARNING":
        return {
            "status": "WARNING",
            "reason": f"'{last}' leaks more referrer information than necessary to cross-origin requests",
            "severity": "LOW",
        }
    return {"status": "PASS", "reason": None, "severity": "LOW"}


def _validate_permissions_policy(value):
    directives = [d.strip() for d in value.split(",") if d.strip()]
    if not directives:
        return {
            "status": "MISCONFIGURED",
            "reason": "Header is present but has an empty/unparseable value",
            "severity": "MEDIUM",
        }

    wildcard_dangerous = []
    for d in directives:
        name, _, allowlist = d.partition("=")
        name = name.strip().lower()
        allowlist = allowlist.strip()
        if allowlist == "*" and name in ("camera", "microphone", "geolocation", "payment", "usb", "midi"):
            wildcard_dangerous.append(name)

    if wildcard_dangerous:
        return {
            "status": "WARNING",
            "reason": "Policy is overly permissive: wildcard (*) allowed for " + ", ".join(wildcard_dangerous),
            "severity": "MEDIUM",
        }

    return {"status": "PASS", "reason": None, "severity": "LOW"}


def _validate_coop(value):
    v = value.strip().lower()
    valid = {
        "unsafe-none": "DISABLED",
        "same-origin-allow-popups": "WARNING",
        "same-origin": "PASS",
        "noopener-allow-popups": "WARNING",
    }
    if v not in valid:
        return {"status": "MISCONFIGURED", "reason": "Invalid value", "severity": "MEDIUM"}
    status = valid[v]
    if status == "DISABLED":
        return {
            "status": "DISABLED",
            "reason": "unsafe-none disables cross-origin window isolation",
            "severity": "MEDIUM",
        }
    if status == "WARNING":
        return {
            "status": "WARNING",
            "reason": f"'{v}' allows some cross-origin popup interaction, weaker than same-origin",
            "severity": "LOW",
        }
    return {"status": "PASS", "reason": None, "severity": "LOW"}


def _validate_corp(value):
    v = value.strip().lower()
    if v in ("same-origin", "same-site"):
        return {"status": "PASS", "reason": None, "severity": "LOW"}
    if v == "cross-origin":
        return {
            "status": "WARNING",
            "reason": "cross-origin allows the resource to be loaded by any origin",
            "severity": "LOW",
        }
    return {"status": "MISCONFIGURED", "reason": "Invalid value", "severity": "MEDIUM"}


def _validate_coep(value):
    v = value.strip().lower()
    if v in ("require-corp", "credentialless"):
        return {"status": "PASS", "reason": None, "severity": "LOW"}
    if v == "unsafe-none":
        return {
            "status": "DISABLED",
            "reason": "unsafe-none disables cross-origin embedder isolation",
            "severity": "LOW",
        }
    return {"status": "MISCONFIGURED", "reason": "Invalid value", "severity": "MEDIUM"}


VALIDATORS = {
    "content-security-policy": _validate_content_security_policy,
    "strict-transport-security": _validate_strict_transport_security,
    "x-content-type-options": _validate_x_content_type_options,
    "x-frame-options": _validate_x_frame_options,
    "referrer-policy": _validate_referrer_policy,
    "permissions-policy": _validate_permissions_policy,
    "cross-origin-opener-policy": _validate_coop,
    "cross-origin-resource-policy": _validate_corp,
    "cross-origin-embedder-policy": _validate_coep,
}

MISSING_SEVERITY = {
    "content-security-policy": "HIGH",
    "strict-transport-security": "MEDIUM",
    "x-frame-options": "MEDIUM",
    "x-content-type-options": "LOW",
    "referrer-policy": "LOW",
    "permissions-policy": "LOW",
    "cross-origin-opener-policy": "MEDIUM",
    "cross-origin-embedder-policy": "MEDIUM",
    "cross-origin-resource-policy": "LOW",
}


def _fix_hint(header):
    return {
        "content-security-policy": "Configure a Content-Security-Policy that restricts default-src/script-src/object-src/base-uri and avoids 'unsafe-inline'/'unsafe-eval'/wildcard sources.",
        "strict-transport-security": "Send 'Strict-Transport-Security: max-age=63072000; includeSubDomains; preload' on every HTTPS response.",
        "x-frame-options": "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN', or use CSP 'frame-ancestors' for finer control.",
        "x-content-type-options": "Set 'X-Content-Type-Options: nosniff' on all responses.",
        "referrer-policy": "Set 'Referrer-Policy: strict-origin-when-cross-origin' (or stricter).",
        "permissions-policy": "Restrict powerful features (camera, microphone, geolocation, payment, usb) instead of leaving them wildcarded.",
        "cross-origin-opener-policy": "Set 'Cross-Origin-Opener-Policy: same-origin'.",
        "cross-origin-embedder-policy": "Set 'Cross-Origin-Embedder-Policy: require-corp' (or 'credentialless').",
        "cross-origin-resource-policy": "Set 'Cross-Origin-Resource-Policy: same-origin' (or 'same-site').",
    }.get(header.lower(), "See OWASP guidelines.")


def _make_finding(url, header, status, severity, reason=None, value=None, missing_directive=None):
    finding = {
        "url": url,
        "header": header,
        "status": status,
        "severity": severity,
        "owasp": SECURITY_HEADERS_OWASP,
        "owasp_label": SECURITY_HEADERS_OWASP_LABEL,
        "reason": reason,
        "value": value,
        "fix": _fix_hint(header),
        "param": header,
        "payload": value if value is not None else "N/A",
    }
    if missing_directive:
        finding["missing_directive"] = missing_directive
    return finding


def check_url(url, session=None, timeout=10):
    session = session or requests.Session()
    findings = []

    try:
        resp = session.get(url, timeout=timeout, verify=False)
    except requests.RequestException as e:
        print(f"[!] Error checking {url}: {e}")
        return findings

    headers = {k.lower(): v for k, v in resp.headers.items()}

    for header in HEADERS_TO_CHECK:
        key = header.lower()
        raw_value = headers.get(key)

        if raw_value is None:
            severity = MISSING_SEVERITY.get(key, "MEDIUM")
            print(vuln(f"[!] MISSING [{header}] on {url}"))
            findings.append(_make_finding(
                url, header, "MISSING", severity,
                reason="Security header is not present",
            ))
            continue

        if raw_value.strip() == "":
            print(vuln(f"[!] MISCONFIGURED (empty) [{header}] on {url}"))
            findings.append(_make_finding(
                url, header, "MISCONFIGURED", "MEDIUM",
                reason="Header is present but has an empty value",
                value=raw_value,
            ))
            continue

        validator = VALIDATORS.get(key)
        if validator is None:
            continue

        result = validator(raw_value)
        status = result["status"]
        if status != "PASS":
            print(vuln(f"[!] {status} [{header}: {raw_value}] on {url} -- {result.get('reason')}"))
        findings.append(_make_finding(
            url, header, status, result["severity"],
            reason=result.get("reason"), value=raw_value,
            missing_directive=result.get("missing_directive"),
        ))

    for header in LEAKY_HEADERS:
        val = headers.get(header.lower())
        if val:
            print(vuln(f"[!] VULN Info leak [{header}: {val}] on {url}"))
            findings.append({
                "url": url,
                "header": header,
                "status": "DISCLOSED",
                "value": val,
                "severity": "LOW",
                "owasp": SECURITY_HEADERS_OWASP,
                "owasp_label": SECURITY_HEADERS_OWASP_LABEL,
                "reason": f"Server exposes {header}: {val}",
                "fix": f"Suppress or genericize the '{header}' header at the server/proxy level.",
                "param": header,
                "payload": "N/A"
            })

    return findings


def scan_urls(urls, verbose=False, session_factory=None):
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    session = (session_factory or requests.Session)()
    all_findings = []
    info(f"[Headers] Checking {len(urls)} URL(s)")

    for url in urls:
        all_findings.extend(check_url(url, session=session))

    info(f"[+] Security Headers done — {len(all_findings)} finding(s)")
    return all_findings


def main():
    parser = argparse.ArgumentParser(
        prog="headers.py",
        description="Check a URL's security headers (2025 standards)",
    )
    parser.add_argument("-u", "--url", required=True, help="Target URL, e.g. https://example.com")
    args = parser.parse_args()

    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    info(f"[Headers] Checking 1 URL(s)")

    findings = check_url(args.url)

    info(f"[+] Security Headers done — {len(findings)} finding(s)")

    if findings:
        print("\n" + "=" * 60)
        print(f"  SCAN REPORT — {args.url}")
        print(f"  Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"  Total findings: {len(findings)}")
        print("=" * 60 + "\n")

        for idx, finding in enumerate(findings, 1):
            status = finding.get("status", "?")
            print(f"  {idx}. [{finding['severity']}] {finding['header']} — {status}")
            print(f"     URL    : {finding['url']}")
            if finding.get("value") is not None:
                print(f"     Value  : {finding['value']}")
            if finding.get("reason"):
                print(f"     Reason : {finding['reason']}")
            if finding.get("missing_directive"):
                print(f"     Missing directive: {finding['missing_directive']}")
            print(f"     OWASP  : {finding.get('owasp', SECURITY_HEADERS_OWASP)} ({SECURITY_HEADERS_OWASP_LABEL.split('— ')[-1]})")
            if finding.get('fix') and finding['fix'] != "N/A":
                print(f"     Fix    : {finding['fix']}")
            print()

if __name__ == "__main__":
    sys.exit(main())
