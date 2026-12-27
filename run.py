import argparse
import os
import sys
import time
import requests
from datetime import datetime
from urllib.parse import urlparse, parse_qs, urlunparse, urlencode, urlunsplit

TOOL_DIR = os.path.dirname(os.path.abspath(__file__))
CRAWLER_DIR = os.path.join(TOOL_DIR, "crawler")
sys.path.insert(0, TOOL_DIR)
sys.path.insert(0, CRAWLER_DIR)

from colors import vuln, warn, info, err, banner, addr, label, RESET, INFO
from crawler.main import run_crawl
import sqli
import openredirect_v2
import pathtraversal
import headers2
import auth
from reporter import reporter


IDENTIFIER_KEYWORDS = {"username", "user", "email", "login", "profileid", "uid"}
PASSWORD_KEYWORDS = {"password", "pass", "pwd"}
REDIRECT_KEYWORDS = {"url", "redirect", "next", "return", "returnurl", "dest", "callback", "continue"}
TRAVERSAL_KEYWORDS = {"file", "path", "doc", "filename", "filepath", "dir", "page"}

DEFAULT_BASELINE = "1"


class PostAsGetSession(requests.Session):
    def get(self, url, **kwargs):
        parsed = urlparse(url)
        data = dict(parse_qs(parsed.query, keep_blank_values=True))
        data = {k: v[0] if isinstance(v, list) else v for k, v in data.items()}
        clean_url = urlunparse(parsed._replace(query=""))
        return self.post(clean_url, data=data, **kwargs)


def make_combined_session_factory(base_session_factory, requests_jar=None):
    def factory():
        session = base_session_factory()
        if requests_jar is not None:
            for cookie in requests_jar:
                session.cookies.set_cookie(cookie)
        return session
    return factory

GREY, WHITE, RESET_C = "\033[90m", "\033[97m", "\033[0m"

STARTUP_BANNER = f"""{GREY}
██╗   ██╗██╗   ██╗███╗   ██╗████████╗███████╗██████╗ 
██║   ██║██║   ██║████╗  ██║╚══██╔══╝██╔════╝██╔══██╗
██║   ██║██║   ██║██╔██╗ ██║   ██║   █████╗  ██████╔╝
╚██╗ ██╔╝██║   ██║██║╚██╗██║   ██║   ██╔══╝  ██╔══██╗
 ╚████╔╝ ╚██████╔╝██║ ╚████║   ██║   ███████╗██║  ██║
  ╚═══╝   ╚═════╝ ╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚═╝  ╚═╝
{WHITE}        [ Web Application Vulnerability Scanner ]

{GREY}  Developed by:
{WHITE}  > 0xWhi5per  https://github.com/0xWhi5per
  > r00tDaV    https://github.com/r00tDaV{RESET_C}
"""


def show_startup_banner():
    os.system("cls" if os.name == "nt" else "clear")
    print(STARTUP_BANNER)


def build_fuzz_url(url, params, fuzz_set, param_values):
    parsed = urlparse(url)
    values = param_values.get(url, {})
    new_query = {}
    for p in params:
        if p in fuzz_set:
            new_query[p] = "FUZZ"
        else:
            new_query[p] = values.get(p, DEFAULT_BASELINE)
    query_string = urlencode(new_query, safe="")
    return urlunparse(parsed._replace(query=query_string))


def categorize_targets(crawl_results):
    get_params = crawl_results.get("get_params", {})
    param_values = crawl_results.get("param_values", {})

    sqli_targets = []
    redirect_targets = []
    traversal_targets = []

    for url, params in get_params.items():
        lower_map = {p.lower(): p for p in params}

        id_hits = [p for p in params if p.lower() in IDENTIFIER_KEYWORDS]
        pwd_hits = [p for p in params if p.lower() in PASSWORD_KEYWORDS]
        redirect_hits = [p for p in params if p.lower() in REDIRECT_KEYWORDS]
        traversal_hits = [p for p in params if p.lower() in TRAVERSAL_KEYWORDS]

        if id_hits and pwd_hits:
            fuzz_set = set(id_hits) | set(pwd_hits)
            sqli_targets.append(build_fuzz_url(url, params, fuzz_set, param_values))

        already_paired = set(id_hits) | set(pwd_hits) if (id_hits and pwd_hits) else set()
        for p in params:
            if p in already_paired:
                continue
            sqli_targets.append(build_fuzz_url(url, params, {p}, param_values))

        for p in redirect_hits:
            fuzz_url = build_fuzz_url(url, params, {p}, param_values)
            redirect_targets.append((fuzz_url, p))

        for p in traversal_hits:
            if p.lower() in IDENTIFIER_KEYWORDS or p.lower() in PASSWORD_KEYWORDS:
                continue
            fuzz_url = build_fuzz_url(url, params, {p}, param_values)
            traversal_targets.append((fuzz_url, p))

    return sqli_targets, redirect_targets, traversal_targets


def categorize_post_targets(crawl_results):
    post_params = crawl_results.get("post_params", {})
    param_values = crawl_results.get("param_values", {})

    sqli_targets = []
    redirect_targets = []
    traversal_targets = []

    for url, params in post_params.items():
        id_hits = [p for p in params if p.lower() in IDENTIFIER_KEYWORDS]
        pwd_hits = [p for p in params if p.lower() in PASSWORD_KEYWORDS]
        redirect_hits = [p for p in params if p.lower() in REDIRECT_KEYWORDS]
        traversal_hits = [p for p in params if p.lower() in TRAVERSAL_KEYWORDS]

        if id_hits and pwd_hits:
            fuzz_set = set(id_hits) | set(pwd_hits)
            sqli_targets.append(build_fuzz_url(url, params, fuzz_set, param_values))

        already_paired = set(id_hits) | set(pwd_hits) if (id_hits and pwd_hits) else set()
        for p in params:
            if p in already_paired:
                continue
            sqli_targets.append(build_fuzz_url(url, params, {p}, param_values))

        for p in redirect_hits:
            fuzz_url = build_fuzz_url(url, params, {p}, param_values)
            redirect_targets.append((fuzz_url, p))

        for p in traversal_hits:
            if p.lower() in IDENTIFIER_KEYWORDS or p.lower() in PASSWORD_KEYWORDS:
                continue
            fuzz_url = build_fuzz_url(url, params, {p}, param_values)
            traversal_targets.append((fuzz_url, p))

    post_urls = list(post_params.keys())
    return sqli_targets, redirect_targets, traversal_targets, post_urls



def normalize_sqli_findings(raw, via="GET"):
    out = []
    for f in raw:
        is_bypass = f.get("technique") == "Login Bypass"
        out.append({
            "module": "SQLi" if not is_bypass else "SQLi (Auth Bypass)",
            "severity": "HIGH",
            "url": f["url"],
            "param": f["param"] if via == "GET" else f"{f['param']} [POST]",
            "payload": f["payload"],
            "owasp": "A05:2025",
            "rating": "Critical" if is_bypass else "High",
        })
    return out


def normalize_redirect_findings(raw_results, param_name, via="GET"):
    out = []
    for r in raw_results:
        if not r.get("vulnerable"):
            continue
        out.append({
            "module": "Open Redirect",
            "severity": "MEDIUM",
            "url": r["url"],
            "param": param_name if via == "GET" else f"{param_name} [POST]",
            "payload": r["payload"],
            "owasp": "A01:2025",
            "rating": "Medium",
        })
    return out


def normalize_traversal_findings(raw_results, param_name, via="GET"):
    vulnerable = [r for r in raw_results if r.get("status") == "VULNERABLE"]

    by_file = {}
    for r in vulnerable:
        by_file.setdefault(r["target_file"], []).append(r)

    out = []
    for target_file, hits in by_file.items():
        modes = [h["mode"] for h in hits]
        primary = next((h for h in hits if h["mode"] == "normal"), hits[0])
        if len(set(modes)) > 1:
            mode_note = "normal+path-as-is"
        else:
            mode_note = modes[0]
        out.append({
            "module": "Path Traversal",
            "severity": "HIGH",
            "url": primary["url"],
            "param": param_name if via == "GET" else f"{param_name} [POST]",
            "payload": f"{primary['payload']} (mode={mode_note})",
            "owasp": "A01:2025",
            "rating": "High",
        })
    return out


def normalize_header_findings(raw):
    out = []
    for f in raw:
        out.append({
            "module": "Security Headers",
            "severity": f.get("severity", "LOW"),
            "url": f["url"],
            "param": f.get("param", f.get("header", "")),
            "payload": f.get("payload", "N/A"),
            "owasp": f.get("owasp", "A02:2025"),
            "rating": f.get("severity", "LOW").title(),
        })
    return out


KNOWN_SERVER_BANNERS = {
    "apache", "nginx", "iis", "microsoft-iis", "litespeed", "openresty",
    "caddy", "tomcat", "jetty", "gunicorn", "werkzeug", "express",
    "kestrel", "cherrypy", "waitress", "uvicorn", "puma", "unicorn",
    "lighttpd", "cloudflare", "varnish", "envoy", "haproxy",
}


def normalize_server_findings(server_info, target_url):
    name = (server_info or {}).get("server") or ""
    if not name or name.lower() == "unknown":
        return []
    if name.lower() not in KNOWN_SERVER_BANNERS:
        return []
    version = server_info.get("version")
    banner = f"{name}/{version}" if version else name
    return [{
        "module": "Information Disclosure",
        "severity": "LOW",
        "url": target_url,
        "param": "Server",
        "payload": banner,
        "owasp": "A01:2025",
        "rating": "Low",
    }]


def run_scan_phase(args, output_dir, depth, scan_type_label,
                    crawler_cookies=None, auth_jar=None, curl_cookie_jar=None):
    os.makedirs(output_dir, exist_ok=True)

    get_session_factory = make_combined_session_factory(requests.Session, auth_jar) if auth_jar is not None else None
    post_session_factory = make_combined_session_factory(PostAsGetSession, auth_jar)

    print("\n" + banner("STEP 1: CRAWLING"))
    crawl_results = run_crawl(
        args.url,
        threads=args.threads,
        depth=depth,
        timeout=3,
        verbose=args.verbose,
        output_dir=os.path.join(output_dir, "crawler"),
        print_output=True,
        wordlist_path=args.wordlist,
        wordlist_mode=args.wordlist_mode,
        param_list_path=args.param_list,
        param_list_mode=args.param_mode,
        cookies=crawler_cookies,
    )

    all_findings = []
    server_findings = normalize_server_findings(crawl_results.get("server"), args.url)
    if server_findings:
        print(warn(f"[!] Server banner discloses: {server_findings[0]['payload']} (Information Disclosure)"))
    all_findings.extend(server_findings)

    sqli_targets, redirect_targets, traversal_targets = categorize_targets(crawl_results)
    post_sqli_targets, post_redirect_targets, post_traversal_targets, post_urls = \
        categorize_post_targets(crawl_results)

    header_targets = list(crawl_results.get("all_urls", []))
    header_targets.extend(sqli_targets)
    header_targets.extend(u for u, _ in redirect_targets)
    header_targets.extend(u for u, _ in traversal_targets)
    header_targets.extend(post_urls)
    header_targets = list(dict.fromkeys(header_targets))

    print("\n" + banner("STEP 2: FUZZ TARGET CATEGORIZATION"))
    print(f"{label('SQLi / auth-bypass targets (GET) ')} : {len(sqli_targets)}")
    print(f"{label('SQLi / auth-bypass targets (POST)')} : {len(post_sqli_targets)}")
    print(f"{label('Open Redirect targets (GET)      ')} : {len(redirect_targets)}")
    print(f"{label('Open Redirect targets (POST)     ')} : {len(post_redirect_targets)}")
    print(f"{label('Path Traversal targets (GET)     ')} : {len(traversal_targets)}")
    print(f"{label('Path Traversal targets (POST)    ')} : {len(post_traversal_targets)}")
    print(f"{label('Security Headers targets         ')} : {len(header_targets)}")
    if args.verbose:
        for u in sqli_targets:
            print(f"    [sqli] {addr(u)}")
        for u in post_sqli_targets:
            print(f"    [sqli:POST] {addr(u)}")
        for u, p in redirect_targets:
            print(f"    [redirect:{p}] {addr(u)}")
        for u, p in post_redirect_targets:
            print(f"    [redirect:{p}:POST] {addr(u)}")
        for u, p in traversal_targets:
            print(f"    [traversal:{p}] {addr(u)}")
        for u, p in post_traversal_targets:
            print(f"    [traversal:{p}:POST] {addr(u)}")

    if args.sqli:
        print("\n" + banner("STEP 3: SQL INJECTION / AUTH BYPASS"))
        if sqli_targets:
            raw = sqli.scan_urls(sqli_targets, threads=min(args.threads, 10), verbose=args.verbose,
                                  session_factory=get_session_factory)
            all_findings.extend(normalize_sqli_findings(raw, via="GET"))
        else:
            print(warn("[!] No SQLi (GET) targets discovered -- skipping."))
        if post_sqli_targets:
            print(info(f"[*] Running SQLi against {len(post_sqli_targets)} POST target(s)..."))
            raw_post = sqli.scan_urls(post_sqli_targets, threads=min(args.threads, 10),
                                       verbose=args.verbose, session_factory=post_session_factory)
            all_findings.extend(normalize_sqli_findings(raw_post, via="POST"))
        else:
            print(warn("[!] No SQLi (POST) targets discovered -- skipping."))

    if args.open_redirect:
        print("\n" + banner("STEP 4: OPEN REDIRECT"))
        if redirect_targets:
            for fuzz_url, param_name in redirect_targets:
                host = urlparse(fuzz_url).netloc.split(":")[0]
                payloads = openredirect_v2.load_payloads(None, openredirect_v2.DEFAULT_TARGET_DOMAIN, host)
                raw = openredirect_v2.scan_url(
                    fuzz_url, payloads, threads=min(args.threads, 20),
                    timeout=openredirect_v2.DEFAULT_TIMEOUT,
                    target_domain=openredirect_v2.DEFAULT_TARGET_DOMAIN,
                    any_external=False, host=host,
                    verbose=args.verbose, session_factory=get_session_factory,
                )
                all_findings.extend(normalize_redirect_findings(raw, param_name, via="GET"))
        else:
            print(warn("[!] No Open Redirect (GET) targets discovered -- skipping."))
        if post_redirect_targets:
            for fuzz_url, param_name in post_redirect_targets:
                host = urlparse(fuzz_url).netloc.split(":")[0]
                payloads = openredirect_v2.load_payloads(None, openredirect_v2.DEFAULT_TARGET_DOMAIN, host)
                raw = openredirect_v2.scan_url(
                    fuzz_url, payloads, threads=min(args.threads, 20),
                    timeout=openredirect_v2.DEFAULT_TIMEOUT,
                    target_domain=openredirect_v2.DEFAULT_TARGET_DOMAIN,
                    any_external=False, host=host,
                    verbose=args.verbose, session_factory=post_session_factory,
                )
                all_findings.extend(normalize_redirect_findings(raw, param_name, via="POST"))
        else:
            print(warn("[!] No Open Redirect (POST) targets discovered -- skipping."))

    if args.path_traversal:
        print("\n" + banner("STEP 5: PATH TRAVERSAL"))
        if traversal_targets:
            for fuzz_url, param_name in traversal_targets:
                if args.verbose:
                    print(info(f"\n[*] Path Traversal scanning: {addr(fuzz_url)}"))
                    total = len(pathtraversal.PAYLOADS) * 2
                    done = 0
                    raw = []
                    for result in pathtraversal.scan_stream(fuzz_url, verbose=args.verbose, cookie_jar=curl_cookie_jar):
                        done += 1
                        pathtraversal.print_result(result, done, total)
                        raw.append(result)
                else:
                    raw = pathtraversal.scan(fuzz_url, verbose=args.verbose, cookie_jar=curl_cookie_jar)
                all_findings.extend(normalize_traversal_findings(raw, param_name, via="GET"))
        else:
            print(warn("[!] No Path Traversal (GET) targets discovered -- skipping."))
        if post_traversal_targets:
            for fuzz_url, param_name in post_traversal_targets:
                if args.verbose:
                    print(info(f"\n[*] Path Traversal scanning (POST): {addr(fuzz_url)}"))
                    total = len(pathtraversal.PAYLOADS) * 2
                    done = 0
                    raw = []
                    for result in pathtraversal.scan_stream(fuzz_url, verbose=args.verbose, method="POST", cookie_jar=curl_cookie_jar):
                        done += 1
                        pathtraversal.print_result(result, done, total)
                        raw.append(result)
                else:
                    raw = pathtraversal.scan(fuzz_url, verbose=args.verbose, method="POST", cookie_jar=curl_cookie_jar)
                all_findings.extend(normalize_traversal_findings(raw, param_name, via="POST"))
        else:
            print(warn("[!] No Path Traversal (POST) targets discovered -- skipping."))

    if args.security_headers:
        print("\n" + banner("STEP 6: SECURITY HEADERS"))
        if header_targets:
            raw = headers2.scan_urls(header_targets, verbose=args.verbose, session_factory=get_session_factory)
            all_findings.extend(normalize_header_findings(raw))
        else:
            print(warn("[!] No URLs discovered -- skipping."))

    for f in all_findings:
        f["scan_type"] = scan_type_label

    return all_findings


def main():
    parser = argparse.ArgumentParser(
        prog="run.py",
        description="WebVulnScanner - Web Application Vulnerability Scanner",
        epilog=(
            "Examples:\n"
            "  python run.py --url https://example.com --all -vv\n"
            "  python run.py --url https://example.com --all -vv --threads 300 --depth 3\n"
            "  python run.py --url https://example.com --sqli --open-redirect --path-traversal -vv\n"
            "  python run.py --url https://example.com --security-headers -vv\n"
            "  python run.py --url https://example.com --all --scan-type authenticated --login-page https://example.com/login --login-method POST --username test --password test123 --username-field username --password-field password\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--threads", type=int, default=200, help="Number of threads (default: 200)")
    parser.add_argument("--depth", type=int, default=2, help="Maximum crawl depth (default: 2) MAX: 3")

    target = parser.add_argument_group("Target")
    target.add_argument("--url", help="Target URL to scan")

    modules = parser.add_argument_group("Vulnerability Modules")
    modules.add_argument("--sqli", action="store_true", help="Test for SQL injection vulnerabilities, including login bypass")
    modules.add_argument("--open-redirect", action="store_true", help="Check for open redirect vulnerabilities")
    modules.add_argument("--security-headers", action="store_true", help="Check for missing HTTP security headers")
    modules.add_argument("--path-traversal", action="store_true", help="Check for path traversal vulnerabilities")
    modules.add_argument("--all", action="store_true", help="Run all vulnerability modules")

    output = parser.add_argument_group("Output")
    output.add_argument("-vv", "--verbose", action="store_true", help="Enable verbose output (payloads, requests, responses)")
    output.add_argument("--output-dir", dest="output_dir", help="Custom output directory")
    output.add_argument("--no-html", action="store_true", help="Skip HTML report generation")
    output.add_argument("--no-json", action="store_true", help="Skip JSON report generation")

    wordlists = parser.add_argument_group("Wordlists")
    wordlists.add_argument("--wordlist", help="Custom wordlist file for directory/file discovery (runtime only, requires --wordlist-mode)")
    wordlists.add_argument("--wordlist-mode", choices=["replace", "append"], help="How to apply --wordlist to the default directory/file wordlist")
    wordlists.add_argument("--param-list", help="Custom wordlist file for parameter discovery (runtime only, requires --param-mode)")
    wordlists.add_argument("--param-mode", choices=["replace", "append"], help="How to apply --param-list to the default parameter wordlist")

    auth_group = parser.add_argument_group("Authenticated Scanning")
    auth_group.add_argument("--username", help="Username for authenticated scanning")
    auth_group.add_argument("--password", help="Password for authenticated scanning")
    auth_group.add_argument("--login-page", help="URL of the application's login page")
    auth_group.add_argument("--login-method", choices=["GET", "POST"], help="HTTP method used to submit the login request")
    auth_group.add_argument("--username-field", help="Name of the username parameter in the login request")
    auth_group.add_argument("--password-field", help="Name of the password parameter in the login request")
    auth_group.add_argument("--scan-type", choices=["authenticated", "unauthenticated-authenticated"],
                             help="Enable authenticated scanning: 'authenticated' runs only an authenticated scan, "
                                  "'unauthenticated-authenticated' runs an unauthenticated scan first, then an authenticated scan")

    args = parser.parse_args()

    if not args.url:
        parser.print_help()
        sys.exit(1)

    if args.wordlist and not args.wordlist_mode:
        parser.error("--wordlist requires --wordlist-mode {replace,append}")
    if args.param_list and not args.param_mode:
        parser.error("--param-list requires --param-mode {replace,append}")
    if args.wordlist and not os.path.isfile(args.wordlist):
        parser.error(f"--wordlist file not found: {args.wordlist}")
    if args.param_list and not os.path.isfile(args.param_list):
        parser.error(f"--param-list file not found: {args.param_list}")

    if args.scan_type:
        required = [
            ("--username", args.username), ("--password", args.password),
            ("--login-page", args.login_page), ("--login-method", args.login_method),
            ("--username-field", args.username_field), ("--password-field", args.password_field),
        ]
        missing = [name for name, val in required if not val]
        if missing:
            parser.error(f"--scan-type {args.scan_type} requires: {', '.join(missing)}")
    else:
        auth_args_given = any([
            args.username, args.password, args.login_page,
            args.login_method, args.username_field, args.password_field,
        ])
        if auth_args_given:
            parser.error(
                "Authentication arguments were provided but --scan-type was not set. "
                "Use --scan-type authenticated or --scan-type unauthenticated-authenticated."
            )

    if args.all:
        args.sqli = args.open_redirect = args.security_headers = args.path_traversal = True

    if not (args.sqli or args.open_redirect or args.security_headers or args.path_traversal):
        print(err("[!] No vulnerability module selected. Use --all or one of --sqli / --open-redirect / --security-headers / --path-traversal."))
        sys.exit(1)

    depth = args.depth
    if depth > 3:
        print(warn(f"[!] --depth {depth} exceeds max of 3; clamping to 3."))
        depth = 3

    output_dir = args.output_dir or os.path.join(
        "scan_results", f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    )
    os.makedirs(output_dir, exist_ok=True)

    print(banner("WebVulnScanner"))
    print(f"{label('Target ')}: {addr(args.url)}")
    print(f"{label('Threads')}: {args.threads}   {label('Depth')}: {depth}")
    modules_on = [name for name, on in [
        ("sqli", args.sqli), ("open-redirect", args.open_redirect),
        ("security-headers", args.security_headers), ("path-traversal", args.path_traversal),
    ] if on]
    print(f"{label('Modules')}: {', '.join(modules_on)}")
    print(f"{label('Output ')}: {output_dir}")
    if args.scan_type:
        print(f"{label('Scan mode')}: {args.scan_type}")

    start_time = time.time()
    all_findings = []

    if not args.scan_type:
        all_findings.extend(run_scan_phase(args, output_dir, depth, "Unauthenticated"))
    else:
        if args.scan_type == "unauthenticated-authenticated":
            print("\n" + banner("PHASE 1: UNAUTHENTICATED SCAN"))
            all_findings.extend(run_scan_phase(
                args, os.path.join(output_dir, "unauthenticated"), depth, "Unauthenticated"
            ))

        print("\n" + banner("AUTHENTICATION"))
        print(info(f"[*] Logging in as '{args.username}' at {addr(args.login_page)} via {args.login_method}..."))
        login_result = auth.perform_login(
            login_page=args.login_page,
            login_method=args.login_method,
            username=args.username,
            password=args.password,
            username_field=args.username_field,
            password_field=args.password_field,
            verbose=args.verbose,
        )
        if not login_result.success:
            print(err(f"[!] Authentication failed: {login_result.reason}"))
            auth.cleanup_cookiejar(login_result.cookiejar_path)
            sys.exit(1)
        print(info(f"[+] Authentication succeeded: {login_result.reason}"))

        phase_label = "PHASE 2: AUTHENTICATED SCAN" if args.scan_type == "unauthenticated-authenticated" else "AUTHENTICATED SCAN"
        print("\n" + banner(phase_label))
        auth_output_dir = os.path.join(output_dir, "authenticated") if args.scan_type == "unauthenticated-authenticated" else output_dir
        all_findings.extend(run_scan_phase(
            args, auth_output_dir, depth, "Authenticated",
            crawler_cookies=login_result.requests_jar,
            auth_jar=login_result.requests_jar,
            curl_cookie_jar=login_result.cookiejar_path,
        ))
        auth.cleanup_cookiejar(login_result.cookiejar_path)

    print("\n" + banner("FINAL REPORT"))
    reporter.print_summary(all_findings, args.url)

    if not args.no_json:
        json_path = reporter.save_json(all_findings, output_dir, args.url)
        print(f"[+] JSON report saved to: {json_path}")

    if not args.no_html:
        html_path = reporter.save_html(all_findings, output_dir, args.url)
        print(f"[+] HTML report saved to: {html_path}")

    elapsed = time.time() - start_time
    print(f"\n[+] Total scan time: {elapsed:.2f}s")
    print(f"[+] Total findings: {len(all_findings)}")


if __name__ == "__main__":
    show_startup_banner()
    main()
