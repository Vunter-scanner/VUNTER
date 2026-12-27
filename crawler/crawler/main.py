import argparse
import sys
import os
import json
import time
from datetime import datetime
from urllib.parse import urlparse

from crawler.core.http_client import HTTPClient
from crawler.fingerprint.server_detector import ServerDetector
from crawler.discovery.content_finder import ContentFinder
from crawler.discovery.param_finder import ParamFinder
from crawler.wordlists.loader import WordlistLoader
from config import Config

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
from colors import banner, label, addr

def parse_arguments():
    parser = argparse.ArgumentParser(description='Auto Scanner - Fast Web Crawler')
    parser.add_argument('--url', required=True, help='Target URL')
    parser.add_argument('--threads', type=int, default=200, help='Number of threads (default: 200)')
    parser.add_argument('--depth', type=int, default=3, help='Max crawl depth (default: 3)')
    parser.add_argument('--timeout', type=int, default=3, help='Request timeout (default: 3)')
    parser.add_argument('--output', help='Output directory')
    parser.add_argument('-v', '--verbose', action='store_true', help='Show live progress and findings')
    parser.add_argument('--wordlist', help='Custom wordlist file for directory/file discovery (runtime only, requires --wordlist-mode)')
    parser.add_argument('--wordlist-mode', choices=['replace', 'append'], help='How to apply --wordlist: replace the default wordlist or append to it')
    parser.add_argument('--param-list', help='Custom wordlist file for parameter discovery (runtime only, requires --param-mode)')
    parser.add_argument('--param-mode', choices=['replace', 'append'], help='How to apply --param-list: replace the default param list or append to it')
    args = parser.parse_args()
    if args.wordlist and not args.wordlist_mode:
        parser.error('--wordlist requires --wordlist-mode {replace,append}')
    if args.param_list and not args.param_mode:
        parser.error('--param-list requires --param-mode {replace,append}')
    return args


def run_crawl(url, threads=200, depth=3, timeout=3, verbose=False, output_dir=None, print_output=True,
              wordlist_path=None, wordlist_mode=None, param_list_path=None, param_list_mode=None, cookies=None):
    start_time = time.time()

    def out(*a, **kw):
        if print_output:
            print(*a, **kw)

    out(banner("Auto Scanner - Fast Web Crawler"))
    out(f"{label('Target ')}: {addr(url)}")
    out(f"{label('Threads')}: {threads}   {label('Max Depth')}: {depth}   {label('Timeout')}: {timeout}s")
    out(f"{label('Verbose')}: {'ON' if verbose else 'OFF'}")

    http_client = HTTPClient(threads=threads, timeout=timeout, verbose=verbose, cookies=cookies)
    wordlist_loader = WordlistLoader(
        wordlist_path=wordlist_path,
        wordlist_mode=wordlist_mode,
        param_list_path=param_list_path,
        param_list_mode=param_list_mode,
    )
    server_detector = ServerDetector(http_client)
    content_finder = ContentFinder(http_client, wordlist_loader)
    param_finder = ParamFinder(http_client, wordlist_loader)

    out("\n[*] Step 1: Server Detection...")
    server_info = server_detector.detect(url)
    out(f"[+] Server: {server_info['server']}")
    if server_info['version']:
        out(f"[+] Version: {server_info['version']}")

    out("\n[*] Step 2: Content Discovery...")
    found = content_finder.discover(
        url,
        server_type=server_info['server'],
        max_depth=depth,
        threads=threads,
        verbose=verbose
    )

    out("\n[*] Step 3: Parameter Discovery...")
    param_results = param_finder.discover(
        found['all_urls'],
        threads=threads,
        verbose=verbose
    )

    if param_results.get('extra_urls'):
        for u in param_results['extra_urls']:
            if u not in found['all_urls']:
                found['all_urls'].append(u)

    out("\n" + banner("RESULTS"))

    out(f"\n[+] Directories found: {len(found['directories'])}")
    for d in found['directories'][:10]:
        out(f"    {d}")
    if len(found['directories']) > 10:
        out(f"    ... and {len(found['directories']) - 10} more")

    out(f"\n[+] Files found: {len(found['files'])}")
    for f in found['files'][:10]:
        out(f"    {f}")
    if len(found['files']) > 10:
        out(f"    ... and {len(found['files']) - 10} more")

    out(f"\n[+] Discovered URLs: {len(found['all_urls'])}")

    if found.get('duplicates'):
        out(f"\n[+] Duplicates filtered (same status+length as another URL): {len(found['duplicates'])}")
        for dup in found['duplicates'][:5]:
            out(f"    {dup['url']}  (same as {dup['duplicate_of']})")
        if len(found['duplicates']) > 5:
            out(f"    ... and {len(found['duplicates']) - 5} more")

    out(f"\n[+] GET Parameters found: {len(param_results['get_params'])}")
    for u, params in list(param_results['get_params'].items())[:5]:
        out(f"    {u} -> {params}")
    if len(param_results['get_params']) > 5:
        out(f"    ... and {len(param_results['get_params']) - 5} more")

    out(f"\n[+] POST Parameters found: {len(param_results['post_params'])}")
    for u, params in list(param_results['post_params'].items())[:5]:
        out(f"    {u} -> {params}")
    if len(param_results['post_params']) > 5:
        out(f"    ... and {len(param_results['post_params']) - 5} more")

    resolved_output_dir = output_dir or f"output/scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    os.makedirs(resolved_output_dir, exist_ok=True)

    results = {
        'target': url,
        'server': server_info,
        'directories': found['directories'],
        'files': found['files'],
        'all_urls': found['all_urls'],
        'duplicates': found.get('duplicates', []),
        'get_params': param_results['get_params'],
        'post_params': param_results['post_params'],
        'param_values': param_results.get('param_values', {}),
        'total_time': round(time.time() - start_time, 2),
        'total_requests': found.get('total_requests', 0) + param_results.get('total_requests', 0)
    }

    with open(os.path.join(resolved_output_dir, 'results.json'), 'w') as f:
        json.dump(results, f, indent=2)

    with open(os.path.join(resolved_output_dir, 'discovered_urls.txt'), 'w') as f:
        f.write("# All Discovered URLs\n")
        f.write("# ========================================\n\n")
        for u in found['all_urls']:
            f.write(f"{u}\n")

    with open(os.path.join(resolved_output_dir, 'params_found.txt'), 'w') as f:
        f.write("# Parameters Found\n")
        f.write("# ========================================\n\n")
        f.write("[GET PARAMETERS]\n")
        for u, params in param_results['get_params'].items():
            f.write(f"{u} -> {', '.join(params)}\n")
        f.write("\n[POST PARAMETERS]\n")
        for u, params in param_results['post_params'].items():
            f.write(f"{u} -> {', '.join(params)}\n")

    elapsed = time.time() - start_time
    out(f"\n[+] Scan completed in {elapsed:.2f} seconds")
    out(f"[+] Results saved to: {resolved_output_dir}")

    results['output_dir'] = resolved_output_dir
    return results


def main():
    args = parse_arguments()
    run_crawl(
        args.url,
        threads=args.threads,
        depth=args.depth,
        timeout=args.timeout,
        verbose=args.verbose,
        output_dir=args.output,
        print_output=True,
        wordlist_path=args.wordlist,
        wordlist_mode=args.wordlist_mode,
        param_list_path=args.param_list,
        param_list_mode=args.param_mode,
    )
    return 0

if __name__ == "__main__":
    sys.exit(main())
