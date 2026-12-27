import re
import random
import string
import time
from collections import defaultdict
from urllib.parse import urlparse, urljoin, urlunparse, urlencode, parse_qs
from concurrent.futures import ThreadPoolExecutor, as_completed


class ParamFinder:
    def __init__(self, http_client, wordlist_loader):
        self.client = http_client
        self.wordlist_loader = wordlist_loader
        self.found = {
            'get_params': {},
            'post_params': {},
            'param_values': {},
        }
        self.total_requests = 0


    def discover(self, urls, threads=50, chunk_size=15, verbose=False):
        params_wordlist = self.wordlist_loader.load_params()

        print(f"\n[*] Starting parameter discovery on {len(urls)} URLs")
        print(f"[*] Param wordlist: {len(params_wordlist)} names")

        candidate_urls = [u for u in urls if self._is_testable(u)]
        print(f"[*] Testable endpoints: {len(candidate_urls)} (skipped static assets)")
        print("─" * 70)

        start = time.time()

        bodies = {}
        normalized_lookup = {self._normalize(u): u for u in candidate_urls}
        link_params = defaultdict(lambda: {'get': set(), 'post': set()})
        link_param_values = defaultdict(dict)
        link_raw_targets = {}
        target_host = urlparse(candidate_urls[0]).netloc if candidate_urls else None

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {executor.submit(self._safe_get, u): u for u in candidate_urls}
            for future in as_completed(futures):
                u = futures[future]
                resp = future.result()
                if resp is None:
                    continue
                bodies[u] = resp
                self._collect_link_params(u, resp.text, link_params, link_raw_targets, link_param_values)

        extra_urls = []
        for norm_target, raw_target in link_raw_targets.items():
            if norm_target in normalized_lookup:
                continue
            if target_host and urlparse(raw_target).netloc != target_host:
                continue
            normalized_lookup[norm_target] = raw_target
            extra_urls.append(raw_target)

        if extra_urls:
            print(f"[*] Following {len(extra_urls)} link-only URL(s) not covered by the wordlist:")
            for u in extra_urls:
                print(f"    -> {u}")
            candidate_urls = candidate_urls + extra_urls
            with ThreadPoolExecutor(max_workers=threads) as executor:
                futures = {executor.submit(self._safe_get, u): u for u in extra_urls}
                for future in as_completed(futures):
                    u = futures[future]
                    resp = future.result()
                    if resp is not None:
                        bodies[u] = resp

        resolved_link_params = defaultdict(lambda: {'get': set(), 'post': set()})
        for norm_target, kinds in link_params.items():
            canonical = normalized_lookup.get(norm_target)
            if canonical:
                resolved_link_params[canonical]['get'] |= kinds['get']
                resolved_link_params[canonical]['post'] |= kinds['post']

        resolved_param_values = defaultdict(dict)
        for norm_target, values in link_param_values.items():
            canonical = normalized_lookup.get(norm_target)
            if canonical:
                resolved_param_values[canonical].update(values)
        self.found['param_values'] = dict(resolved_param_values)

        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {
                executor.submit(
                    self._test_url,
                    url,
                    bodies.get(url),
                    params_wordlist,
                    chunk_size,
                    resolved_link_params.get(url, {'get': set(), 'post': set()}),
                ): url
                for url in candidate_urls
            }
            for future in as_completed(futures):
                url = futures[future]
                try:
                    get_params, post_params = future.result()
                    if get_params:
                        self.found['get_params'][url] = get_params
                        if verbose:
                            print(f"  [GET]  {url} -> {get_params}")
                    if post_params:
                        self.found['post_params'][url] = post_params
                        if verbose:
                            print(f"  [POST] {url} -> {post_params}")
                except Exception:
                    pass

        elapsed = time.time() - start
        self.found['total_requests'] = self.total_requests
        self.found['extra_urls'] = extra_urls

        print(f"\n[+] Parameter discovery completed in {elapsed:.2f}s")
        print(f"[+] Total requests: {self.total_requests}")
        if extra_urls:
            print(f"[+] URLs found only via links (not in wordlist): {len(extra_urls)}")
        print(f"[+] Endpoints with GET params: {len(self.found['get_params'])}")
        print(f"[+] Endpoints with POST params: {len(self.found['post_params'])}")

        return self.found


    STATIC_EXTENSIONS = (
        '.css', '.js', '.png', '.jpg', '.jpeg', '.gif', '.svg', '.ico',
        '.woff', '.woff2', '.ttf', '.eot', '.map', '.zip', '.rar'
    )

    def _is_testable(self, url):
        path = urlparse(url).path.lower()
        return not path.endswith(self.STATIC_EXTENSIONS)

    def _normalize(self, url):
        parsed = urlparse(url)
        path = parsed.path or '/'
        if not path.endswith('/'):
            path += '/'
        return urlunparse((parsed.scheme.lower(), parsed.netloc.lower(), path, '', '', ''))


    def _test_url(self, url, baseline_resp, params_wordlist, chunk_size, own_link_params):
        if baseline_resp is None:
            baseline_resp = self._safe_get(url)
            if baseline_resp is None:
                return [], []

        baseline_len = len(baseline_resp.text)

        get_params = set(own_link_params.get('get', set()))
        post_params = set(own_link_params.get('post', set()))

        js_hits = set(self.JS_PARAM_RE.findall(baseline_resp.text))
        get_params |= js_hits
        post_params |= js_hits

        get_params |= set(self._brute_force_get(url, params_wordlist, baseline_len, chunk_size))

        post_params |= set(self._brute_force_post(url, params_wordlist, chunk_size))

        return sorted(get_params), sorted(post_params)


    FORM_BLOCK_RE = re.compile(r'<form([^>]*)>(.*?)</form>', re.IGNORECASE | re.DOTALL)
    ACTION_RE = re.compile(r'action=["\']([^"\']*)["\']', re.IGNORECASE)
    METHOD_RE = re.compile(r'method=["\']([^"\']*)["\']', re.IGNORECASE)

    FORM_INPUT_RE = re.compile(r'<input[^>]+name=["\']([a-zA-Z0-9_\-\[\]]+)["\']', re.IGNORECASE)
    FORM_TEXTAREA_RE = re.compile(r'<textarea[^>]+name=["\']([a-zA-Z0-9_\-\[\]]+)["\']', re.IGNORECASE)
    FORM_SELECT_RE = re.compile(r'<select[^>]+name=["\']([a-zA-Z0-9_\-\[\]]+)["\']', re.IGNORECASE)
    INPUT_TAG_RE = re.compile(r'<input\b[^>]*>', re.IGNORECASE)
    NAME_ATTR_RE = re.compile(r'name=["\']([a-zA-Z0-9_\-\[\]]+)["\']', re.IGNORECASE)
    VALUE_ATTR_RE = re.compile(r'value=["\']([^"\']*)["\']', re.IGNORECASE)

    LINK_ATTR_RE = re.compile(r'(?:href|src)=["\']([^"\'#]+)["\']', re.IGNORECASE)

    JS_PARAM_RE = re.compile(
        r'(?:params\.get\(|req\.query\.|req\.query\[["\']|\$_GET\[["\']|\$_POST\[["\']|getParameter\(["\'])'
        r'["\']?([a-zA-Z0-9_]+)["\']?',
        re.IGNORECASE
    )

    def _collect_link_params(self, page_url, body, link_params, link_raw_targets, link_param_values):

        for raw_href in self.LINK_ATTR_RE.findall(body):
            if '?' not in raw_href:
                continue
            path_part, _, query_part = raw_href.partition('?')
            target = urljoin(page_url, path_part)
            if not target.lower().startswith(('http://', 'https://')):
                continue
            norm_target = self._normalize(target)
            link_raw_targets.setdefault(norm_target, target)
            for key, values in parse_qs(query_part).items():
                link_params[norm_target]['get'].add(key)
                if values and key not in link_param_values[norm_target]:
                    link_param_values[norm_target][key] = values[0]

        for attrs, inner in self.FORM_BLOCK_RE.findall(body):
            action_match = self.ACTION_RE.search(attrs)
            action = action_match.group(1) if action_match else ''
            target = urljoin(page_url, action) if action else page_url
            norm_target = self._normalize(target)
            link_raw_targets.setdefault(norm_target, target)

            method_match = self.METHOD_RE.search(attrs)
            method = method_match.group(1).upper() if method_match else 'GET'

            names = set(self.FORM_INPUT_RE.findall(inner))
            names |= set(self.FORM_TEXTAREA_RE.findall(inner))
            names |= set(self.FORM_SELECT_RE.findall(inner))

            bucket = 'post' if method == 'POST' else 'get'
            for name in names:
                link_params[norm_target][bucket].add(name)

            for tag in self.INPUT_TAG_RE.findall(inner):
                name_m = self.NAME_ATTR_RE.search(tag)
                value_m = self.VALUE_ATTR_RE.search(tag)
                if name_m and value_m and name_m.group(1) not in link_param_values[norm_target]:
                    link_param_values[norm_target][name_m.group(1)] = value_m.group(1)


    def _brute_force_get(self, url, wordlist, baseline_len, chunk_size):
        found = []
        chunks = [wordlist[i:i + chunk_size] for i in range(0, len(wordlist), chunk_size)]

        for chunk in chunks:
            marker = self._marker()
            qs = urlencode({p: f"{marker}_{p}" for p in chunk})
            test_url = f"{url}{'&' if '?' in url else '?'}{qs}"
            resp = self._safe_get(test_url)
            if resp is None:
                continue

            if self._is_different(baseline_len, resp, marker):
                found.extend(self._binary_search_get(url, chunk, baseline_len))

        return found

    def _binary_search_get(self, url, params, baseline_len):
        if len(params) == 1:
            marker = self._marker()
            qs = urlencode({params[0]: f"{marker}_{params[0]}"})
            test_url = f"{url}{'&' if '?' in url else '?'}{qs}"
            resp = self._safe_get(test_url)
            if resp and self._is_different(baseline_len, resp, marker):
                return [params[0]]
            return []

        mid = len(params) // 2
        left, right = params[:mid], params[mid:]
        found = []

        for half in (left, right):
            marker = self._marker()
            qs = urlencode({p: f"{marker}_{p}" for p in half})
            test_url = f"{url}{'&' if '?' in url else '?'}{qs}"
            resp = self._safe_get(test_url)
            if resp and self._is_different(baseline_len, resp, marker):
                found.extend(self._binary_search_get(url, half, baseline_len))

        return found


    def _brute_force_post(self, url, wordlist, chunk_size):
        found = []
        baseline_post = self._safe_post(url, data={})
        if baseline_post is None:
            return found

        baseline_len = len(baseline_post.text)
        chunks = [wordlist[i:i + chunk_size] for i in range(0, len(wordlist), chunk_size)]

        for chunk in chunks:
            marker = self._marker()
            data = {p: f"{marker}_{p}" for p in chunk}
            resp = self._safe_post(url, data=data)
            if resp is None:
                continue

            if self._is_different(baseline_len, resp, marker):
                found.extend(self._binary_search_post(url, chunk, baseline_len))

        return found

    def _binary_search_post(self, url, params, baseline_len):
        if len(params) == 1:
            marker = self._marker()
            data = {params[0]: f"{marker}_{params[0]}"}
            resp = self._safe_post(url, data=data)
            if resp and self._is_different(baseline_len, resp, marker):
                return [params[0]]
            return []

        mid = len(params) // 2
        left, right = params[:mid], params[mid:]
        found = []

        for half in (left, right):
            marker = self._marker()
            data = {p: f"{marker}_{p}" for p in half}
            resp = self._safe_post(url, data=data)
            if resp and self._is_different(baseline_len, resp, marker):
                found.extend(self._binary_search_post(url, half, baseline_len))

        return found


    def _marker(self):
        return ''.join(random.choices(string.ascii_lowercase + string.digits, k=8))

    def _is_different(self, baseline_len, resp, marker):
        if marker in resp.text:
            return True
        if baseline_len <= 5:
            return False
        if abs(len(resp.text) - baseline_len) > 5:
            return True
        return False

    def _safe_get(self, url):
        self.total_requests += 1
        return self.client.get(url)

    def _safe_post(self, url, data=None):
        self.total_requests += 1
        return self.client.post(url, data=data)
