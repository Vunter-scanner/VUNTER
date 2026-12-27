from urllib.parse import urljoin
import time

class ContentFinder:
    def __init__(self, http_client, wordlist_loader):
        self.client = http_client
        self.wordlist_loader = wordlist_loader
        self.found = {
            'directories': [],
            'files': [],
            'all_urls': [],
            'duplicates': []
        }
        self.checked = set()
        self.total_requests = 0
        self.seen_signatures = {}
    
    def discover(self, base_url, server_type=None, max_depth=3, threads=100, verbose=False):
        wordlists = self.wordlist_loader.load_dirs_files(server_type)
        
        print(f"\n[*] Starting discovery with {threads} threads")
        print(f"[*] Max depth: {max_depth}")
        print(f"[*] Wordlists: {len(wordlists['directories'])} dirs, {len(wordlists['files'])} files")
        print("─" * 70)
        
        start = time.time()
        
        self._crawl_recursive(base_url, wordlists, depth=0, max_depth=max_depth, threads=threads, verbose=verbose)
        
        elapsed = time.time() - start
        print(f"\n[+] Discovery completed in {elapsed:.2f}s")
        print(f"[+] Total requests: {self.total_requests}")
        print(f"[+] Requests per second: {self.total_requests / elapsed:.0f}")
        print(f"[+] Discovered URLs: {len(self.found['all_urls'])}")
        if self.found['duplicates']:
            print(f"[+] Filtered duplicates (same status+length as another hit): {len(self.found['duplicates'])}")
        
        self.found['total_requests'] = self.total_requests
        
        return self.found
    
    def _crawl_recursive(self, base_url, wordlists, depth, max_depth, threads, verbose):
        if depth > max_depth:
            return
        
        all_urls = []
        dir_urls = []
        file_urls = []
        
        for d in wordlists['directories']:
            if not d.endswith('/'):
                d = d + '/'
            full_url = urljoin(base_url, d)
            if full_url not in self.checked:
                all_urls.append(full_url)
                dir_urls.append(full_url)
                self.checked.add(full_url)
        
        for f in wordlists['files']:
            full_url = urljoin(base_url, f)
            if full_url not in self.checked:
                all_urls.append(full_url)
                file_urls.append(full_url)
                self.checked.add(full_url)
        
        if not all_urls:
            return
        
        print(f"\n[Depth {depth}] Scanning {len(all_urls)} URLs...")
        if verbose:
            print("-" * 40)
        
        results = self.client.scan_batch(all_urls)
        self.total_requests += len(all_urls)
        
        found_dirs = []
        
        for url, (status, length) in results.items():
            if status in [200, 301, 302, 403]:

                signature = (status, length)
                if length is not None and signature in self.seen_signatures:
                    original = self.seen_signatures[signature]
                    self.found['duplicates'].append({
                        'url': url,
                        'duplicate_of': original,
                        'status': status,
                        'length': length,
                    })
                    if verbose:
                        print(f"  [DUPLICATE] {url} ({status}, {length}b) same as {original}")
                    continue
                if length is not None:
                    self.seen_signatures[signature] = url

                self.found['all_urls'].append(url)
                
                if url in dir_urls:
                    self.found['directories'].append(url)
                    found_dirs.append(url)
                    if verbose:
                        print(f"  [DIR] {url} ({status})")
                elif url in file_urls:
                    self.found['files'].append(url)
                    if verbose:
                        print(f"  [FILE] {url} ({status})")
        
        if found_dirs and depth < max_depth:
            for new_dir in found_dirs:
                self._crawl_recursive(new_dir, wordlists, depth + 1, max_depth, threads, verbose)
