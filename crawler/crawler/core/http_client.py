import requests
from concurrent.futures import ThreadPoolExecutor, as_completed
import time
import sys

class HTTPClient:
    def __init__(self, threads=200, timeout=3, verbose=False, cookies=None):
        self.threads = threads
        self.timeout = timeout
        self.verbose = verbose
        
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            'Accept': '*/*',
            'Accept-Encoding': 'gzip, deflate',
            'Connection': 'keep-alive'
        })
        if cookies is not None:
            self.session.cookies.update(cookies)
        
        adapter = requests.adapters.HTTPAdapter(
            pool_connections=threads,
            pool_maxsize=threads,
            max_retries=0
        )
        self.session.mount('http://', adapter)
        self.session.mount('https://', adapter)
    
    def get(self, url):
        try:
            return self.session.get(url, timeout=self.timeout, allow_redirects=True)
        except:
            return None
    
    def head(self, url):
        try:
            return self.session.head(url, timeout=self.timeout, allow_redirects=True)
        except:
            return None
    
    def post(self, url, data=None, json=None):
        try:
            return self.session.post(url, data=data, json=json,
                                      timeout=self.timeout, allow_redirects=True)
        except:
            return None
    
    def scan_batch(self, urls):
        results = {}
        total = len(urls)
        completed = 0
        start_time = time.time()
        
        def scan_url(url):
            try:
                response = self.session.head(url, timeout=self.timeout, allow_redirects=True)
                if response:
                    cl = response.headers.get('Content-Length')
                    return url, response.status_code, (int(cl) if cl is not None else None)
            except:
                pass
            return url, None, None
        
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {executor.submit(scan_url, url): url for url in urls}
            
            for future in as_completed(futures):
                url, status, length = future.result()
                completed += 1
                
                if self.verbose:
                    elapsed = time.time() - start_time
                    speed = completed / elapsed if elapsed > 0 else 0
                    percent = (completed / total) * 100
                    
                    bar_length = 30
                    filled = int(bar_length * completed // total)
                    bar = '█' * filled + '░' * (bar_length - filled)
                    
                    sys.stdout.write(f'\r[*] Progress: [{bar}] {percent:.1f}% ({completed}/{total}) | Speed: {speed:.0f} req/s')
                    sys.stdout.flush()
                
                if status:
                    results[url] = (status, length)
        
        if self.verbose:
            print()
        
        return results
