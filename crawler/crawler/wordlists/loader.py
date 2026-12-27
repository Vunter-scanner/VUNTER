import os
from typing import Dict, List

class WordlistLoader:
    def __init__(self, wordlist_path=None, wordlist_mode=None, param_list_path=None, param_list_mode=None):
        base_dir = os.path.dirname(os.path.abspath(__file__))
        self.server_dir = os.path.join(base_dir, 'server')
        self.common_dir = os.path.join(base_dir, 'common')

        self.custom_wordlist_entries = None
        if wordlist_path:
            self.custom_wordlist_entries = self._load_custom_wordlist(wordlist_path)
        self.wordlist_mode = wordlist_mode

        self.custom_param_entries = None
        if param_list_path:
            self.custom_param_entries = self._load_custom_wordlist(param_list_path)
        self.param_list_mode = param_list_mode
        
        self.default_dirs = [
            'admin', 'api', 'assets', 'backup', 'cache', 'config', 'css',
            'images', 'includes', 'js', 'logs', 'media', 'plugins', 'static',
            'templates', 'uploads', 'vendor', 'public', 'src', 'data', 'docs',
            'download', 'error', 'fonts', 'icons', 'modules', 'scripts', 'system',
            'temp', 'tmp', 'tools', 'xml', 'feed', 'sitemap'
        ]
        
        self.default_files = [
            'index.php', 'index.html', 'index.htm', 'index.asp', 'index.aspx',
            'config.php', 'wp-config.php', '.htaccess', '.htpasswd',
            'robots.txt', 'sitemap.xml', 'crossdomain.xml',
            'phpinfo.php', 'php.ini', 'web.config',
            'README.md', 'LICENSE', 'CHANGELOG.md',
            'composer.json', 'package.json', 'requirements.txt',
            'Dockerfile', 'docker-compose.yml', '.env'
        ]
    
    def load_dirs_files(self, server_type: str = None) -> Dict:
        directories = []
        files = []

        if self.custom_wordlist_entries is not None:
            if self.wordlist_mode == 'replace':
                directories.extend(self.custom_wordlist_entries)
                files.extend(self.custom_wordlist_entries)
            else:
                common_dirs = self._load_wordlist('directories.txt')
                if common_dirs:
                    directories.extend(common_dirs)
                else:
                    directories.extend(self.default_dirs)
                directories.extend(self.custom_wordlist_entries)

                common_files = self._load_wordlist('files.txt')
                if common_files:
                    files.extend(common_files)
                else:
                    files.extend(self.default_files)
                files.extend(self.custom_wordlist_entries)
        else:
            common_dirs = self._load_wordlist('directories.txt')
            if common_dirs:
                directories.extend(common_dirs)
            else:
                directories.extend(self.default_dirs)

            common_files = self._load_wordlist('files.txt')
            if common_files:
                files.extend(common_files)
            else:
                files.extend(self.default_files)

        if server_type:
            server_dirs = self._load_server_wordlist(server_type, 'dirs')
            server_files = self._load_server_wordlist(server_type, 'files')
            
            if server_dirs:
                directories.extend(server_dirs)
            if server_files:
                files.extend(server_files)
        
        directories = list(dict.fromkeys(directories))
        files = list(dict.fromkeys(files))
        
        print(f"[*] Discovery wordlists: {len(directories)} dirs, {len(files)} files")
        
        return {
            'directories': directories,
            'files': files
        }
    
    def load_params(self) -> List[str]:
        if self.custom_param_entries is not None:
            if self.param_list_mode == 'replace':
                params = list(self.custom_param_entries)
            else:
                default_params = self._load_wordlist('params.txt')
                if not default_params:
                    default_params = [
                        'id', 'page', 'search', 'q', 'file', 'path', 'url', 'redirect',
                        'action', 'cmd', 'debug', 'token', 'user', 'name', 'email',
                        'sort', 'order', 'type', 'mode', 'format', 'callback', 'ref'
                    ]
                params = default_params + list(self.custom_param_entries)
        else:
            params = self._load_wordlist('params.txt')
            if not params:
                params = [
                    'id', 'page', 'search', 'q', 'file', 'path', 'url', 'redirect',
                    'action', 'cmd', 'debug', 'token', 'user', 'name', 'email',
                    'sort', 'order', 'type', 'mode', 'format', 'callback', 'ref'
                ]
        print(f"[*] Param wordlist: {len(params)} names")
        return params

    def _load_custom_wordlist(self, path: str) -> List[str]:
        with open(path, 'r', encoding='utf-8') as f:
            words = []
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    words.append(line)
        return words

    def _load_wordlist(self, filename: str) -> List[str]:
        filepath = os.path.join(self.common_dir, filename)
        if not os.path.exists(filepath):
            return []
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                words = []
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        words.append(line)
            return words
        except Exception:
            return []
    
    def _load_server_wordlist(self, server_type: str, list_type: str) -> List[str]:
        filename = f"{server_type.lower()}_{list_type}.txt"
        filepath = os.path.join(self.server_dir, filename)
        if not os.path.exists(filepath):
            return []
        try:
            with open(filepath, 'r') as f:
                words = []
                for line in f:
                    line = line.strip()
                    if line and not line.startswith('#'):
                        words.append(line)
            return words
        except:
            return []
