import re

class ServerDetector:
    def __init__(self, http_client):
        self.client = http_client
    
    def detect(self, url):
        response = self.client.get(url)
        
        if not response:
            return {'server': 'Unknown', 'version': None}
        
        server_header = response.headers.get('Server', '')
        
        if 'Apache' in server_header:
            version = re.search(r'Apache/(\d+\.\d+\.?\d*)', server_header)
            return {'server': 'Apache', 'version': version.group(1) if version else None}
        
        if 'nginx' in server_header.lower():
            version = re.search(r'nginx/(\d+\.\d+\.?\d*)', server_header)
            return {'server': 'Nginx', 'version': version.group(1) if version else None}
        
        if 'IIS' in server_header or 'Microsoft-IIS' in server_header:
            version = re.search(r'IIS/(\d+\.\d+\.?\d*)', server_header)
            return {'server': 'IIS', 'version': version.group(1) if version else None}
        
        if 'LiteSpeed' in server_header:
            version = re.search(r'LiteSpeed/(\d+\.\d+\.?\d*)', server_header)
            return {'server': 'LiteSpeed', 'version': version.group(1) if version else None}
        
        if server_header:
            return {'server': server_header.split('/')[0], 'version': None}
        
        return {'server': 'Unknown', 'version': None}
