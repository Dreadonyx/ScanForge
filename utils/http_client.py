import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry


class HTTPClient:
    def __init__(self, timeout=10, threads=5, headers=None):
        self.timeout = timeout
        self.session = requests.Session()

        # Retry logic
        retry = Retry(total=3, backoff_factor=0.5, status_forcelist=[500, 502, 503, 504])
        adapter = HTTPAdapter(max_retries=retry)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)

        # Default headers
        self.session.headers.update({
            "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) WebVulnScanner/0.1",
            "Accept": "text/html,application/xhtml+xml,*/*",
        })

        if headers:
            self.session.headers.update(headers)

    def get(self, url, params=None):
        try:
            response = self.session.get(url, params=params, timeout=self.timeout)
            return response
        except requests.exceptions.ConnectionError:
            return None
        except requests.exceptions.Timeout:
            return None
        except Exception:
            return None

    def post(self, url, data=None):
        try:
            response = self.session.post(url, data=data, timeout=self.timeout)
            return response
        except requests.exceptions.ConnectionError:
            return None
        except requests.exceptions.Timeout:
            return None
        except Exception:
            return None

    def get_headers(self, url):
        try:
            response = self.session.head(url, timeout=self.timeout)
            return response.headers
        except Exception:
            return {}
