from urllib.parse import urlparse


REDIRECT_PARAMS = ["redirect", "url", "next", "return", "returnurl", "redirect_to",
                   "goto", "target", "redir", "destination", "continue", "forward"]

TEST_URL = "https://evil.com"


class OpenRedirectScanner:
    def __init__(self, http_client, logger):
        self.client = http_client
        self.logger = logger
        self.vulnerabilities = []

    def _is_vulnerable(self, response):
        """Check if response redirected to our test URL."""
        if not response:
            return False
        # Check final URL after redirects
        final_url = response.url
        return "evil.com" in final_url

    def _scan_url_params(self, url, params):
        for param in params:
            if param.lower() in REDIRECT_PARAMS:
                test_params = params.copy()
                test_params[param] = TEST_URL
                response = self.client.get(url, params=test_params)

                if self._is_vulnerable(response):
                    self.logger.vuln(f"Open Redirect! URL: {url} | Param: {param}")
                    self.vulnerabilities.append({
                        "type": "Open Redirect",
                        "url": url,
                        "method": "GET",
                        "payload": TEST_URL,
                        "parameter": param
                    })

    def scan(self, url, forms, params):
        self.logger.info(f"Running Open Redirect scan on {url}")
        if params:
            self._scan_url_params(url, params)

    def get_results(self):
        return self.vulnerabilities
