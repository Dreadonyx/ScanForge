SECURITY_HEADERS = {
    "Strict-Transport-Security": "Protects against MITM — enforces HTTPS",
    "X-Frame-Options": "Prevents clickjacking attacks",
    "X-Content-Type-Options": "Prevents MIME sniffing",
    "Content-Security-Policy": "Prevents XSS and injection attacks",
    "X-XSS-Protection": "Browser-level XSS filter (legacy)",
    "Referrer-Policy": "Controls referrer information leakage",
    "Permissions-Policy": "Controls browser feature access",
}


class HeadersScanner:
    def __init__(self, http_client, logger):
        self.client = http_client
        self.logger = logger
        self.vulnerabilities = []

    def scan(self, url, forms=None, params=None):
        self.logger.info(f"Checking security headers on {url}")
        headers = self.client.get_headers(url)

        for header, description in SECURITY_HEADERS.items():
            if header not in headers:
                self.logger.warning(f"Missing header: {header} — {description}")
                self.vulnerabilities.append({
                    "type": "Missing Security Header",
                    "url": url,
                    "header": header,
                    "description": description
                })
            else:
                self.logger.success(f"Header present: {header}")

    def get_results(self):
        return self.vulnerabilities
