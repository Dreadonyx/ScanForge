import os

PAYLOADS_FILE = os.path.join(os.path.dirname(__file__), "../payloads/xss.txt")


class XSSScanner:
    def __init__(self, http_client, logger):
        self.client = http_client
        self.logger = logger
        self.vulnerabilities = []
        self.payloads = self._load_payloads()

    def _load_payloads(self):
        try:
            with open(PAYLOADS_FILE) as f:
                return f.read().splitlines()
        except FileNotFoundError:
            self.logger.warning("xss.txt not found, using defaults")
            return [
                "<script>alert('xss')</script>",
                "<img src=x onerror=alert(1)>",
                "'><script>alert(1)</script>",
                "<svg onload=alert(1)>",
            ]

    def _is_vulnerable(self, response, payload):
        """Check if payload is reflected in response."""
        if not response:
            return False
        return payload in response.text

    def _scan_form(self, form):
        for payload in self.payloads:
            data = {}
            for input_field in form["inputs"]:
                if input_field["type"] in ("text", "search", "email", ""):
                    data[input_field["name"]] = payload
                else:
                    data[input_field["name"]] = input_field["value"]

            if form["method"] == "post":
                response = self.client.post(form["action"], data=data)
            else:
                response = self.client.get(form["action"], params=data)

            if self._is_vulnerable(response, payload):
                self.logger.vuln(f"XSS found! URL: {form['action']} | Payload: {payload}")
                self.vulnerabilities.append({
                    "type": "Cross-Site Scripting (XSS)",
                    "url": form["action"],
                    "method": form["method"].upper(),
                    "payload": payload,
                    "parameter": list(data.keys())
                })
                break

    def _scan_url_params(self, url, params):
        for param in params:
            for payload in self.payloads:
                test_params = params.copy()
                test_params[param] = payload
                response = self.client.get(url, params=test_params)

                if self._is_vulnerable(response, payload):
                    self.logger.vuln(f"XSS found! URL: {url} | Param: {param} | Payload: {payload}")
                    self.vulnerabilities.append({
                        "type": "Cross-Site Scripting (XSS)",
                        "url": url,
                        "method": "GET",
                        "payload": payload,
                        "parameter": param
                    })
                    break

    def scan(self, url, forms, params):
        self.logger.info(f"Running XSS scan on {url}")
        for form in forms:
            self._scan_form(form)
        if params:
            self._scan_url_params(url, params)

    def get_results(self):
        return self.vulnerabilities
