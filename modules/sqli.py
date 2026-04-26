import os

# DB error signatures to detect SQLi
SQL_ERRORS = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "ora-",
    "microsoft ole db provider for sql server",
    "odbc sql server driver",
    "sqlite_error",
    "pg::syntaxerror",
    "postgresql",
]

PAYLOADS_FILE = os.path.join(os.path.dirname(__file__), "../payloads/sqli.txt")


class SQLiScanner:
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
            self.logger.warning("sqli.txt not found, using defaults")
            return ["'", '"', "' OR '1'='1", "' OR 1=1--", "\" OR \"1\"=\"1"]

    def _is_vulnerable(self, response):
        if not response:
            return False
        content = response.text.lower()
        return any(error in content for error in SQL_ERRORS)

    def _scan_form(self, form):
        """Inject payloads into form fields."""
        for payload in self.payloads:
            data = {}
            for input_field in form["inputs"]:
                if input_field["type"] in ("text", "search", "email", "password", ""):
                    data[input_field["name"]] = payload
                else:
                    data[input_field["name"]] = input_field["value"]

            if form["method"] == "post":
                response = self.client.post(form["action"], data=data)
            else:
                response = self.client.get(form["action"], params=data)

            if self._is_vulnerable(response):
                self.logger.vuln(f"SQLi found! URL: {form['action']} | Payload: {payload}")
                self.vulnerabilities.append({
                    "type": "SQL Injection",
                    "url": form["action"],
                    "method": form["method"].upper(),
                    "payload": payload,
                    "parameter": list(data.keys())
                })
                break  # One confirmed vuln per form is enough

    def _scan_url_params(self, url, params):
        """Inject payloads into URL GET parameters."""
        for param in params:
            for payload in self.payloads:
                test_params = params.copy()
                test_params[param] = payload
                response = self.client.get(url, params=test_params)

                if self._is_vulnerable(response):
                    self.logger.vuln(f"SQLi found! URL: {url} | Param: {param} | Payload: {payload}")
                    self.vulnerabilities.append({
                        "type": "SQL Injection",
                        "url": url,
                        "method": "GET",
                        "payload": payload,
                        "parameter": param
                    })
                    break

    def scan(self, url, forms, params):
        self.logger.info(f"Running SQLi scan on {url}")
        for form in forms:
            self._scan_form(form)
        if params:
            self._scan_url_params(url, params)

    def get_results(self):
        return self.vulnerabilities
