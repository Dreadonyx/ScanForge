from bs4 import BeautifulSoup
from urllib.parse import urljoin, urlparse, parse_qs


class Crawler:
    def __init__(self, http_client, logger):
        self.client = http_client
        self.logger = logger
        self.visited = set()
        self.forms = []
        self.urls = []

    def get_forms(self, url):
        """Extract all forms and their inputs from a page."""
        response = self.client.get(url)
        if not response:
            return []

        soup = BeautifulSoup(response.content, "lxml")
        forms = []

        for form in soup.find_all("form"):
            form_data = {
                "action": urljoin(url, form.get("action", "")),
                "method": form.get("method", "get").lower(),
                "inputs": []
            }

            for input_tag in form.find_all(["input", "textarea", "select"]):
                input_data = {
                    "name": input_tag.get("name", ""),
                    "type": input_tag.get("type", "text"),
                    "value": input_tag.get("value", "test")
                }
                if input_data["name"]:
                    form_data["inputs"].append(input_data)

            forms.append(form_data)

        return forms

    def get_links(self, url):
        """Extract all links from a page."""
        response = self.client.get(url)
        if not response:
            return []

        soup = BeautifulSoup(response.content, "lxml")
        base_domain = urlparse(url).netloc
        links = []

        for a_tag in soup.find_all("a", href=True):
            href = urljoin(url, a_tag["href"])
            # Stay on same domain
            if urlparse(href).netloc == base_domain:
                links.append(href)

        return list(set(links))

    def get_url_params(self, url):
        """Extract GET parameters from a URL."""
        parsed = urlparse(url)
        params = parse_qs(parsed.query)
        # Flatten single-value lists
        return {k: v[0] for k, v in params.items()}

    def crawl(self, base_url, depth=2):
        """Recursively crawl a site up to given depth."""
        self.logger.info(f"Crawling {base_url} (depth={depth})")
        self._crawl_recursive(base_url, depth)
        self.logger.success(f"Found {len(self.urls)} URLs and {len(self.forms)} forms")
        return self.urls, self.forms

    def _crawl_recursive(self, url, depth):
        if depth == 0 or url in self.visited:
            return

        self.visited.add(url)
        self.urls.append(url)

        forms = self.get_forms(url)
        self.forms.extend(forms)

        links = self.get_links(url)
        for link in links:
            self._crawl_recursive(link, depth - 1)
