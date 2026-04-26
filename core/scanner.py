from core.crawler import Crawler
from modules.sqli import SQLiScanner
from modules.xss import XSSScanner
from modules.lfi import LFIScanner
from modules.open_redirect import OpenRedirectScanner
from modules.headers import HeadersScanner
from concurrent.futures import ThreadPoolExecutor, as_completed


class Scanner:
    def __init__(self, http_client, logger, modules="all", crawl=False, depth=2, threads=5):
        self.client = http_client
        self.logger = logger
        self.modules = modules
        self.crawl = crawl
        self.depth = depth
        self.threads = threads
        self.results = []

    def _get_modules(self):
        available = {
            "sqli": SQLiScanner,
            "xss": XSSScanner,
            "lfi": LFIScanner,
            "redirect": OpenRedirectScanner,
            "headers": HeadersScanner,
        }

        if self.modules == "all":
            return available

        selected = {}
        for m in self.modules.split(","):
            m = m.strip()
            if m in available:
                selected[m] = available[m]
            else:
                self.logger.warning(f"Unknown module: {m}")
        return selected

    def _scan_url(self, url, crawler, modules):
        """Scan a single URL with all modules. Fetches forms per URL."""
        results = []
        forms = crawler.get_forms(url)
        params = crawler.get_url_params(url)

        for name, ModuleClass in modules.items():
            module = ModuleClass(self.client, self.logger)
            module.scan(url, forms, params)
            results.extend(module.get_results())

        return results

    def run(self, target_url):
        # Validate URL
        if not target_url.startswith(("http://", "https://")):
            self.logger.error("Invalid URL. Must start with http:// or https://")
            return []

        self.logger.info(f"Starting scan on {target_url}")

        crawler = Crawler(self.client, self.logger)
        modules = self._get_modules()

        if self.crawl:
            urls, _ = crawler.crawl(target_url, depth=self.depth)
        else:
            urls = [target_url]

        # Multithreaded scanning across URLs
        with ThreadPoolExecutor(max_workers=self.threads) as executor:
            futures = {
                executor.submit(self._scan_url, url, crawler, modules): url
                for url in urls
            }
            for future in as_completed(futures):
                try:
                    self.results.extend(future.result())
                except Exception as e:
                    self.logger.error(f"Error scanning {futures[future]}: {e}")

        self.logger.info(f"Scan complete. {len(self.results)} vulnerabilities found.")
        return self.results
