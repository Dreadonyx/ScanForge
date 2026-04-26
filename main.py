import argparse
import sys
from utils.http_client import HTTPClient
from utils.logger import Logger
from core.scanner import Scanner
from core.reporter import Reporter


def banner():
    print(r"""
 __        __   _  __     __      _         ____                                  
 \ \      / /__| |_\ \   / /   _| |_ __   / ___|  ___ __ _ _ __  _ __   ___ _ __ 
  \ \ /\ / / _ \ '_ \ \ / / | | | | '_ \  \___ \ / __/ _` | '_ \| '_ \ / _ \ '__|
   \ V  V /  __/ |_) \ V /| |_| | | | | |  ___) | (_| (_| | | | | | | |  __/ |   
    \_/\_/ \___|_.__/ \_/  \__,_|_|_| |_| |____/ \___\__,_|_| |_|_| |_|\___|_|   

    by Dreadonyx | github.com/Dreadonyx | For authorized testing only
    """)


def parse_args():
    parser = argparse.ArgumentParser(
        description="WebVuln Scanner - Modular web vulnerability scanner",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("-u", "--url", required=True, help="Target URL (e.g. http://localhost/dvwa)")
    parser.add_argument(
        "-m", "--modules", default="all",
        help="Modules to run: all, sqli, xss, lfi, redirect, headers\n(comma-separated, e.g. sqli,xss)"
    )
    parser.add_argument("--crawl", action="store_true", help="Enable crawling to discover all links/forms")
    parser.add_argument("--depth", type=int, default=2, help="Crawl depth (default: 2)")
    parser.add_argument("--report", choices=["json", "html", "both"], help="Generate a report")
    parser.add_argument("--output", default="reports/report", help="Output file path (without extension)")
    parser.add_argument("--timeout", type=int, default=10, help="Request timeout in seconds (default: 10)")
    parser.add_argument("--threads", type=int, default=5, help="Number of threads (default: 5)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    return parser.parse_args()


def main():
    banner()
    args = parse_args()
    logger = Logger()

    logger.info(f"Target: {args.url}")
    logger.info(f"Modules: {args.modules}")
    logger.info(f"Crawl: {args.crawl} | Depth: {args.depth}")
    print()

    client = HTTPClient(timeout=args.timeout, threads=args.threads)
    scanner = Scanner(
        http_client=client,
        logger=logger,
        modules=args.modules,
        crawl=args.crawl,
        depth=args.depth,
        threads=args.threads
    )

    results = scanner.run(args.url)

    reporter = Reporter(results, args.url)
    reporter.print_summary()

    if args.report == "json":
        reporter.to_json(f"{args.output}.json")
    elif args.report == "html":
        reporter.to_html(f"{args.output}.html")
    elif args.report == "both":
        reporter.to_json(f"{args.output}.json")
        reporter.to_html(f"{args.output}.html")


if __name__ == "__main__":
    main()
