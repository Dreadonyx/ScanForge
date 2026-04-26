# ScanForge (WebVuln Scanner)

A modular web vulnerability scanner written in Python.

## Features
- **SQL Injection (SQLi)**: Error-based detection.
- **Cross-Site Scripting (XSS)**: Reflection-based detection.
- **Local File Inclusion (LFI)**: Signature-based detection.
- **Open Redirect**: Redirection validation.
- **Security Headers**: Checks for missing security headers.
- **Crawler**: Discover links and forms on the target.
- **Reports**: Generates JSON and HTML reports.

## Installation
```bash
pip install -r requirements.txt
```

## Usage
```bash
python main.py -u http://example.com --crawl --report both
```

### Options
- `-u`, `--url`: Target URL (required)
- `-m`, `--modules`: Modules to run (default: all)
- `--crawl`: Enable crawling
- `--depth`: Crawl depth (default: 2)
- `--report`: Report format (json, html, both)
- `--output`: Output file path
- `--threads`: Number of threads (default: 5)
