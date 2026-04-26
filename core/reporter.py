import json
import os
from datetime import datetime


class Reporter:
    def __init__(self, results, target_url):
        self.results = results
        self.target_url = target_url
        self.timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    def to_json(self, output_path="reports/report.json"):
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        report = {
            "target": self.target_url,
            "timestamp": self.timestamp,
            "total_vulnerabilities": len(self.results),
            "vulnerabilities": self.results
        }
        with open(output_path, "w") as f:
            json.dump(report, f, indent=4)
        print(f"\n[+] JSON report saved to {output_path}")

    def to_html(self, output_path="reports/report.html"):
        os.makedirs(os.path.dirname(output_path), exist_ok=True)

        rows = ""
        for vuln in self.results:
            vuln_type = vuln.get("type", "N/A")
            url = vuln.get("url", "N/A")

            # Headers module has different keys than injection modules
            if "header" in vuln:
                payload = vuln.get("header", "N/A")
                param = vuln.get("description", "N/A")
            else:
                payload = vuln.get("payload", "N/A")
                param = vuln.get("parameter", "N/A")
                if isinstance(param, list):
                    param = ", ".join(param)

            # Color code by severity
            color = "#ff4444" if vuln_type not in ("Missing Security Header",) else "#ffaa00"
            rows += f"""
            <tr>
                <td style="color:{color}">{vuln_type}</td>
                <td style="word-break:break-all">{url}</td>
                <td><code>{payload}</code></td>
                <td>{param}</td>
            </tr>"""

        html = f"""<!DOCTYPE html>
<html>
<head>
    <title>WebVuln Scanner Report</title>
    <style>
        body {{ font-family: monospace; background: #0d0d0d; color: #00ff00; padding: 2rem; }}
        h1 {{ color: #ff4444; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 1rem; }}
        th {{ background: #1a1a1a; color: #ff4444; padding: 10px; text-align: left; }}
        td {{ padding: 8px; border-bottom: 1px solid #222; }}
        tr:hover {{ background: #1a1a1a; }}
        code {{ color: #ffff00; }}
        .meta {{ color: #888; margin-bottom: 1rem; }}
    </style>
</head>
<body>
    <h1>🔍 WebVuln Scanner Report</h1>
    <div class="meta">
        <p>Target: {self.target_url}</p>
        <p>Scan Time: {self.timestamp}</p>
        <p>Total Vulnerabilities: {len(self.results)}</p>
    </div>
    <table>
        <tr>
            <th>Type</th>
            <th>URL</th>
            <th>Payload</th>
            <th>Parameter</th>
        </tr>
        {rows}
    </table>
</body>
</html>"""

        with open(output_path, "w") as f:
            f.write(html)
        print(f"\n[+] HTML report saved to {output_path}")

    def print_summary(self):
        print(f"\n{'='*50}")
        print(f"  SCAN SUMMARY — {self.target_url}")
        print(f"{'='*50}")
        print(f"  Total vulnerabilities: {len(self.results)}")

        types = {}
        for v in self.results:
            t = v.get("type", "Unknown")
            types[t] = types.get(t, 0) + 1

        for t, count in types.items():
            print(f"  [{count}] {t}")
        print(f"{'='*50}\n")
