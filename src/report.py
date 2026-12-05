import hashlib
import html
import os
from datetime import datetime
from pathlib import Path
from typing import List

from src.analyzer import LogAnalyzer
from src.models import Alert
from src.parser import LogParser


def calculate_sha256(path: Path, block_size: int = 65536) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as file_handle:
        while True:
            block = file_handle.read(block_size)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def build_table(headers: List[str], rows: List[tuple]) -> str:
    header_cells = "".join(f"<th>{html.escape(str(item))}</th>" for item in headers)
    body_rows = []

    for row in rows:
        cells = "".join(f"<td>{html.escape(str(item))}</td>" for item in row)
        body_rows.append(f"<tr>{cells}</tr>")

    return (
        "<table>"
        f"<thead><tr>{header_cells}</tr></thead>"
        f"<tbody>{''.join(body_rows)}</tbody>"
        "</table>"
    )


class ReportGenerator:
    def __init__(
        self,
        log_path: Path,
        parser: LogParser,
        analyzer: LogAnalyzer,
        alerts: List[Alert],
        file_hash: str,
        analysis_date: datetime,
        graph_paths: List[Path],
        comparison: str = "",
    ):
        self.log_path = Path(log_path)
        self.parser = parser
        self.analyzer = analyzer
        self.alerts = alerts
        self.file_hash = file_hash
        self.analysis_date = analysis_date
        self.graph_paths = graph_paths
        self.comparison = comparison

    def generate(self, output_path: Path) -> Path:
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        summary = self.analyzer.summary()
        summary_rows = [
            ("Log file", self.log_path.name),
            ("Analysis date", self.analysis_date.strftime("%Y-%m-%d %H:%M:%S")),
            ("SHA-256", self.file_hash),
            ("Total lines read", self.parser.total_lines),
            ("Recognised lines", self.parser.recognized_lines),
            ("Ignored lines", self.parser.ignored_lines),
            ("Authentication attempts", summary["authentication_attempts"]),
            ("Failed attempts", summary["failed_attempts"]),
            ("Successful logins", summary["successful_logins"]),
            ("Unique source IPs with failures", summary["unique_failure_ips"]),
            ("Invalid-user failures (%)", summary["invalid_user_percentage"]),
            ("Alerts generated", len(self.alerts)),
        ]

        alert_rows = []
        for alert in self.alerts:
            alert_rows.append(
                "<tr>"
                f'<td class="sev-{alert.severity.name.lower()}">'
                f"{html.escape(alert.severity.name)}</td>"
                f"<td>{html.escape(alert.rule)}</td>"
                f"<td>{html.escape(alert.ip)}</td>"
                f"<td>{html.escape(alert.country or 'Unknown')}</td>"
                f"<td>{alert.event_count}</td>"
                f"<td>{alert.start_time.strftime('%Y-%m-%d %H:%M:%S')}</td>"
                f"<td>{alert.end_time.strftime('%Y-%m-%d %H:%M:%S')}</td>"
                f"<td>{html.escape(alert.description)}</td>"
                "</tr>"
            )

        if not alert_rows:
            alert_rows.append('<tr><td colspan="8">No alerts detected.</td></tr>')

        comparison_section = ""
        if self.comparison:
            comparison_section = (
                "<h2>Anomaly detection comparison</h2>"
                f"<p>{html.escape(self.comparison)}</p>"
            )

        top_ips_table = build_table(
            ["Source IP", "Failed attempts"],
            list(self.analyzer.top_ips().itertuples(index=False, name=None)),
        )
        top_users_table = build_table(
            ["Username", "Failed attempts"],
            list(self.analyzer.top_usernames().itertuples(index=False, name=None)),
        )

        graph_html = []
        for graph_path in self.graph_paths:
            if not graph_path.exists():
                continue
            relative_path = Path(
                os.path.relpath(graph_path, output_path.parent)
            ).as_posix()
            title = graph_path.stem.replace("_", " ").title()
            graph_html.append(
                "<figure>"
                f'<img src="{html.escape(relative_path)}" alt="{html.escape(title)}">'
                f"<figcaption>{html.escape(title)}</figcaption>"
                "</figure>"
            )

        page = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>SSH Brute-Force Detection Report</title>
<style>
    body {{ font-family: Arial, sans-serif; margin: 2rem; color: #222; line-height: 1.5; }}
    h1, h2 {{ color: #1f3c5a; }}
    table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
    th, td {{ border: 1px solid #ccc; padding: 0.45rem; text-align: left; }}
    th {{ background: #eaf0f6; }}
    tr:nth-child(even) {{ background: #f7f9fb; }}
    .sev-critical {{ color: #7a0010; font-weight: bold; }}
    .sev-high {{ color: #b3261e; font-weight: bold; }}
    .sev-medium {{ color: #9a6700; font-weight: bold; }}
    .sev-low {{ color: #2f6d2f; font-weight: bold; }}
    figure {{ margin: 1.5rem 0; }}
    img {{ max-width: 100%; border: 1px solid #ddd; }}
    figcaption {{ font-size: 0.9rem; color: #555; }}
    code {{ background: #f0f0f0; padding: 0.1rem 0.25rem; }}
</style>
</head>
<body>
<h1>SSH Brute-Force Detection Report</h1>

<h2>Analysis summary</h2>
<p>
This report summarises authentication events parsed from the SSH log
<code>{html.escape(self.log_path.name)}</code>. The log does not contain a year,
so the logs are interpreted as year 2016.
</p>
{build_table(["Item", "Value"], summary_rows)}

<h2>Detected alerts</h2>
<table>
<thead>
<tr>
<th>Severity</th><th>Rule</th><th>Source IP</th><th>Country</th><th>Events</th>
<th>Start</th><th>End</th><th>Description</th>
</tr>
</thead>
<tbody>{''.join(alert_rows)}</tbody>
</table>
{comparison_section}

<h2>Authentication statistics</h2>
<h3>Top 10 source IP addresses by failed attempts</h3>
{top_ips_table}
<h3>Most frequently targeted usernames</h3>
{top_users_table}
<p>Percentage of failed attempts involving invalid usernames:
<strong>{summary["invalid_user_percentage"]}%</strong></p>

<h2>Graphs</h2>
{''.join(graph_html)}

<h2>Security recommendations</h2>
<ol>
<li><strong>Use SSH key-based authentication.</strong>
Passwords can be guessed or reused. Public-key authentication is much more
resistant to brute-force attacks and should be the preferred login method.</li>
<li><strong>Disable direct root login.</strong>
Administrators should log in with a normal account and use <code>sudo</code>.
Setting <code>PermitRootLogin no</code> removes a common attack target.</li>
<li><strong>Block or restrict repeated suspicious sources.</strong>
Repeated failed logins from one address should be rate-limited or blocked with
a firewall or a tool such as Fail2ban.</li>
</ol>
</body>
</html>
"""
        output_path.write_text(page, encoding="utf-8")
        return output_path
