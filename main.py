"""Command-line entry point for the SSH brute-force detector."""

import argparse
import sys
from datetime import datetime
from pathlib import Path

from src.analyzer import LogAnalyzer
from src.anomaly import AnomalyDetector
from src.detectors import (
    BruteForceDetector,
    CompromiseDetector,
    UserEnumerationDetector,
)
from src.engine import DetectionEngine
from src.exporter import export_alerts
from src.geolocation import GeoLocator
from src.monitor import follow_log
from src.parser import LogParser
from src.report import ReportGenerator, calculate_sha256


BASE_DIR = Path(__file__).resolve().parent
DEFAULT_LOG = BASE_DIR / "data" / "SSH_2k.log"
DEFAULT_OUTPUT = BASE_DIR / "output"
DEFAULT_GEOIP_DB = BASE_DIR / "data" / "GeoLite2-City.mmdb"


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a whole number")

    if number < 1:
        raise argparse.ArgumentTypeError("must be greater than zero")
    return number


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Detect brute-force attacks in an SSH authentication log."
    )
    parser.add_argument(
        "--log",
        type=Path,
        default=DEFAULT_LOG,
        help="path to the SSH log file (default: data/SSH_2k.log)",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=DEFAULT_OUTPUT,
        help="directory for the report, graphs and JSON export (default: output)",
    )
    parser.add_argument(
        "--threshold",
        type=positive_int,
        default=5,
        help="failed attempts needed to raise a brute-force alert (default: 5)",
    )
    parser.add_argument(
        "--window",
        type=positive_int,
        default=10,
        help="time window in minutes (default: 10)",
    )
    parser.add_argument(
        "--users",
        type=positive_int,
        default=4,
        help="different usernames needed for a user-enumeration alert (default: 4)",
    )
    parser.add_argument(
        "--geoip-db",
        type=Path,
        default=DEFAULT_GEOIP_DB,
        help="offline GeoLite2 City database (default: data/GeoLite2-City.mmdb)",
    )
    parser.add_argument(
        "--anomaly",
        action="store_true",
        help="add the IsolationForest anomaly detector",
    )
    parser.add_argument(
        "--follow",
        action="store_true",
        help="keep monitoring the log for newly appended lines",
    )
    parser.add_argument(
        "--interval",
        type=positive_int,
        default=2,
        help="seconds between file checks in follow mode (default: 2)",
    )
    return parser.parse_args()


def alert_key(alert) -> tuple:
    return (alert.rule, alert.ip)


def show_alerts(alerts) -> None:
    if not alerts:
        print("No alerts detected.")
        return

    for alert in alerts:
        country = f" | Country: {alert.country}" if alert.country else ""
        print(
            f"[{alert.severity.name}] {alert.rule} | IP: {alert.ip}{country} | "
            f"Events: {alert.event_count}"
        )
        print(
            f"    {alert.start_time.strftime('%Y-%m-%d %H:%M:%S')} -> "
            f"{alert.end_time.strftime('%Y-%m-%d %H:%M:%S')}"
        )
        print(f"    {alert.description}")


def show_statistics(analyzer: LogAnalyzer) -> None:
    summary = analyzer.summary()
    print(f"Authentication attempts: {summary['authentication_attempts']}")
    print(f"Failed attempts:         {summary['failed_attempts']}")
    print(f"Successful logins:       {summary['successful_logins']}")
    print(f"Source IPs with failures: {summary['unique_failure_ips']}")
    print(f"Invalid-user failures:   {summary['invalid_user_percentage']}%")

    print("\nTop source IPs by failed attempts:")
    top_ips = analyzer.top_ips(10)
    if top_ips.empty:
        print("  No failed attempts found.")
    else:
        for row in top_ips.itertuples(index=False):
            print(f"  {row.ip:<20} {row.failed_attempts:>4}")

    print("\nMost targeted usernames:")
    top_users = analyzer.top_usernames(10)
    if top_users.empty:
        print("  No usernames found.")
    else:
        for row in top_users.itertuples(index=False):
            print(f"  {row.username:<20} {row.failed_attempts:>4}")


def build_comparison(alerts) -> str:
    anomaly_alerts = [
        alert for alert in alerts if alert.rule == AnomalyDetector.rule_name
    ]
    rule_alerts = [
        alert for alert in alerts if alert.rule != AnomalyDetector.rule_name
    ]

    anomaly_ips = {alert.ip for alert in anomaly_alerts}
    rule_ips = {alert.ip for alert in rule_alerts}
    shared_ips = sorted(anomaly_ips & rule_ips)

    return (
        f"Rule-based detectors produced {len(rule_alerts)} alert(s). "
        f"IsolationForest produced {len(anomaly_alerts)} alert(s). "
        f"Source IPs flagged by both: "
        f"{', '.join(shared_ips) if shared_ips else 'none'}."
    )


def write_outputs(log_path, parser, analyzer, alerts, output_dir, comparison=""):
    graph_paths = analyzer.generate_graphs(output_dir / "graphs")
    file_hash = calculate_sha256(log_path)
    analysis_date = datetime.now()

    report = ReportGenerator(
        log_path=log_path,
        parser=parser,
        analyzer=analyzer,
        alerts=alerts,
        file_hash=file_hash,
        analysis_date=analysis_date,
        graph_paths=graph_paths,
        comparison=comparison,
    )
    report_path = report.generate(output_dir / "report.html")
    json_path = export_alerts(alerts, output_dir / "alerts.json")

    return graph_paths, report_path, json_path, file_hash, analysis_date


def main() -> int:
    args = parse_args()
    log_path = args.log
    output_dir = args.output

    if not log_path.is_file():
        print(f"Error: log file not found: {log_path}", file=sys.stderr)
        return 1

    try:
        output_dir.mkdir(parents=True, exist_ok=True)
    except OSError as error:
        print(f"Error: could not create output directory: {error}", file=sys.stderr)
        return 1

    print("SSH Brute-Force Detection")
    print("=" * 60)
    print(f"Log file:  {log_path}")
    print(f"Threshold: {args.threshold} failures")
    print(f"Window:    {args.window} minutes")
    print(f"Users:     {args.users} different usernames")
    print(f"Anomaly:   {'enabled' if args.anomaly else 'disabled'}")
    print(f"Follow:    {'enabled' if args.follow else 'disabled'}")
    print()

    parser = LogParser()
    try:
        entries = list(parser.parse_file(log_path))
    except OSError as error:
        print(f"Error: could not read the log file: {error}", file=sys.stderr)
        return 1

    print("Parsing statistics")
    print("-" * 60)
    print(f"Lines read:         {parser.total_lines}")
    print(f"Recognised lines:   {parser.recognized_lines}")
    print(f"Ignored lines:      {parser.ignored_lines}")
    print(f"Parsed events:      {len(entries)}")
    print()

    detectors = [
        BruteForceDetector(args.threshold, args.window),
        UserEnumerationDetector(args.users),
        CompromiseDetector(args.threshold, args.window),
    ]

    anomaly_available = False
    if args.anomaly:
        anomaly_detector = AnomalyDetector(args.window)
        if anomaly_detector.available:
            detectors.append(anomaly_detector)
            anomaly_available = True
        else:
            print("Warning: scikit-learn is not installed; anomaly detection skipped.")

    engine = DetectionEngine(detectors)
    alerts = engine.run(entries)

    geolocator = GeoLocator(args.geoip_db)
    if geolocator.available:
        print(f"Geolocation: enabled ({args.geoip_db})")
    else:
        print(f"Geolocation: disabled ({geolocator.error_message})")

    for alert in alerts:
        alert.country = geolocator.get_country(alert.ip)

    print(f"\nDetection results ({len(alerts)} alert(s))")
    print("-" * 60)
    show_alerts(alerts)
    print()

    if anomaly_available:
        comparison = build_comparison(alerts)
        print("Detector comparison")
        print("-" * 60)
        print(comparison)
        print()
    else:
        comparison = ""

    analyzer = LogAnalyzer(entries)
    print("Authentication statistics")
    print("-" * 60)
    show_statistics(analyzer)
    print()

    try:
        graph_paths, report_path, json_path, file_hash, analysis_date = write_outputs(
            log_path,
            parser,
            analyzer,
            alerts,
            output_dir,
            comparison,
        )
    except OSError as error:
        print(f"Error: could not write the output files: {error}", file=sys.stderr)
        geolocator.close()
        return 1

    print("Output files")
    print("-" * 60)
    for graph_path in graph_paths:
        print(f"Graph:  {graph_path}")
    print(f"Report: {report_path}")
    print(f"JSON:   {json_path}")
    print(f"SHA-256: {file_hash}")
    print(f"Analysis date: {analysis_date.strftime('%Y-%m-%d %H:%M:%S')}")

    if args.follow:
        print("\nMonitoring mode")
        print("-" * 60)
        print(f"Watching {log_path} for new lines. Press Ctrl+C to stop.")
        seen_alerts = {alert_key(alert) for alert in alerts}
        initial_entry_count = len(entries)

        def handle_new_lines(lines, new_entries):
            parser.total_lines += len(lines)
            parser.recognized_lines += len(new_entries)
            parser.ignored_lines += len(lines) - len(new_entries)
            entries.extend(new_entries)

            current_alerts = engine.run(entries)
            new_alerts = [
                alert
                for alert in current_alerts
                if alert_key(alert) not in seen_alerts
            ]

            for alert in new_alerts:
                alert.country = geolocator.get_country(alert.ip)
                seen_alerts.add(alert_key(alert))

            print(
                f"New lines: {len(lines)} | new events: {len(new_entries)} | "
                f"new alerts: {len(new_alerts)}"
            )
            if new_alerts:
                show_alerts(new_alerts)
                try:
                    export_alerts(current_alerts, output_dir / "alerts.json")
                except OSError as error:
                    print(f"Error: could not update the JSON export: {error}")

        try:
            follow_log(log_path, parser, handle_new_lines, args.interval)
        except KeyboardInterrupt:
            print("\nMonitoring stopped.")

        if len(entries) > initial_entry_count:
            try:
                final_analyzer = LogAnalyzer(entries)
                final_alerts = engine.run(entries)
                for alert in final_alerts:
                    alert.country = geolocator.get_country(alert.ip)
                final_comparison = (
                    build_comparison(final_alerts) if anomaly_available else ""
                )
                write_outputs(
                    log_path,
                    parser,
                    final_analyzer,
                    final_alerts,
                    output_dir,
                    final_comparison,
                )
                print("Updated report, graphs and JSON export.")
            except OSError as error:
                print(f"Error: could not update output files: {error}", file=sys.stderr)

    geolocator.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
