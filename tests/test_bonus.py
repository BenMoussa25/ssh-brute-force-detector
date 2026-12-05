import json
from datetime import datetime, timedelta

from src.anomaly import AnomalyDetector
from src.exporter import export_alerts
from src.geolocation import GeoLocator
from src.models import Alert, EventType, LogEntry, Severity
from src.monitor import read_new_lines


START_TIME = datetime(2016, 12, 10, 8, 0, 0)


def test_json_alert_export(tmp_path):
    alert = Alert(
        severity=Severity.HIGH,
        rule="Brute-force attack",
        ip="81.2.69.142",
        event_count=6,
        start_time=START_TIME,
        end_time=START_TIME + timedelta(minutes=5),
        description="Six failed attempts.",
        country="United Kingdom",
    )

    output_path = export_alerts([alert], tmp_path / "alerts.json")
    data = json.loads(output_path.read_text(encoding="utf-8"))

    assert len(data) == 1
    assert data[0]["severity"] == "HIGH"
    assert data[0]["rule"] == "Brute-force attack"
    assert data[0]["source_ip"] == "81.2.69.142"
    assert data[0]["country"] == "United Kingdom"
    assert data[0]["event_count"] == 6
    assert data[0]["start_time"] == "2016-12-10T08:00:00"
    assert data[0]["description"] == "Six failed attempts."


def test_geolocator_handles_missing_database(tmp_path):
    locator = GeoLocator(tmp_path / "missing.mmdb")

    assert locator.available is False
    assert locator.get_country("81.2.69.142") is None
    locator.close()


def test_anomaly_detector_flags_outlier():
    entries = []
    for index in range(8):
        ip = f"10.0.0.{index + 1}"
        for attempt in range(2):
            entries.append(
                LogEntry(
                    timestamp=START_TIME + timedelta(minutes=index * 3 + attempt),
                    ip=ip,
                    username="root",
                    event_type=EventType.FAILED_PASSWORD,
                )
            )

    outlier_ip = "192.0.2.50"
    for attempt in range(40):
        entries.append(
            LogEntry(
                timestamp=START_TIME + timedelta(minutes=attempt),
                ip=outlier_ip,
                username=f"user{attempt}",
                event_type=EventType.FAILED_PASSWORD,
            )
        )

    alerts = AnomalyDetector(window_minutes=10).detect(entries)

    assert any(alert.ip == outlier_ip for alert in alerts)


def test_read_new_lines_returns_only_appended_data(tmp_path):
    log_path = tmp_path / "growing.log"
    log_path.write_text("first line\nsecond line\n", encoding="utf-8")

    lines, position = read_new_lines(log_path, 0)
    assert lines == ["first line", "second line"]

    with log_path.open("a", encoding="utf-8") as log_file:
        log_file.write("third line\n")

    lines, position = read_new_lines(log_path, position)
    assert lines == ["third line"]

    with log_path.open("a", encoding="utf-8") as log_file:
        log_file.write("unfinished")

    lines, unchanged_position = read_new_lines(log_path, position)
    assert lines == []
    assert unchanged_position == position

    with log_path.open("a", encoding="utf-8") as log_file:
        log_file.write(" line\n")

    lines, position = read_new_lines(log_path, unchanged_position)
    assert lines == ["unfinished line"]
