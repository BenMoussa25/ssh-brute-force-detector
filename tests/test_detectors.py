from datetime import datetime, timedelta

from src.detectors import (
    BruteForceDetector,
    CompromiseDetector,
    UserEnumerationDetector,
)
from src.models import EventType, LogEntry, Severity


START_TIME = datetime(2016, 12, 10, 8, 0, 0)
ATTACKER_IP = "10.0.0.5"


def make_entry(minutes, event_type, username="root", ip=ATTACKER_IP):
    return LogEntry(
        timestamp=START_TIME + timedelta(minutes=minutes),
        ip=ip,
        username=username,
        event_type=event_type,
    )


def failed(minutes, username="root", ip=ATTACKER_IP):
    return make_entry(minutes, EventType.FAILED_PASSWORD, username, ip)


def test_brute_force_detection_positive():
    entries = [failed(0), failed(2), failed(4)]
    detector = BruteForceDetector(threshold=3, window_minutes=10)

    alerts = detector.detect(entries)

    assert len(alerts) == 1
    assert alerts[0].severity is Severity.HIGH
    assert alerts[0].ip == ATTACKER_IP
    assert alerts[0].event_count == 3


def test_brute_force_detection_negative():
    entries = [failed(0), failed(2), failed(4), failed(6)]
    detector = BruteForceDetector(threshold=5, window_minutes=10)

    assert detector.detect(entries) == []


def test_brute_force_detection_threshold_boundary():
    entries = [failed(0), failed(1), failed(2), failed(3), failed(4)]
    detector = BruteForceDetector(threshold=5, window_minutes=10)

    alerts = detector.detect(entries)

    assert len(alerts) == 1
    assert alerts[0].event_count == 5


def test_brute_force_ignores_events_outside_window():
    entries = [failed(0), failed(20), failed(40)]
    detector = BruteForceDetector(threshold=2, window_minutes=10)

    assert detector.detect(entries) == []


def test_user_enumeration_detection():
    entries = [
        failed(0, "root"),
        failed(1, "admin"),
        failed(2, "test"),
        failed(3, "oracle"),
    ]
    detector = UserEnumerationDetector(min_users=4)

    alerts = detector.detect(entries)

    assert len(alerts) == 1
    assert alerts[0].severity is Severity.MEDIUM
    assert alerts[0].event_count == 4
    assert alerts[0].ip == ATTACKER_IP


def test_compromise_detection():
    entries = [
        failed(0),
        failed(1),
        failed(2),
        make_entry(3, EventType.ACCEPTED_PASSWORD, username="root"),
    ]
    detector = CompromiseDetector(threshold=3, window_minutes=10)

    alerts = detector.detect(entries)

    assert len(alerts) == 1
    assert alerts[0].severity is Severity.CRITICAL
    assert alerts[0].event_count == 3
    assert alerts[0].end_time == START_TIME + timedelta(minutes=3)


def test_compromise_ignores_old_failures():
    entries = [
        failed(0),
        failed(1),
        failed(2),
        make_entry(40, EventType.ACCEPTED_PASSWORD),
    ]
    detector = CompromiseDetector(threshold=3, window_minutes=10)

    assert detector.detect(entries) == []
