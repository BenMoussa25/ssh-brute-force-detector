from abc import ABC, abstractmethod
from collections import defaultdict, deque
from datetime import timedelta
from typing import Iterable, List

from src.models import Alert, EventType, FAILURE_EVENTS, LogEntry, Severity


class Detector(ABC):
    """Base class for all detection rules."""

    rule_name = "Detector"

    @abstractmethod
    def detect(self, entries: Iterable[LogEntry]) -> List[Alert]:
        pass


class BruteForceDetector(Detector):
    rule_name = "Brute-force attack"

    def __init__(self, threshold: int, window_minutes: int):
        self.threshold = threshold
        self.window_minutes = window_minutes

    def detect(self, entries: Iterable[LogEntry]) -> List[Alert]:
        failure_times = defaultdict(list)
        windows = defaultdict(deque)
        suspicious_ips = set()

        for entry in sorted(entries, key=lambda item: item.timestamp):
            if entry.event_type not in FAILURE_EVENTS:
                continue

            failure_times[entry.ip].append(entry.timestamp)
            window = windows[entry.ip]
            window.append(entry)

            cutoff = entry.timestamp - timedelta(minutes=self.window_minutes)
            while window and window[0].timestamp < cutoff:
                window.popleft()

            if len(window) >= self.threshold:
                suspicious_ips.add(entry.ip)

        alerts = []
        for ip in sorted(suspicious_ips):
            times = failure_times[ip]
            alerts.append(
                Alert(
                    severity=Severity.HIGH,
                    rule=self.rule_name,
                    ip=ip,
                    event_count=len(times),
                    start_time=times[0],
                    end_time=times[-1],
                    description=(
                        f"{len(times)} failed attempts from this IP; the "
                        f"threshold of {self.threshold} was reached within "
                        f"{self.window_minutes} minutes."
                    ),
                )
            )

        return alerts


class UserEnumerationDetector(Detector):
    rule_name = "User enumeration"

    def __init__(self, min_users: int):
        self.min_users = min_users

    def detect(self, entries: Iterable[LogEntry]) -> List[Alert]:
        usernames_by_ip = defaultdict(set)
        times_by_ip = defaultdict(list)

        for entry in entries:
            if entry.event_type not in FAILURE_EVENTS:
                continue
            if entry.username is None:
                continue

            usernames_by_ip[entry.ip].add(entry.username)
            times_by_ip[entry.ip].append(entry.timestamp)

        alerts = []
        for ip, usernames in usernames_by_ip.items():
            if len(usernames) < self.min_users:
                continue

            alerts.append(
                Alert(
                    severity=Severity.MEDIUM,
                    rule=self.rule_name,
                    ip=ip,
                    event_count=len(usernames),
                    start_time=min(times_by_ip[ip]),
                    end_time=max(times_by_ip[ip]),
                    description=(
                        f"{len(usernames)} different usernames were tried "
                        f"in {len(times_by_ip[ip])} failed attempts."
                    ),
                )
            )

        return alerts


class CompromiseDetector(Detector):
    rule_name = "Possible account compromise"

    def __init__(self, threshold: int, window_minutes: int):
        self.threshold = threshold
        self.window_minutes = window_minutes

    def detect(self, entries: Iterable[LogEntry]) -> List[Alert]:
        alerts = []
        failures_by_ip = defaultdict(deque)
        alerted_ips = set()

        for entry in sorted(entries, key=lambda item: item.timestamp):
            if entry.event_type in FAILURE_EVENTS:
                window = failures_by_ip[entry.ip]
                window.append(entry)

                cutoff = entry.timestamp - timedelta(minutes=self.window_minutes)
                while window and window[0].timestamp < cutoff:
                    window.popleft()

            elif entry.event_type is EventType.ACCEPTED_PASSWORD:
                window = failures_by_ip[entry.ip]
                cutoff = entry.timestamp - timedelta(minutes=self.window_minutes)
                while window and window[0].timestamp < cutoff:
                    window.popleft()

                if len(window) >= self.threshold and entry.ip not in alerted_ips:
                    alerted_ips.add(entry.ip)
                    alerts.append(
                        Alert(
                            severity=Severity.CRITICAL,
                            rule=self.rule_name,
                            ip=entry.ip,
                            event_count=len(window),
                            start_time=window[0].timestamp,
                            end_time=entry.timestamp,
                            description=(
                                f"Successful login for '{entry.username}' after "
                                f"{len(window)} failed attempts within "
                                f"{self.window_minutes} minutes."
                            ),
                        )
                    )

        return alerts
