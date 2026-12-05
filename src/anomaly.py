"""Statistical anomaly detection with IsolationForest."""

from collections import defaultdict, deque
from datetime import datetime, timedelta
from typing import Iterable, List

try:
    from sklearn.ensemble import IsolationForest
except ImportError:
    IsolationForest = None

from src.detectors import Detector
from src.models import Alert, EventType, FAILURE_EVENTS, LogEntry, Severity


class AnomalyDetector(Detector):
    rule_name = "Statistical anomaly"

    def __init__(self, window_minutes: int = 10):
        self.window_minutes = window_minutes
        self.available = IsolationForest is not None

    def detect(self, entries: Iterable[LogEntry]) -> List[Alert]:
        if not self.available:
            return []

        stats = defaultdict(
            lambda: {
                "failures": 0,
                "usernames": set(),
                "successes": 0,
                "failure_times": [],
                "all_times": [],
            }
        )

        for entry in entries:
            if entry.event_type in FAILURE_EVENTS:
                item = stats[entry.ip]
                item["failures"] += 1
                item["failure_times"].append(entry.timestamp)
                item["all_times"].append(entry.timestamp)
                if entry.username is not None:
                    item["usernames"].add(entry.username)
            elif entry.event_type is EventType.ACCEPTED_PASSWORD:
                item = stats[entry.ip]
                item["successes"] += 1
                item["all_times"].append(entry.timestamp)

        if len(stats) < 5:
            return []

        ips = sorted(stats)
        features = []
        for ip in ips:
            item = stats[ip]
            features.append(
                [
                    item["failures"],
                    len(item["usernames"]),
                    self._max_failures_in_window(item["failure_times"]),
                    item["successes"],
                ]
            )

        model = IsolationForest(
            n_estimators=100,
            contamination="auto",
            random_state=42,
        )
        model.fit(features)
        predictions = model.predict(features)

        alerts = []
        for ip, values, prediction in zip(ips, features, predictions):
            if prediction != -1:
                continue

            item = stats[ip]
            if not item["all_times"]:
                continue

            alerts.append(
                Alert(
                    severity=Severity.MEDIUM,
                    rule=self.rule_name,
                    ip=ip,
                    event_count=len(item["all_times"]),
                    start_time=min(item["all_times"]),
                    end_time=max(item["all_times"]),
                    description=(
                        f"IsolationForest marked this IP as unusual: "
                        f"{values[0]} failures, {values[1]} usernames and "
                        f"at most {values[2]} failures within "
                        f"{self.window_minutes} minutes."
                    ),
                )
            )

        return alerts

    def _max_failures_in_window(self, timestamps: List[datetime]) -> int:
        window = deque()
        maximum = 0

        for timestamp in sorted(timestamps):
            window.append(timestamp)
            cutoff = timestamp - timedelta(minutes=self.window_minutes)

            while window and window[0] < cutoff:
                window.popleft()

            maximum = max(maximum, len(window))

        return maximum
