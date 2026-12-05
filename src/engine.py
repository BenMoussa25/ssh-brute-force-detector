from typing import Iterable, List

from src.detectors import Detector
from src.models import Alert, LogEntry, Severity


SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}


class DetectionEngine:
    def __init__(self, detectors: List[Detector]):
        self.detectors = detectors

    def run(self, entries: Iterable[LogEntry]) -> List[Alert]:
        entries = list(entries)
        alerts = []

        for detector in self.detectors:
            alerts.extend(detector.detect(entries))

        alerts.sort(key=lambda alert: (SEVERITY_ORDER[alert.severity], alert.start_time))
        return alerts
