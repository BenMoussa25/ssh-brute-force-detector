import re
from datetime import datetime
from pathlib import Path
from typing import Iterator, Optional

from src.models import EventType, LogEntry


class LogParser:
    """Reads an SSH log file and turns recognised lines into LogEntry objects."""

    # The dataset does not contain a year. The logs were collected in 2016,
    # so 2016 is used for all parsed timestamps.
    DEFAULT_YEAR = 2016

    LINE_PATTERN = re.compile(
        r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
        r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
        r"(?P<host>\S+)\s+sshd\[(?P<pid>\d+)\]:\s*(?P<message>.*)$"
    )

    MESSAGE_PATTERNS = (
        (
            re.compile(
                r"^Failed password for invalid user\s+(?P<username>\S+) "
                r"from (?P<ip>\S+) port \d+ ssh2$"
            ),
            EventType.FAILED_PASSWORD_INVALID_USER,
        ),
        (
            re.compile(
                r"^Failed password for (?P<username>\S+) "
                r"from (?P<ip>\S+) port \d+ ssh2$"
            ),
            EventType.FAILED_PASSWORD,
        ),
        (
            re.compile(
                r"^Failed none for invalid user\s+(?P<username>\S+) "
                r"from (?P<ip>\S+) port \d+ ssh2$"
            ),
            EventType.FAILED_NONE,
        ),
        (
            re.compile(
                r"^Failed none for (?P<username>\S+) "
                r"from (?P<ip>\S+) port \d+ ssh2$"
            ),
            EventType.FAILED_NONE,
        ),
        (
            re.compile(
                r"^Accepted password for (?P<username>\S+) "
                r"from (?P<ip>\S+) port \d+ ssh2$"
            ),
            EventType.ACCEPTED_PASSWORD,
        ),
        (
            re.compile(r"^Invalid user\s+(?P<username>\S+) from (?P<ip>\S+)$"),
            EventType.INVALID_USER,
        ),
        (
            re.compile(
                r"^pam_unix\(sshd:auth\): authentication failure;.*?"
                r"rhost=(?P<ip>\S+)(?:\s+user=(?P<username>\S+))?"
            ),
            EventType.AUTHENTICATION_FAILURE,
        ),
        (
            re.compile(r"^Connection closed by (?P<ip>\S+)"),
            EventType.CONNECTION_CLOSED,
        ),
        (
            re.compile(
                r"^reverse mapping checking getaddrinfo for .*?\[(?P<ip>\S+)\] "
                r"failed - POSSIBLE BREAK-IN ATTEMPT!$"
            ),
            EventType.POSSIBLE_BREAK_IN,
        ),
    )

    def __init__(self, year: int = DEFAULT_YEAR):
        self.year = year
        self.total_lines = 0
        self.recognized_lines = 0
        self.ignored_lines = 0

    def parse_file(self, path: Path) -> Iterator[LogEntry]:
        self.total_lines = 0
        self.recognized_lines = 0
        self.ignored_lines = 0

        with Path(path).open("r", encoding="utf-8", errors="replace") as log_file:
            for line in log_file:
                self.total_lines += 1
                entry = self.parse_line(line)
                if entry is None:
                    self.ignored_lines += 1
                    continue

                self.recognized_lines += 1
                yield entry

    def parse_line(self, line: str) -> Optional[LogEntry]:
        match = self.LINE_PATTERN.match(line.strip())
        if match is None:
            return None

        try:
            timestamp = datetime.strptime(
                f"{self.year} {match.group('month')} {match.group('day')} "
                f"{match.group('time')}",
                "%Y %b %d %H:%M:%S",
            )
        except ValueError:
            return None

        message = match.group("message")
        for pattern, event_type in self.MESSAGE_PATTERNS:
            event_match = pattern.match(message)
            if event_match is None:
                continue

            username = event_match.groupdict().get("username")
            return LogEntry(
                timestamp=timestamp,
                ip=event_match.group("ip"),
                username=username,
                event_type=event_type,
            )

        return None
