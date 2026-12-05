from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Optional


class EventType(Enum):
    FAILED_PASSWORD = "Failed password for existing user"
    FAILED_PASSWORD_INVALID_USER = "Failed password for invalid user"
    FAILED_NONE = "Failed authentication using the none method"
    ACCEPTED_PASSWORD = "Successful password authentication"
    INVALID_USER = "Invalid user attempt"
    AUTHENTICATION_FAILURE = "PAM authentication failure"
    CONNECTION_CLOSED = "Connection closed"
    POSSIBLE_BREAK_IN = "Possible break-in attempt"


class Severity(Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


@dataclass(frozen=True)
class LogEntry:
    timestamp: datetime
    ip: str
    username: Optional[str]
    event_type: EventType


@dataclass
class Alert:
    severity: Severity
    rule: str
    ip: str
    event_count: int
    start_time: datetime
    end_time: datetime
    description: str
    country: Optional[str] = None


# These events represent a real failed authentication attempt.
FAILURE_EVENTS = (
    EventType.FAILED_PASSWORD,
    EventType.FAILED_PASSWORD_INVALID_USER,
    EventType.FAILED_NONE,
)
