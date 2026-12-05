from pathlib import Path
from typing import Iterable, List

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import pandas as pd

from src.models import EventType, FAILURE_EVENTS, LogEntry


ATTEMPT_EVENTS = tuple(FAILURE_EVENTS) + (EventType.ACCEPTED_PASSWORD,)


class LogAnalyzer:
    def __init__(self, entries: Iterable[LogEntry]):
        rows = [
            {
                "timestamp": entry.timestamp,
                "ip": entry.ip,
                "username": entry.username,
                "event_type": entry.event_type.value,
            }
            for entry in entries
        ]
        self.data = pd.DataFrame(rows, columns=["timestamp", "ip", "username", "event_type"])

        failure_values = [event_type.value for event_type in FAILURE_EVENTS]
        self.failures = self.data[self.data["event_type"].isin(failure_values)]

    def summary(self) -> dict:
        attempt_values = [event_type.value for event_type in ATTEMPT_EVENTS]
        attempts = self.data[self.data["event_type"].isin(attempt_values)]
        accepted = self.data[
            self.data["event_type"] == EventType.ACCEPTED_PASSWORD.value
        ]

        return {
            "authentication_attempts": len(attempts),
            "failed_attempts": len(self.failures),
            "successful_logins": len(accepted),
            "unique_failure_ips": int(self.failures["ip"].nunique()),
            "invalid_user_percentage": self.invalid_user_percentage(),
        }

    def top_ips(self, limit: int = 10) -> pd.DataFrame:
        if self.failures.empty:
            return pd.DataFrame(columns=["ip", "failed_attempts"])

        result = self.failures["ip"].value_counts().head(limit).reset_index()
        result.columns = ["ip", "failed_attempts"]
        return result

    def hourly_distribution(self) -> pd.DataFrame:
        attempt_values = [event_type.value for event_type in ATTEMPT_EVENTS]
        attempts = self.data[self.data["event_type"].isin(attempt_values)]

        if attempts.empty:
            counts = pd.Series(0, index=range(24))
        else:
            counts = attempts["timestamp"].dt.hour.value_counts().reindex(
                range(24), fill_value=0
            )

        result = counts.reset_index()
        result.columns = ["hour", "attempts"]
        return result

    def top_usernames(self, limit: int = 10) -> pd.DataFrame:
        known_users = self.failures.dropna(subset=["username"])
        if known_users.empty:
            return pd.DataFrame(columns=["username", "failed_attempts"])

        result = known_users["username"].value_counts().head(limit).reset_index()
        result.columns = ["username", "failed_attempts"]
        return result

    def invalid_user_percentage(self) -> float:
        total = len(self.failures)
        if total == 0:
            return 0.0

        invalid = self.failures[
            self.failures["event_type"]
            == EventType.FAILED_PASSWORD_INVALID_USER.value
        ]
        return round(len(invalid) / total * 100, 1)

    def generate_graphs(self, output_dir: Path) -> List[Path]:
        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)
        graph_paths = []

        top_ips = self.top_ips()
        figure, axis = plt.subplots(figsize=(10, 5))
        if not top_ips.empty:
            axis.bar(
                top_ips["ip"],
                top_ips["failed_attempts"],
                color="#b23a48",
            )
            axis.tick_params(axis="x", rotation=45, labelsize=8)
        axis.set_title("Top 10 Source IP Addresses by Failed SSH Attempts")
        axis.set_xlabel("Source IP address")
        axis.set_ylabel("Number of failed attempts")
        axis.grid(axis="y", alpha=0.3)
        figure.tight_layout()
        path = output_dir / "top_ips.png"
        figure.savefig(path, dpi=150)
        plt.close(figure)
        graph_paths.append(path)

        hourly = self.hourly_distribution()
        figure, axis = plt.subplots(figsize=(10, 5))
        axis.bar(hourly["hour"], hourly["attempts"], color="#3b6ea5")
        axis.set_title("SSH Authentication Attempts by Hour of Day")
        axis.set_xlabel("Hour of day (0-23)")
        axis.set_ylabel("Number of authentication attempts")
        axis.set_xticks(range(24))
        axis.grid(axis="y", alpha=0.3)
        figure.tight_layout()
        path = output_dir / "attempts_by_hour.png"
        figure.savefig(path, dpi=150)
        plt.close(figure)
        graph_paths.append(path)

        usernames = self.top_usernames()
        figure, axis = plt.subplots(figsize=(10, 5))
        if not usernames.empty:
            axis.barh(
                usernames["username"][::-1],
                usernames["failed_attempts"][::-1],
                color="#c47f2c",
            )
        axis.set_title("Most Frequently Targeted Usernames")
        axis.set_xlabel("Number of failed attempts")
        axis.set_ylabel("Username")
        axis.grid(axis="x", alpha=0.3)
        figure.tight_layout()
        path = output_dir / "top_usernames.png"
        figure.savefig(path, dpi=150)
        plt.close(figure)
        graph_paths.append(path)

        return graph_paths
