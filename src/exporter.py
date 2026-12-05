"""Export alerts to a JSON file."""

import json
from pathlib import Path
from typing import List

from src.models import Alert


def export_alerts(alerts: List[Alert], output_path: Path) -> Path:
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    data = []
    for alert in alerts:
        data.append(
            {
                "severity": alert.severity.name,
                "rule": alert.rule,
                "source_ip": alert.ip,
                "country": alert.country,
                "event_count": alert.event_count,
                "start_time": alert.start_time.isoformat(),
                "end_time": alert.end_time.isoformat(),
                "description": alert.description,
            }
        )

    output_path.write_text(json.dumps(data, indent=2), encoding="utf-8")
    return output_path
