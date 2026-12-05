"""Simple monitoring of a growing SSH log file."""

import time
from pathlib import Path
from typing import Callable, List, Tuple

from src.models import LogEntry
from src.parser import LogParser


def read_new_lines(path: Path, position: int) -> Tuple[List[str], int]:
    path = Path(path)
    if not path.is_file():
        return [], position

    try:
        if path.stat().st_size < position:
            position = 0
        with path.open("rb") as log_file:
            log_file.seek(position)
            data = log_file.read()
    except OSError:
        return [], position

    if not data:
        return [], position

    # Wait for the rest of a line that is still being written.
    if not data.endswith(b"\n"):
        last_newline = data.rfind(b"\n")
        if last_newline == -1:
            return [], position
        data = data[: last_newline + 1]

    lines = data.decode("utf-8", errors="replace").splitlines()
    return lines, position + len(data)


def follow_log(
    path: Path,
    parser: LogParser,
    callback: Callable[[List[str], List[LogEntry]], None],
    interval: int = 2,
) -> None:
    position = Path(path).stat().st_size

    while True:
        time.sleep(interval)
        lines, position = read_new_lines(path, position)
        if not lines:
            continue

        entries = []
        for line in lines:
            entry = parser.parse_line(line)
            if entry is not None:
                entries.append(entry)

        callback(lines, entries)
