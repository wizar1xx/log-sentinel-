import re
from datetime import datetime
from pathlib import Path
from typing import Iterator, Optional
from models import LogEntry

# Стандартный формат Nginx/Apache Combined Log
LOG_PATTERN = re.compile(
    r'(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s-\s-\s'
    r'\[(?P<time>[^\]]+)\]\s'
    r'"(?P<method>[A-Z]+)\s(?P<path>\S+)\sHTTP/[\d.]+"\s'
    r'(?P<status>\d{3})\s(?P<bytes>\d+)\s'
    r'"[^"]*"\s"(?P<ua>[^"]*)"'
)

TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


def parse_line(line: str) -> Optional[LogEntry]:
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None

    data = match.groupdict()
    try:
        dt = datetime.strptime(data["time"], TIME_FORMAT)
        return LogEntry(
            ip=data["ip"],
            timestamp=dt,
            method=data["method"],
            path=data["path"],
            status=int(data["status"]),
            bytes_sent=int(data["bytes"]),
            user_agent=data["ua"],
        )
    except ValueError:
        return None


def stream_logs(filepath: Path) -> Iterator[LogEntry]:
    if not filepath.exists():
        raise FileNotFoundError(f"Файл логов не найден: {filepath}")

    with filepath.open("r", encoding="utf-8", errors="replace") as f:
        for line in f:
            entry = parse_line(line)
            if entry:
                yield entry
