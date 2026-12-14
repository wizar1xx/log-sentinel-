from collections import defaultdict, deque
from typing import Iterable, List
import config
from models import LogEntry, SecurityIncident


class TrafficAnalyzer:
    def __init__(self) -> None:
        self.total_requests = 0
        self.status_stats = defaultdict(int)
        self._auth_failures = defaultdict(deque)
        self._request_times = defaultdict(deque)
        self._reported_ips = set()
        self.incidents: List[SecurityIncident] = []

    def process(self, entries: Iterable[LogEntry]) -> List[SecurityIncident]:
        for entry in entries:
            self.total_requests += 1
            self.status_stats[entry.status] += 1

            self._check_sensitive_paths(entry)
            self._check_bruteforce(entry)
            self._check_rate_limit(entry)

        return self.incidents

    def _check_sensitive_paths(self, entry: LogEntry) -> None:
        if any(entry.path.startswith(p) for p in config.SUSPICIOUS_PATHS):
            key = ("SCAN", entry.ip, entry.path)
            if key in self._reported_ips:
                return
            self._reported_ips.add(key)

            self.incidents.append(
                SecurityIncident(
                    incident_type="DIRECTORY_PROBING",
                    severity="MEDIUM",
                    source_ip=entry.ip,
                    description=f"Попытка доступа к закрытому эндпоинту: {entry.path}",
                    evidence=[f"[{entry.timestamp.isoformat()}] {entry.method} {entry.path} -> {entry.status}"],
                )
            )

    def _check_bruteforce(self, entry: LogEntry) -> None:
        if entry.status not in (401, 403):
            return

        window = self._auth_failures[entry.ip]
        window.append(entry)

        while window and (entry.timestamp - window[0].timestamp).total_seconds() > config.BRUTEFORCE_WINDOW_SEC:
            window.popleft()

        key = ("BRUTE", entry.ip)
        if len(window) >= config.BRUTEFORCE_THRESHOLD and key not in self._reported_ips:
            self._reported_ips.add(key)
            self.incidents.append(
                SecurityIncident(
                    incident_type="BRUTEFORCE_ATTEMPT",
                    severity="HIGH",
                    source_ip=entry.ip,
                    description=f"Зафиксировано {len(window)} ошибок авторизации за {config.BRUTEFORCE_WINDOW_SEC} сек.",
                    evidence=[f"[{e.timestamp.isoformat()}] {e.path} ({e.status})" for e in window],
                )
            )

    def _check_rate_limit(self, entry: LogEntry) -> None:
        window = self._request_times[entry.ip]
        window.append(entry.timestamp)

        while window and (entry.timestamp - window[0]).total_seconds() > 60:
            window.popleft()

        key = ("FLOOD", entry.ip)
        if len(window) >= config.DDOS_RPM_THRESHOLD and key not in self._reported_ips:
            self._reported_ips.add(key)
            self.incidents.append(
                SecurityIncident(
                    incident_type="HTTP_FLOOD",
                    severity="CRITICAL",
                    source_ip=entry.ip,
                    description=f"Аномальная частота запросов: {len(window)} req/min",
                    evidence=[f"Пиковая активность в {entry.timestamp.isoformat()}"],
                )
            )
