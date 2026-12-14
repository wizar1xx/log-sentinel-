import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
import config

NORMAL_IPS = ["192.168.1.15", "10.0.0.42", "172.16.5.9", "85.140.2.110"]
ATTACKER_BRUTE = "45.133.1.99"
ATTACKER_FLOOD = "185.220.101.4"
NORMAL_PATHS = ["/", "/api/v1/items", "/about", "/static/app.js", "/profile"]
AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0",
]


def _format_log(ip: str, dt: datetime, method: str, path: str, status: int, ua: str) -> str:
    ts = dt.strftime("%d/%b/%Y:%H:%M:%S %z")
    size = random.randint(250, 15000)
    return f'{ip} - - [{ts}] "{method} {path} HTTP/1.1" {status} {size} "-" "{ua}"\n'


def generate_sample_logs(filepath: Path = config.LOG_FILE) -> None:
    filepath.parent.mkdir(parents=True, exist_ok=True)
    now = datetime.now(timezone.utc)
    lines = []

    # 1. Обычный фоновый трафик
    for i in range(120):
        t = now + timedelta(seconds=i * 2)
        lines.append(_format_log(
            random.choice(NORMAL_IPS), t, "GET", random.choice(NORMAL_PATHS), 200, random.choice(AGENTS)
        ))

    # 2. Имитация перебора паролей (Bruteforce)
    for i in range(8):
        t = now + timedelta(seconds=30 + i * 3)
        lines.append(_format_log(ATTACKER_BRUTE, t, "POST", "/api/v1/login", 401, "python-requests/2.31.0"))

    # 3. Поиск уязвимостей
    lines.append(_format_log("91.200.12.5", now + timedelta(seconds=55), "GET", "/.env", 404, "curl/8.1.2"))

    # 4. HTTP-флуд (DDoS)
    for i in range(55):
        t = now + timedelta(seconds=90 + (i * 0.5))
        lines.append(_format_log(ATTACKER_FLOOD, t, "GET", "/api/v1/items", 200, "Go-http-client/1.1"))

    # Сортируем по времени, как в реальном логе
    lines.sort(key=lambda x: x.split("[")[1].split("]")[0])

    with filepath.open("w", encoding="utf-8") as f:
        f.writelines(lines)
