from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
LOG_FILE = DATA_DIR / "access.log"
REPORT_FILE = DATA_DIR / "security_report.json"

# Пороги для детектора аномалий
BRUTEFORCE_THRESHOLD = 5        # Попыток 401/403 с одного IP
BRUTEFORCE_WINDOW_SEC = 60      # Временное окно в секундах
DDOS_RPM_THRESHOLD = 40         # Запросов в минуту с одного IP
SUSPICIOUS_PATHS = (
    "/admin", "/wp-login.php", "/.env", "/config.php", "/phpmyadmin", "/.git"
)
