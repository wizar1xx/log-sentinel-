import argparse
import json
import time
from analyzer import TrafficAnalyzer
import config
from generator import generate_sample_logs
from parser import stream_logs


def build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="LogSentinel — анализатор веб-логов и детектор аномалий")
    parser.add_argument("--generate", action="store_true", help="Сгенерировать тестовый access.log перед анализом")
    parser.add_argument("--file", type=str, default=str(config.LOG_FILE), help="Путь к файлу логов")
    return parser


def main() -> None:
    args = build_cli().parse_args()

    if args.generate:
        print("[*] Генерация тестового набора логов...")
        generate_sample_logs()

    start_time = time.perf_counter()
    analyzer = TrafficAnalyzer()

    try:
        entries = stream_logs(config.Path(args.file))
        incidents = analyzer.process(entries)
    except FileNotFoundError as e:
        print(f"[!] Ошибка: {e}")
        print("[i] Подсказка: запустите скрипт с флагом --generate для создания тестовых данных.")
        return

    elapsed = time.perf_counter() - start_time

    report = {
        "summary": {
            "total_requests_analyzed": analyzer.total_requests,
            "processing_time_sec": round(elapsed, 4),
            "incidents_found": len(incidents),
            "http_statuses": dict(analyzer.status_stats),
        },
        "incidents": [inc.to_dict() for inc in incidents],
    }

    config.REPORT_FILE.parent.mkdir(parents=True, exist_ok=True)
    with config.REPORT_FILE.open("w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print(f"\n[+] Анализ завершен за {elapsed:.4f} сек. Обработано строк: {analyzer.total_requests}")
    print(f"[+] Обнаружено инцидентов: {len(incidents)}")
    for inc in incidents:
        print(f"    - [{inc.severity}] {inc.incident_type} | IP: {inc.source_ip} -> {inc.description}")
    print(f"\n[*] Подробный отчет сохранен в: {config.REPORT_FILE}")


if __name__ == "__main__":
    main()
