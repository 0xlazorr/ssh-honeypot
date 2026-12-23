"""Log analyzer and ASCII chart formatter for SSH honeypot JSON-lines logs."""

import json
import sys
from collections import Counter
from datetime import datetime
from pathlib import Path


def analyze_logs(log_path: str | Path) -> dict:
    users: Counter[str] = Counter()
    passwords: Counter[str] = Counter()
    ips: Counter[str] = Counter()
    hours: Counter[int] = Counter()

    for line in Path(log_path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
            users[rec["user"]] += 1
            passwords[rec["password"]] += 1
            ips[rec["ip"]] += 1
            dt = datetime.fromisoformat(rec["time"])
            hours[dt.hour] += 1
        except (json.JSONDecodeError, KeyError, ValueError):
            continue

    return {
        "top_users": users.most_common(20),
        "top_passwords": passwords.most_common(20),
        "top_ips": ips.most_common(20),
        "by_hour": {h: hours.get(h, 0) for h in range(24) if hours.get(h, 0) > 0},
    }


def format_report(report: dict) -> str:
    lines = ["Top Usernames:"]
    for u, c in report["top_users"]:
        lines.append(f"  {u}: {c}")
    lines.append("Top Passwords:")
    for p, c in report["top_passwords"]:
        lines.append(f"  {p}: {c}")
    lines.append("Attempts Per Hour:")
    max_cnt = max(report["by_hour"].values(), default=1)
    for hour, cnt in sorted(report["by_hour"].items()):
        bar = "#" * max(1, int(cnt * 30 / max_cnt))
        lines.append(f"  {hour:02d}:00 | {bar} ({cnt})")
    return "\n".join(lines)


if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "logs/attempts.jsonl"
    print(format_report(analyze_logs(target)))
