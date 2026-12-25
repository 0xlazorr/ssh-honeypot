"""Log analyzer and ASCII chart formatter for SSH honeypot JSON-lines logs."""

import argparse
from collections import Counter
from datetime import datetime
import json
from pathlib import Path
import re
import sys
import unicodedata

_ANSI_ESCAPE_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)


def sanitize_text(value: object) -> str:
    """Strip ANSI escape sequences and escape control/format characters for safe terminal output."""
    text = value if isinstance(value, str) else str(value)
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    out: list[str] = []
    for ch in cleaned:
        code = ord(ch)
        if ch == "\n":
            out.append("\\n")
        elif ch == "\r":
            out.append("\\r")
        elif ch == "\t":
            out.append("\\t")
        elif code < 0x20 or 0x7F <= code <= 0x9F:
            out.append(f"\\x{code:02x}")
        elif unicodedata.category(ch) in ("Cc", "Cf"):
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    return "".join(out)


def analyze_logs(log_path: str | Path) -> dict:
    users: Counter[str] = Counter()
    passwords: Counter[str] = Counter()
    ips: Counter[str] = Counter()
    hours: Counter[int] = Counter()

    with Path(log_path).open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
                if not isinstance(rec, dict):
                    continue
                user = rec["user"]
                password = rec["password"]
                ip = rec["ip"]
                ts = rec["time"]
                if not (
                    isinstance(user, str)
                    and isinstance(password, str)
                    and isinstance(ip, str)
                    and isinstance(ts, str)
                ):
                    continue
                dt = datetime.fromisoformat(ts)
                users[user] += 1
                passwords[password] += 1
                ips[ip] += 1
                hours[dt.hour] += 1
            except (json.JSONDecodeError, KeyError, ValueError, TypeError):
                continue

    return {
        "top_users": users.most_common(20),
        "top_passwords": passwords.most_common(20),
        "top_ips": ips.most_common(20),
        "by_hour": {h: hours.get(h, 0) for h in range(24) if hours.get(h, 0) > 0},
    }


def format_report(report: dict) -> str:
    lines = ["Top Usernames:"]
    for u, c in report.get("top_users", []):
        lines.append(f"  {sanitize_text(u)}: {c}")
    lines.append("Top Passwords:")
    for p, c in report.get("top_passwords", []):
        lines.append(f"  {sanitize_text(p)}: {c}")
    lines.append("Top IPs:")
    for ip, c in report.get("top_ips", []):
        lines.append(f"  {sanitize_text(ip)}: {c}")
    lines.append("Attempts Per Hour:")
    by_hour = report.get("by_hour", {})
    max_cnt = max(by_hour.values(), default=1)
    for hour, cnt in sorted(by_hour.items()):
        bar = "#" * max(1, int(cnt * 30 / max_cnt))
        lines.append(f"  {hour:02d}:00 | {bar} ({cnt})")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ssh-honeypot-analyzer",
        description="Summarize SSH honeypot JSONL attempt logs.",
    )
    parser.add_argument(
        "log_path",
        nargs="?",
        default="logs/attempts.jsonl",
        help="Path to JSONL attempts file (default: logs/attempts.jsonl)",
    )
    args = parser.parse_args(argv)
    try:
        report = analyze_logs(args.log_path)
    except FileNotFoundError:
        print(f"Error: log file not found: {sanitize_text(args.log_path)}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Error reading log file: {sanitize_text(exc)}", file=sys.stderr)
        return 1
    print(format_report(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
