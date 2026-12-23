# ssh-honeypot

Paramiko SSH decoy server logging authentication attempts to JSON lines.

## Architecture

Runs an SSH server interface that rejects all password attempts without ever opening a shell, enforces per-connection attempt caps, timeouts, and concurrency semaphores, writes 0600 JSONL logs, and summarizes top usernames, passwords, IPs, and hourly volume.

## Usage & Verification

```bash
python analyzer.py logs/attempts.jsonl
pytest -q tests/test_honeypot.py
```
