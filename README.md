# ssh-honeypot

Paramiko SSH decoy server logging authentication attempts to JSON lines.

## Architecture

Runs an SSH server interface backed by an explicit session FSM (`CONNECTED -> HANDSHAKE -> AUTH_OPEN -> LIMIT_REACHED -> CLOSED`) that rejects all password attempts, denies all channel open requests with `OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED`, enforces per-connection attempt caps, monotonic timeouts, and concurrency semaphores, creates 0600 host keys and JSONL logs safely without permission race windows, and streams log analysis with sanitized terminal output for top usernames, passwords, IPs, and hourly volume.

## Usage & Verification

```bash
python honeypot.py --host 0.0.0.0 --port 2222 --key-path logs/host_rsa.key --log-path logs/attempts.jsonl --max-concurrent 50 --max-attempts 5 --timeout 20.0
python analyzer.py logs/attempts.jsonl
pytest -q tests/test_honeypot.py
```
