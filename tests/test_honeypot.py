"""Tests for SSH honeypot."""

import socket
import stat
import sys
import threading
from pathlib import Path

import paramiko
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from analyzer import analyze_logs, format_report
from honeypot import ensure_host_key, handle_connection
from logger import AttemptLogger


def test_logger_permissions_and_analyzer(tmp_path: Path):
    log_file = tmp_path / "attempts.jsonl"
    logger = AttemptLogger(log_file)
    assert stat.S_IMODE(log_file.stat().st_mode) == 0o600

    logger.log("1.2.3.4", 12345, "root", "123456", "SSH-2.0-Test")
    logger.log("1.2.3.4", 12346, "admin", "admin", "SSH-2.0-Test")
    logger.log("5.6.7.8", 22222, "root", "password", "SSH-2.0-Test")

    report = analyze_logs(log_file)
    assert report["top_users"][0] == ("root", 2)
    assert report["top_ips"][0] == ("1.2.3.4", 2)
    assert len(report["top_passwords"]) == 3
    text = format_report(report)
    assert "Attempts Per Hour:" in text


def test_honeypot_captures_client_version_and_enforces_max_attempts(tmp_path: Path):
    key_file = tmp_path / "host.key"
    key = ensure_host_key(key_file)
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600

    log_file = tmp_path / "ssh.jsonl"
    logger = AttemptLogger(log_file)
    sem = threading.Semaphore(5)

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def _accept():
        conn, addr = srv.accept()
        sem.acquire()
        handle_connection(conn, addr, key, logger, sem, timeout=5.0, max_attempts=2)
        srv.close()

    t = threading.Thread(target=_accept, daemon=True)
    t.start()

    sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    client_transport = paramiko.Transport(sock)
    try:
        client_transport.start_client(timeout=5.0)
        with pytest.raises(paramiko.AuthenticationException):
            client_transport.auth_password("root", "try1")
        with pytest.raises((paramiko.AuthenticationException, paramiko.SSHException, EOFError)):
            client_transport.auth_password("root", "try2")
        # Third attempt on the same connection must fail because max_attempts=2 closed transport
        with pytest.raises((paramiko.SSHException, EOFError)):
            client_transport.auth_password("root", "try3")
    finally:
        client_transport.close()
    t.join(timeout=5.0)

    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert "SSH-2.0-" in lines[0]
