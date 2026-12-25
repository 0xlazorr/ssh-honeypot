"""Tests for SSH honeypot."""

import json
import os
import socket
import stat
import sys
import threading
import time
from pathlib import Path
from unittest.mock import patch

import paramiko
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import analyzer
from analyzer import analyze_logs, format_report, sanitize_text
import honeypot
from honeypot import (
    HoneypotServer,
    SessionFSM,
    SessionState,
    build_arg_parser,
    ensure_host_key,
    handle_connection,
    serve,
)
from logger import AttemptLogger


def test_session_fsm_valid_and_invalid_transitions():
    fsm = SessionFSM()
    assert fsm.state == SessionState.CONNECTED
    fsm.transition(SessionState.HANDSHAKE)
    assert fsm.state == SessionState.HANDSHAKE
    fsm.transition(SessionState.AUTH_OPEN)
    assert fsm.state == SessionState.AUTH_OPEN
    fsm.transition(SessionState.LIMIT_REACHED)
    assert fsm.state == SessionState.LIMIT_REACHED
    fsm.transition(SessionState.CLOSED)
    assert fsm.state == SessionState.CLOSED

    # Terminal CLOSED rejects further transitions
    with pytest.raises(ValueError, match="Illegal session transition"):
        fsm.transition(SessionState.CONNECTED)
    # close() is idempotent
    assert fsm.close() == SessionState.CLOSED

    # Skipping HANDSHAKE is illegal
    fsm2 = SessionFSM()
    with pytest.raises(ValueError, match="Illegal session transition"):
        fsm2.transition(SessionState.AUTH_OPEN)
    with pytest.raises(ValueError, match="Cannot open auth before handshake"):
        fsm2.mark_auth_open()
    # Early close from CONNECTED is valid
    fsm2.transition(SessionState.CLOSED)
    assert fsm2.state == SessionState.CLOSED


def test_channel_request_explicitly_denied(tmp_path: Path):
    logger = AttemptLogger(tmp_path / "chan.jsonl")

    class _DummyTransport:
        remote_version = "SSH-2.0-Test"

    server = HoneypotServer("192.0.2.1", 12345, logger, _DummyTransport())  # type: ignore[arg-type]
    assert server.check_channel_request("session", 0) == paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
    assert (
        server.check_channel_request("direct-tcpip", 1)
        == paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED
    )
    assert server.get_allowed_auths("root") == "password"


def test_ensure_host_key_0600_no_toctou_and_remediation(tmp_path: Path):
    key_file = tmp_path / "host_rsa.key"
    open_calls: list[tuple[str, int, int]] = []
    real_os_open = os.open

    def _spy_open(path, flags, mode=0o777, *args, **kwargs):
        if str(path) == str(key_file):
            open_calls.append((str(path), flags, mode))
        return real_os_open(path, flags, mode, *args, **kwargs)

    with patch("honeypot.os.open", side_effect=_spy_open):
        key1 = ensure_host_key(key_file)

    assert len(open_calls) == 1
    _, flags, mode = open_calls[0]
    assert (flags & os.O_CREAT) != 0 and (flags & os.O_EXCL) != 0
    assert mode == 0o600
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600

    # Even if an existing key file has loose permissions, ensure_host_key enforces 0o600
    os.chmod(key_file, 0o644)
    key2 = ensure_host_key(key_file)
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600
    assert key2.get_fingerprint() == key1.get_fingerprint()


def test_logger_permissions_and_analyzer_top_ips_escaping_and_malformed(tmp_path: Path, capsys):
    log_file = tmp_path / "attempts.jsonl"
    logger = AttemptLogger(log_file)
    assert stat.S_IMODE(log_file.stat().st_mode) == 0o600

    logger.log("1.2.3.4", 12345, "\x1b[31mroot\x1b[0m", "pass\r\nFAKE: 999", "SSH-2.0-Test")
    logger.log("1.2.3.4", 12346, "admin\x07\x00", "\x1b]0;title\x07secret", "SSH-2.0-Test")
    logger.log("5.6.7.8", 22222, "root", "password", "SSH-2.0-Test")

    # Append malformed JSONL records: invalid JSON, non-dict, missing keys, bad types, bad timestamp
    with log_file.open("a", encoding="utf-8") as fh:
        fh.write("not valid json\n")
        fh.write("[1, 2, 3]\n")
        fh.write(json.dumps({"user": "missing_fields"}) + "\n")
        fh.write(
            json.dumps({"user": ["list"], "password": "p", "ip": "1.1.1.1", "time": "2026-01-01T00:00:00+00:00"})
            + "\n"
        )
        fh.write(
            json.dumps({"user": "u", "password": "p", "ip": "1.1.1.1", "time": "not-a-timestamp"})
            + "\n"
        )

    report = analyze_logs(log_file)
    assert report["top_ips"][0] == ("1.2.3.4", 2)
    assert len(report["top_passwords"]) == 3

    text = format_report(report)
    assert "Top Usernames:" in text
    assert "Top Passwords:" in text
    assert "Top IPs:" in text
    assert "1.2.3.4: 2" in text
    assert "Attempts Per Hour:" in text
    # ANSI escapes stripped and raw control chars escaped
    assert "\x1b" not in text
    assert "\x07" not in text
    assert "\x00" not in text
    assert "\r" not in text
    assert "pass\\r\\nFAKE: 999" in text
    assert "admin\\x07\\x00" in text
    assert sanitize_text("abc\u202edef") == "abc\\u202edef"

    # Missing file handling: analyze_logs raises FileNotFoundError, CLI exits cleanly with code 1
    missing = tmp_path / "does_not_exist.jsonl"
    with pytest.raises(FileNotFoundError):
        analyze_logs(missing)
    rc = analyzer.main([str(missing)])
    assert rc == 1
    captured = capsys.readouterr()
    assert "not found" in captured.err.lower()


def test_honeypot_captures_client_version_and_enforces_max_attempts(tmp_path: Path):
    key_file = tmp_path / "host.key"
    key = ensure_host_key(key_file)
    assert stat.S_IMODE(key_file.stat().st_mode) == 0o600

    log_file = tmp_path / "ssh.jsonl"
    logger = AttemptLogger(log_file)
    sem = threading.Semaphore(5)
    fsm = SessionFSM()

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def _accept():
        conn, addr = srv.accept()
        sem.acquire()
        handle_connection(conn, addr, key, logger, sem, timeout=5.0, max_attempts=2, fsm=fsm)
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

    assert fsm.state == SessionState.CLOSED
    lines = log_file.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert "SSH-2.0-" in lines[0]


def test_serve_enforces_concurrency_limit_and_cleans_up_on_thread_failure(tmp_path: Path):
    key_file = tmp_path / "srv.key"
    log_file = tmp_path / "srv.jsonl"
    stop_event = threading.Event()
    ready_event = threading.Event()
    bound: list[tuple[str, int]] = []

    def _on_ready(addr: tuple[str, int]) -> None:
        bound.append(addr)
        ready_event.set()

    srv_thread = threading.Thread(
        target=serve,
        kwargs={
            "host": "127.0.0.1",
            "port": 0,
            "key_path": str(key_file),
            "log_path": str(log_file),
            "max_concurrent": 1,
            "max_attempts": 2,
            "timeout": 2.0,
            "stop_event": stop_event,
            "on_ready": _on_ready,
        },
        daemon=True,
    )
    srv_thread.start()
    assert ready_event.wait(timeout=5.0)
    port = bound[0][1]

    # Hold the sole concurrency slot with an open TCP connection
    s1 = socket.create_connection(("127.0.0.1", port), timeout=2.0)
    try:
        # Read SSH banner from server so we know slot 1 is actively acquired
        s1.settimeout(2.0)
        banner = s1.recv(128)
        assert banner.startswith(b"SSH-2.0-")

        # Second concurrent connection must be closed immediately by server due to max_concurrent=1
        s2 = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        try:
            s2.settimeout(1.0)
            data = s2.recv(128)
            assert data == b""
        except ConnectionResetError:
            pass
        finally:
            s2.close()
    finally:
        s1.close()
        stop_event.set()
        srv_thread.join(timeout=3.0)
        assert not srv_thread.is_alive()

    # Thread start failure must release semaphore and close accepted socket cleanly
    stop_event2 = threading.Event()
    ready_event2 = threading.Event()
    bound2: list[tuple[str, int]] = []
    attempts = {"n": 0}

    real_start = honeypot._start_connection_thread

    def _flaky_start(target, args):
        attempts["n"] += 1
        if attempts["n"] == 1:
            raise RuntimeError("simulated thread exhaustion")
        # Second connection succeeds only if first released the semaphore!
        return real_start(target, args)

    with patch.object(honeypot, "_start_connection_thread", side_effect=_flaky_start):
        srv_thread2 = threading.Thread(
            target=serve,
            kwargs={
                "host": "127.0.0.1",
                "port": 0,
                "key_path": str(key_file),
                "log_path": str(log_file),
                "max_concurrent": 1,
                "timeout": 1.0,
                "stop_event": stop_event2,
                "on_ready": lambda a: (bound2.append(a), ready_event2.set()),
            },
            daemon=True,
        )
        srv_thread2.start()
        assert ready_event2.wait(timeout=3.0)
        p2 = bound2[0][1]
        try:
            # First connection triggers RuntimeError on thread.start() -> closed, semaphore released
            c1 = socket.create_connection(("127.0.0.1", p2), timeout=2.0)
            try:
                c1.settimeout(1.0)
                assert c1.recv(64) == b""
            except ConnectionResetError:
                pass
            finally:
                c1.close()

            # Second connection acquires the released semaphore and receives SSH banner
            time.sleep(0.05)
            c2 = socket.create_connection(("127.0.0.1", p2), timeout=2.0)
            try:
                c2.settimeout(2.0)
                assert c2.recv(128).startswith(b"SSH-2.0-")
            finally:
                c2.close()
        finally:
            stop_event2.set()
            srv_thread2.join(timeout=3.0)

    args = build_arg_parser().parse_args(
        ["--host", "127.0.0.1", "--port", "2223", "--timeout", "10.5", "--max-concurrent", "10"]
    )
    assert (args.host, args.port, args.timeout, args.max_concurrent) == ("127.0.0.1", 2223, 10.5, 10)


def test_analyzer_cli_success_and_serve_arg_validation(tmp_path: Path, capsys):
    log_file = tmp_path / "ok.jsonl"
    logger = AttemptLogger(log_file)
    logger.log("198.51.100.7", 40000, "admin", "secret", "SSH-2.0-OpenSSH_9.0")

    rc = analyzer.main([str(log_file)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Top IPs:" in out
    assert "198.51.100.7: 1" in out

    with pytest.raises(ValueError, match="max_concurrent"):
        serve(max_concurrent=0)
    with pytest.raises(ValueError, match="max_attempts"):
        serve(max_attempts=0)
    with pytest.raises(ValueError, match="timeout"):
        serve(timeout=0)

