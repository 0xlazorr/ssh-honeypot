"""Paramiko-based SSH honeypot server with attempt and concurrency limits."""

import os
import socket
import threading
from pathlib import Path

import paramiko

from logger import AttemptLogger


class HoneypotServer(paramiko.ServerInterface):
    def __init__(
        self,
        client_ip: str,
        client_port: int,
        logger: AttemptLogger,
        transport: paramiko.Transport,
        max_attempts: int = 5,
    ) -> None:
        self.client_ip = client_ip
        self.client_port = client_port
        self.logger = logger
        self.transport = transport
        self.max_attempts = max_attempts
        self.attempts = 0
        self.limit_reached = threading.Event()

    def check_auth_password(self, username: str, password: str) -> int:
        if self.attempts >= self.max_attempts:
            self.limit_reached.set()
            return paramiko.AUTH_FAILED

        self.attempts += 1
        client_ver = self.transport.remote_version or ""
        self.logger.log(
            self.client_ip,
            self.client_port,
            username,
            password,
            client_ver,
        )
        if self.attempts >= self.max_attempts:
            self.limit_reached.set()
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username: str) -> str:
        return "password"


def ensure_host_key(key_path: str | Path) -> paramiko.RSAKey:
    """Load or generate an RSA host key with 0600 permissions; falls back to memory if read-only."""
    p = Path(key_path)
    if p.exists():
        return paramiko.RSAKey.from_private_key_file(str(p))

    key = paramiko.RSAKey.generate(2048)
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        key.write_private_key_file(str(p))
        os.chmod(p, 0o600)
    except OSError:
        # Read-only container root filesystem fallback
        pass
    return key


def handle_connection(
    conn: socket.socket,
    addr: tuple[str, int],
    host_key: paramiko.RSAKey,
    logger: AttemptLogger,
    sem: threading.Semaphore,
    timeout: float = 20.0,
    max_attempts: int = 5,
) -> None:
    transport: paramiko.Transport | None = None
    try:
        conn.settimeout(timeout)
        transport = paramiko.Transport(conn)
        transport.add_server_key(host_key)
        server = HoneypotServer(addr[0], addr[1], logger, transport=transport, max_attempts=max_attempts)
        transport.start_server(server=server)

        deadline = threading.Event()
        # Poll either transport completion or max_attempts reached within timeout
        step = 0.05
        elapsed = 0.0
        while transport.is_active() and elapsed < timeout and not server.limit_reached.is_set():
            deadline.wait(step)
            elapsed += step
    except Exception:
        pass
    finally:
        if transport is not None:
            try:
                transport.close()
            except Exception:
                pass
        try:
            conn.close()
        except OSError:
            pass
        sem.release()


def serve(
    host: str = "0.0.0.0",
    port: int = 2222,
    key_path: str = "logs/host_rsa.key",
    log_path: str = "logs/attempts.jsonl",
    max_concurrent: int = 50,
    max_attempts: int = 5,
) -> None:
    host_key = ensure_host_key(key_path)
    logger = AttemptLogger(log_path)
    sem = threading.Semaphore(max_concurrent)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((host, port))
    sock.listen(100)

    while True:
        conn, addr = sock.accept()
        if not sem.acquire(blocking=False):
            conn.close()
            continue
        t = threading.Thread(
            target=handle_connection,
            args=(conn, addr, host_key, logger, sem, 20.0, max_attempts),
            daemon=True,
        )
        t.start()
