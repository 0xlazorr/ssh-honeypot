"""Paramiko-based SSH honeypot server with explicit session FSM, attempt and concurrency limits."""

import argparse
from collections.abc import Callable
from enum import Enum
import os
import socket
import threading
import time
from pathlib import Path

import paramiko

from logger import AttemptLogger


class SessionState(Enum):
    CONNECTED = "connected"
    HANDSHAKE = "handshake"
    AUTH_OPEN = "auth_open"
    LIMIT_REACHED = "limit_reached"
    CLOSED = "closed"


_SESSION_TRANSITIONS: dict[SessionState, frozenset[SessionState]] = {
    SessionState.CONNECTED: frozenset({SessionState.HANDSHAKE, SessionState.CLOSED}),
    SessionState.HANDSHAKE: frozenset({SessionState.AUTH_OPEN, SessionState.CLOSED}),
    SessionState.AUTH_OPEN: frozenset({SessionState.LIMIT_REACHED, SessionState.CLOSED}),
    SessionState.LIMIT_REACHED: frozenset({SessionState.CLOSED}),
    SessionState.CLOSED: frozenset(),
}


class SessionFSM:
    """Thread-safe explicit finite state machine for an SSH honeypot session."""

    def __init__(self) -> None:
        self._state = SessionState.CONNECTED
        self._lock = threading.Lock()

    @property
    def state(self) -> SessionState:
        with self._lock:
            return self._state

    def transition(self, next_state: SessionState) -> SessionState:
        with self._lock:
            if next_state not in _SESSION_TRANSITIONS[self._state]:
                raise ValueError(
                    f"Illegal session transition: {self._state.value} -> {next_state.value}"
                )
            self._state = next_state
            return self._state

    def mark_auth_open(self) -> SessionState:
        """Move HANDSHAKE -> AUTH_OPEN once; no-op if already in AUTH_OPEN/LIMIT_REACHED/CLOSED."""
        with self._lock:
            if self._state == SessionState.HANDSHAKE:
                self._state = SessionState.AUTH_OPEN
            elif self._state == SessionState.CONNECTED:
                raise ValueError("Cannot open auth before handshake")
            return self._state

    def close(self) -> SessionState:
        """Transition any open state to CLOSED idempotently."""
        with self._lock:
            if self._state != SessionState.CLOSED:
                self._state = SessionState.CLOSED
            return self._state


class HoneypotServer(paramiko.ServerInterface):
    def __init__(
        self,
        client_ip: str,
        client_port: int,
        logger: AttemptLogger,
        transport: paramiko.Transport,
        max_attempts: int = 5,
        fsm: SessionFSM | None = None,
    ) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts must be >= 1")
        self.client_ip = client_ip
        self.client_port = client_port
        self.logger = logger
        self.transport = transport
        self.max_attempts = max_attempts
        self.fsm = fsm if fsm is not None else SessionFSM()
        self.attempts = 0
        self.limit_reached = threading.Event()
        self._auth_lock = threading.Lock()

    def check_channel_request(self, kind: str, chanid: int) -> int:
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username: str, password: str) -> int:
        with self._auth_lock:
            state = self.fsm.state
            if state == SessionState.HANDSHAKE:
                state = self.fsm.mark_auth_open()
            if (
                state in (SessionState.LIMIT_REACHED, SessionState.CLOSED)
                or self.attempts >= self.max_attempts
            ):
                self.limit_reached.set()
                return paramiko.AUTH_FAILED
            if state != SessionState.AUTH_OPEN:
                return paramiko.AUTH_FAILED

            self.attempts += 1
            reached = self.attempts >= self.max_attempts
            if reached:
                self.fsm.transition(SessionState.LIMIT_REACHED)
            client_ver = self.transport.remote_version or ""

        self.logger.log(
            self.client_ip,
            self.client_port,
            username,
            password,
            client_ver,
        )
        if reached:
            self.limit_reached.set()
        return paramiko.AUTH_FAILED

    def get_allowed_auths(self, username: str) -> str:
        return "password"


def ensure_host_key(key_path: str | Path) -> paramiko.RSAKey:
    """Load or generate an RSA host key with 0600 permissions; falls back to memory if read-only."""
    p = Path(key_path)
    if p.exists():
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
        return paramiko.RSAKey.from_private_key_file(str(p))

    key = paramiko.RSAKey.generate(2048)
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        fd_owned = True
        try:
            os.fchmod(fd, 0o600)
            fd_owned = False
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                key.write_private_key(f)
                f.flush()
                os.fsync(f.fileno())
        except Exception:
            if fd_owned:
                os.close(fd)
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
            raise
    except FileExistsError:
        try:
            os.chmod(p, 0o600)
        except OSError:
            pass
        return paramiko.RSAKey.from_private_key_file(str(p))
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
    fsm: SessionFSM | None = None,
) -> None:
    session_fsm = fsm if fsm is not None else SessionFSM()
    transport: paramiko.Transport | None = None
    try:
        conn.settimeout(timeout)
        transport = paramiko.Transport(conn)
        transport.add_server_key(host_key)
        server = HoneypotServer(
            addr[0],
            addr[1],
            logger,
            transport=transport,
            max_attempts=max_attempts,
            fsm=session_fsm,
        )
        session_fsm.transition(SessionState.HANDSHAKE)
        transport.start_server(server=server)
        session_fsm.mark_auth_open()

        end_time = time.monotonic() + timeout
        while transport.is_active():
            remaining = end_time - time.monotonic()
            if remaining <= 0:
                break
            if server.limit_reached.wait(timeout=min(0.1, remaining)):
                break
    except Exception:
        pass
    finally:
        session_fsm.close()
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


def _start_connection_thread(
    target: Callable[..., None],
    args: tuple[object, ...],
) -> threading.Thread:
    t = threading.Thread(target=target, args=args, daemon=True)
    t.start()
    return t


def serve(
    host: str = "0.0.0.0",
    port: int = 2222,
    key_path: str = "logs/host_rsa.key",
    log_path: str = "logs/attempts.jsonl",
    max_concurrent: int = 50,
    max_attempts: int = 5,
    timeout: float = 20.0,
    stop_event: threading.Event | None = None,
    on_ready: Callable[[tuple[str, int]], None] | None = None,
) -> None:
    if max_concurrent < 1:
        raise ValueError("max_concurrent must be >= 1")
    if max_attempts < 1:
        raise ValueError("max_attempts must be >= 1")
    if timeout <= 0:
        raise ValueError("timeout must be > 0")

    host_key = ensure_host_key(key_path)
    logger = AttemptLogger(log_path)
    sem = threading.Semaphore(max_concurrent)

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        sock.listen(100)
        sock.settimeout(0.2)
        if on_ready is not None:
            sockname = sock.getsockname()
            on_ready((str(sockname[0]), int(sockname[1])))

        while not (stop_event and stop_event.is_set()):
            try:
                conn, addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                if stop_event and stop_event.is_set():
                    break
                raise

            if not sem.acquire(blocking=False):
                try:
                    conn.close()
                except OSError:
                    pass
                continue

            try:
                _start_connection_thread(
                    handle_connection,
                    (conn, addr, host_key, logger, sem, timeout, max_attempts),
                )
            except Exception:
                sem.release()
                try:
                    conn.close()
                except OSError:
                    pass
    finally:
        try:
            sock.close()
        except OSError:
            pass


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ssh-honeypot",
        description="Paramiko SSH decoy server logging authentication attempts to JSON lines.",
    )
    parser.add_argument("--host", default="0.0.0.0", help="Bind address (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=2222, help="Bind port (default: 2222)")
    parser.add_argument(
        "--key-path",
        default="logs/host_rsa.key",
        help="Path to RSA host key file (default: logs/host_rsa.key)",
    )
    parser.add_argument(
        "--log-path",
        default="logs/attempts.jsonl",
        help="Path to JSONL attempts log (default: logs/attempts.jsonl)",
    )
    parser.add_argument(
        "--max-concurrent",
        type=int,
        default=50,
        help="Maximum concurrent SSH sessions (default: 50)",
    )
    parser.add_argument(
        "--max-attempts",
        type=int,
        default=5,
        help="Maximum authentication attempts per session (default: 5)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=20.0,
        help="Per-connection timeout in seconds (default: 20.0)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    try:
        serve(
            host=args.host,
            port=args.port,
            key_path=args.key_path,
            log_path=args.log_path,
            max_concurrent=args.max_concurrent,
            max_attempts=args.max_attempts,
            timeout=args.timeout,
        )
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
