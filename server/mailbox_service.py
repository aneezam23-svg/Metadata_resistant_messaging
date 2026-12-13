"""
Python Mailbox Service (Section 6).

Stores only:
- mailboxes: random mailbox_id, read_cap_hash, write_cap_hash, quota
- queued_messages: random storage_id, mailbox_id, opaque_envelope, expiry_bucket

No plaintext, no sender identity, and no exact timestamps are stored.
All wire requests and responses are fixed 4 KiB (4096-byte) frames.
"""

import base64
import hashlib
import hmac
import os
import secrets
import socket
import socketserver
import sqlite3
import threading
import time
from typing import Any, Callable, Dict, Optional

from shared.protocol import (
    CAPABILITY_BYTES,
    DEFAULT_EXPIRY_SECONDS,
    DEFAULT_MAILBOX_QUOTA,
    EXPIRY_BUCKET_SECONDS,
    FRAME_SIZE,
    MAILBOX_ID_BYTES,
    OpCode,
    STORAGE_ID_BYTES,
    WIRE_HEADER_SIZE,
    pack_wire_frame,
    unpack_wire_frame,
)
from shared.validation import (
    validate_capability,
    validate_envelope_bytes,
    validate_frame_header,
    validate_hex_token,
    validate_mailbox_id,
)


def _hash_capability(cap: str) -> str:
    return hashlib.sha256(cap.encode("ascii")).hexdigest()


def _current_bucket(now: Optional[float] = None) -> int:
    t = time.time() if now is None else now
    return int(t // EXPIRY_BUCKET_SECONDS) * EXPIRY_BUCKET_SECONDS


def _expiry_bucket(ttl_seconds: int = DEFAULT_EXPIRY_SECONDS, now: Optional[float] = None) -> int:
    t = time.time() if now is None else now
    return int((t + ttl_seconds) // EXPIRY_BUCKET_SECONDS) * EXPIRY_BUCKET_SECONDS


class MailboxBackend:
    """Thread-safe SQLite-backed mailbox store with capability auth and 24h expiry."""

    def __init__(self, db_path: str, ttl_seconds: int = DEFAULT_EXPIRY_SECONDS):
        self.db_path = db_path
        self.ttl_seconds = ttl_seconds
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS mailboxes (
                    mailbox_id TEXT PRIMARY KEY,
                    read_cap_hash TEXT NOT NULL,
                    write_cap_hash TEXT NOT NULL,
                    quota INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS queued_messages (
                    storage_id TEXT PRIMARY KEY,
                    mailbox_id TEXT NOT NULL,
                    opaque_envelope BLOB NOT NULL,
                    expiry_bucket INTEGER NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_qm_mailbox ON queued_messages(mailbox_id);
                """
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def purge_expired(self, now: Optional[float] = None) -> int:
        cur_bucket = _current_bucket(now)
        with self._lock, self._conn:
            cur = self._conn.execute(
                "DELETE FROM queued_messages WHERE expiry_bucket < ?", (cur_bucket,)
            )
            return cur.rowcount

    def handle_frame(self, frame: bytes, now: Optional[float] = None) -> bytes:
        """Process a 4 KiB request frame and return a 4 KiB response frame."""
        try:
            _ver, op, body = unpack_wire_frame(frame)
            if op == OpCode.CREATE_MAILBOX:
                return self._op_create_mailbox(body)
            if op == OpCode.PUT:
                return self._op_put(body, now=now)
            if op == OpCode.FETCH:
                return self._op_fetch(body, now=now)
            if op == OpCode.DELETE:
                return self._op_delete(body)
            return pack_wire_frame(OpCode.RESPONSE_ERROR, {"error": "Unsupported operation"})
        except Exception as exc:
            return pack_wire_frame(OpCode.RESPONSE_ERROR, {"error": str(exc)})

    def _op_create_mailbox(self, body: Dict[str, Any]) -> bytes:
        quota = int(body.get("quota", DEFAULT_MAILBOX_QUOTA))
        if quota <= 0 or quota > 1000:
            return pack_wire_frame(OpCode.RESPONSE_ERROR, {"error": "Invalid quota"})

        mailbox_id = secrets.token_hex(MAILBOX_ID_BYTES)
        read_cap = secrets.token_hex(CAPABILITY_BYTES)
        write_cap = secrets.token_hex(CAPABILITY_BYTES)

        with self._lock, self._conn:
            self._conn.execute(
                "INSERT INTO mailboxes (mailbox_id, read_cap_hash, write_cap_hash, quota) VALUES (?, ?, ?, ?)",
                (mailbox_id, _hash_capability(read_cap), _hash_capability(write_cap), quota),
            )
        return pack_wire_frame(
            OpCode.RESPONSE_OK,
            {
                "mailbox_id": mailbox_id,
                "read_capability": read_cap,
                "write_capability": write_cap,
                "quota": quota,
            },
        )

    def _op_put(self, body: Dict[str, Any], now: Optional[float] = None) -> bytes:
        mailbox_id = validate_mailbox_id(body.get("mailbox_id", ""))
        write_cap = validate_capability(body.get("write_capability", ""), "write_capability")
        env_b64 = body.get("envelope_b64")
        if not isinstance(env_b64, str):
            raise ValueError("Missing envelope_b64")
        envelope = validate_envelope_bytes(base64.b64decode(env_b64, validate=True))

        self.purge_expired(now=now)
        with self._lock, self._conn:
            mb = self._conn.execute(
                "SELECT write_cap_hash, quota FROM mailboxes WHERE mailbox_id = ?",
                (mailbox_id,),
            ).fetchone()
            if mb is None or not hmac.compare_digest(mb["write_cap_hash"], _hash_capability(write_cap)):
                return pack_wire_frame(OpCode.RESPONSE_ERROR, {"error": "Unauthorized or unknown mailbox"})

            cnt_row = self._conn.execute(
                "SELECT COUNT(*) AS c FROM queued_messages WHERE mailbox_id = ?",
                (mailbox_id,),
            ).fetchone()
            if cnt_row["c"] >= mb["quota"]:
                return pack_wire_frame(OpCode.RESPONSE_ERROR, {"error": "Mailbox quota exceeded"})

            storage_id = secrets.token_hex(STORAGE_ID_BYTES)
            exp_bucket = _expiry_bucket(self.ttl_seconds, now=now)
            self._conn.execute(
                "INSERT INTO queued_messages (storage_id, mailbox_id, opaque_envelope, expiry_bucket) VALUES (?, ?, ?, ?)",
                (storage_id, mailbox_id, envelope, exp_bucket),
            )
        return pack_wire_frame(OpCode.RESPONSE_OK, {"status": "accepted"})

    def _op_fetch(self, body: Dict[str, Any], now: Optional[float] = None) -> bytes:
        mailbox_id = validate_mailbox_id(body.get("mailbox_id", ""))
        read_cap = validate_capability(body.get("read_capability", ""), "read_capability")

        self.purge_expired(now=now)
        with self._lock:
            mb = self._conn.execute(
                "SELECT read_cap_hash FROM mailboxes WHERE mailbox_id = ?",
                (mailbox_id,),
            ).fetchone()
            if mb is None or not hmac.compare_digest(mb["read_cap_hash"], _hash_capability(read_cap)):
                return pack_wire_frame(OpCode.RESPONSE_ERROR, {"error": "Unauthorized or unknown mailbox"})

            row = self._conn.execute(
                "SELECT storage_id, opaque_envelope FROM queued_messages WHERE mailbox_id = ? ORDER BY rowid ASC LIMIT 1",
                (mailbox_id,),
            ).fetchone()

        if row is None:
            # Equal-size 4 KiB empty response (Section 5)
            return pack_wire_frame(OpCode.RESPONSE_EMPTY, {"status": "empty"})

        env_b64 = base64.b64encode(bytes(row["opaque_envelope"])).decode("ascii")
        return pack_wire_frame(
            OpCode.RESPONSE_OK,
            {
                "storage_id": row["storage_id"],
                "envelope_b64": env_b64,
            },
        )

    def _op_delete(self, body: Dict[str, Any]) -> bytes:
        mailbox_id = validate_mailbox_id(body.get("mailbox_id", ""))
        read_cap = validate_capability(body.get("read_capability", ""), "read_capability")
        storage_id = validate_hex_token(body.get("storage_id", ""), STORAGE_ID_BYTES, "storage_id")

        with self._lock, self._conn:
            mb = self._conn.execute(
                "SELECT read_cap_hash FROM mailboxes WHERE mailbox_id = ?",
                (mailbox_id,),
            ).fetchone()
            if mb is None or not hmac.compare_digest(mb["read_cap_hash"], _hash_capability(read_cap)):
                return pack_wire_frame(OpCode.RESPONSE_ERROR, {"error": "Unauthorized or unknown mailbox"})

            cur = self._conn.execute(
                "DELETE FROM queued_messages WHERE storage_id = ? AND mailbox_id = ?",
                (storage_id, mailbox_id),
            )
            return pack_wire_frame(OpCode.RESPONSE_OK, {"deleted": cur.rowcount})


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise EOFError("Connection closed before frame completed")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class _MailboxTCPHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(15.0)
        try:
            while True:
                try:
                    header = _recv_exact(self.request, WIRE_HEADER_SIZE)
                except EOFError:
                    break
                rem_len = validate_frame_header(header)
                rest = _recv_exact(self.request, rem_len)
                frame = header + rest
                resp = self.server.backend.handle_frame(frame)
                self.request.sendall(resp)
                if self.server.on_activity:
                    self.server.on_activity("MAILBOX_FRAME", len(frame), len(resp))
        except Exception:
            pass


class MailboxTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True
    _slots = threading.BoundedSemaphore(64)  # bound concurrent connections

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def __init__(
        self,
        host: str,
        port: int,
        backend: MailboxBackend,
        on_activity: Optional[Callable[[str, int, int], None]] = None,
    ):
        self.backend = backend
        self.on_activity = on_activity
        super().__init__((host, port), _MailboxTCPHandler)


def start_mailbox_server(
    db_path: str,
    host: str = "127.0.0.1",
    port: int = 0,
    on_activity: Optional[Callable[[str, int, int], None]] = None,
) -> tuple[MailboxTCPServer, threading.Thread]:
    """Start the mailbox TCP server in a background daemon thread."""
    backend = MailboxBackend(db_path)
    server = MailboxTCPServer(host, port, backend, on_activity=on_activity)
    thread = threading.Thread(target=server.serve_forever, daemon=True, name="MailboxServer")
    thread.start()
    return server, thread


if __name__ == "__main__":
    # Loopback only: expose it solely through a Tor onion-service mapping.
    MailboxTCPServer("127.0.0.1", 9001, MailboxBackend("data/mailbox.db")).serve_forever()
