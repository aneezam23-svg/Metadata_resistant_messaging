"""
Katzenpost client transport adapter (Section 4, Section 5.3).

Connects to the Katzenpost thin-client daemon / KatzenpostServiceAdapter
and exchanges fixed 4 KiB frames over the mix-network path.
"""

import base64
import socket
import threading
from typing import Tuple

from client.transports.base import (
    PollResult,
    TransportBase,
    TransportError,
    TransportRejected,
)
from shared.protocol import FRAME_SIZE, OpCode, pack_wire_frame, unpack_wire_frame


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise TransportError("Katzenpost adapter closed connection")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class KatzenpostTransport(TransportBase):
    """Katzenpost mix-network transport adapter."""

    name = "Katzenpost (local simulation)"

    def __init__(
        self,
        adapter_host: str = "127.0.0.1",
        adapter_port: int = 9060,
        timeout: float = 20.0,
    ):
        self.adapter_host = adapter_host
        self.adapter_port = adapter_port
        self.timeout = timeout
        self._connected = False
        self._lock = threading.Lock()
        self.bytes_sent = 0
        self.bytes_received = 0

    def connect(self) -> bool:
        try:
            s = socket.create_connection((self.adapter_host, self.adapter_port), timeout=3.0)
            s.close()
            self._connected = True
            return True
        except OSError:
            self._connected = False
            return False

    def is_connected(self) -> bool:
        return self._connected

    def _roundtrip(self, frame: bytes) -> Tuple[OpCode, dict]:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        try:
            s.connect((self.adapter_host, self.adapter_port))
            s.sendall(frame)
            with self._lock:
                self.bytes_sent += len(frame)
            resp_frame = _recv_exact(s, FRAME_SIZE)
            with self._lock:
                self.bytes_received += len(resp_frame)
            self._connected = True
            _ver, op, body = unpack_wire_frame(resp_frame)
            return op, body
        except (OSError, ValueError) as exc:
            self._connected = False
            raise TransportError(f"Katzenpost transport failed: {exc}") from exc
        finally:
            try:
                s.close()
            except OSError:
                pass

    def create_mailbox(self, mailbox_address: str) -> Tuple[str, str, str]:
        frame = pack_wire_frame(OpCode.CREATE_MAILBOX, {})
        op, body = self._roundtrip(frame)
        if op != OpCode.RESPONSE_OK:
            raise TransportRejected(body.get("error", "CREATE_MAILBOX failed"))
        return body["mailbox_id"], body["read_capability"], body["write_capability"]

    def submit(
        self,
        mailbox_address: str,
        mailbox_id: str,
        write_capability: str,
        envelope: bytes,
    ) -> bool:
        env_b64 = base64.b64encode(envelope).decode("ascii")
        frame = pack_wire_frame(
            OpCode.PUT,
            {
                "mailbox_id": mailbox_id,
                "write_capability": write_capability,
                "envelope_b64": env_b64,
            },
        )
        op, body = self._roundtrip(frame)
        if op != OpCode.RESPONSE_OK:
            raise TransportRejected(body.get("error", "PUT rejected"))
        return body.get("status") == "accepted"

    def poll(
        self,
        mailbox_address: str,
        mailbox_id: str,
        read_capability: str,
    ) -> PollResult:
        frame = pack_wire_frame(
            OpCode.FETCH,
            {"mailbox_id": mailbox_id, "read_capability": read_capability},
        )
        op, body = self._roundtrip(frame)
        if op == OpCode.RESPONSE_EMPTY:
            return PollResult(has_message=False)
        if op == OpCode.RESPONSE_OK:
            env = base64.b64decode(body["envelope_b64"], validate=True)
            return PollResult(
                has_message=True,
                storage_id=body["storage_id"],
                envelope=env,
            )
        raise TransportRejected(body.get("error", "FETCH failed"))

    def delete(
        self,
        mailbox_address: str,
        mailbox_id: str,
        read_capability: str,
        storage_id: str,
    ) -> bool:
        frame = pack_wire_frame(
            OpCode.DELETE,
            {
                "mailbox_id": mailbox_id,
                "read_capability": read_capability,
                "storage_id": storage_id,
            },
        )
        op, body = self._roundtrip(frame)
        if op != OpCode.RESPONSE_OK:
            raise TransportRejected(body.get("error", "DELETE failed"))
        return int(body.get("deleted", 0)) >= 0

    def close(self) -> None:
        self._connected = False
