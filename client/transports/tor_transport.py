"""
Tor SOCKS5 transport (Section 4, Section 3.2).

Routes all mailbox traffic through a local Tor SOCKS5 proxy (PySocks).
Enforces strict fail-closed behavior: if the Tor SOCKS5 proxy is unavailable,
the client NEVER falls back to a direct TCP connection.
"""

import base64
import socket
import socketserver
import struct
import threading
from typing import Optional, Tuple

import socks

from client.transports.base import (
    PollResult,
    TransportBase,
    TransportError,
    TransportRejected,
)
from shared.protocol import FRAME_SIZE, OpCode, pack_wire_frame, unpack_wire_frame
from shared.validation import validate_onion_or_local_host


def _parse_host_port(address: str, default_port: int = 9001) -> Tuple[str, int]:
    if ":" in address:
        host, port_s = address.rsplit(":", 1)
        return host.strip(), int(port_s)
    return address.strip(), default_port


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    chunks = []
    remaining = n
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise TransportError("Socket closed before complete 4 KiB frame received")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


class TorTransport(TransportBase):
    """Tor onion-service transport over SOCKS5 with strict fail-closed behavior."""

    name = "Tor (SOCKS5)"

    def __init__(
        self,
        socks_host: str = "127.0.0.1",
        socks_port: int = 9050,
        allow_local_demo: bool = False,
        timeout: float = 15.0,
    ):
        self.socks_host = socks_host
        self.socks_port = socks_port
        self.allow_local_demo = allow_local_demo
        self.timeout = timeout
        self._connected = False
        self._lock = threading.Lock()
        self.bytes_sent = 0
        self.bytes_received = 0

    def connect(self) -> bool:
        """Verify that the local Tor SOCKS5 proxy is reachable. Never falls back to direct."""
        try:
            probe = socket.create_connection((self.socks_host, self.socks_port), timeout=3.0)
            # Perform minimal SOCKS5 greeting (version 5, 1 auth method: no-auth 0x00)
            probe.sendall(b"\x05\x01\x00")
            resp = probe.recv(2)
            probe.close()
            if len(resp) != 2 or resp[0] != 0x05:
                self._connected = False
                return False
            self._connected = True
            return True
        except OSError:
            self._connected = False
            return False

    def is_connected(self) -> bool:
        return self._connected

    def _roundtrip(self, mailbox_address: str, frame: bytes) -> Tuple[OpCode, dict]:
        host, port = _parse_host_port(mailbox_address)
        if not validate_onion_or_local_host(host, allow_local_demo=self.allow_local_demo):
            raise TransportError(
                f"Rejected non-onion address '{host}' (onion address pinning active)"
            )

        # Fail-closed: always use socks.socksocket configured to the Tor SOCKS5 proxy.
        s = socks.socksocket(socket.AF_INET, socket.SOCK_STREAM)
        s.set_proxy(socks.SOCKS5, self.socks_host, self.socks_port, rdns=True)
        s.settimeout(self.timeout)
        try:
            s.connect((host, port))
            s.sendall(frame)
            with self._lock:
                self.bytes_sent += len(frame)
            resp_frame = _recv_exact(s, FRAME_SIZE)
            with self._lock:
                self.bytes_received += len(resp_frame)
            self._connected = True
            _ver, op, body = unpack_wire_frame(resp_frame)
            return op, body
        except (socks.ProxyError, OSError, ValueError) as exc:
            self._connected = False
            raise TransportError(f"Tor SOCKS5 transport failed (fail-closed): {exc}") from exc
        finally:
            try:
                s.close()
            except OSError:
                pass

    def create_mailbox(self, mailbox_address: str) -> Tuple[str, str, str]:
        frame = pack_wire_frame(OpCode.CREATE_MAILBOX, {})
        op, body = self._roundtrip(mailbox_address, frame)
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
        op, body = self._roundtrip(mailbox_address, frame)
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
        op, body = self._roundtrip(mailbox_address, frame)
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
        op, body = self._roundtrip(mailbox_address, frame)
        if op != OpCode.RESPONSE_OK:
            raise TransportRejected(body.get("error", "DELETE failed"))
        return int(body.get("deleted", 0)) >= 0

    def close(self) -> None:
        self._connected = False


# ---------------------------------------------------------------------------
# Local SOCKS5 Demo Proxy (for single-machine real-time demos without Tor daemon)
# ---------------------------------------------------------------------------

class _LocalSocks5Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        try:
            greeting = self.request.recv(260)
            if len(greeting) < 2 or greeting[0] != 0x05:
                return
            self.request.sendall(b"\x05\x00")  # No authentication

            req = self.request.recv(4)
            if len(req) < 4 or req[0] != 0x05 or req[1] != 0x01:
                return
            atyp = req[3]
            if atyp == 0x01:  # IPv4
                addr = socket.inet_ntoa(self.request.recv(4))
            elif atyp == 0x03:  # Domain name (including .onion)
                dlen = self.request.recv(1)[0]
                addr = self.request.recv(dlen).decode("utf-8")
            else:
                return
            port = struct.unpack("!H", self.request.recv(2))[0]

            target_host = self.server.onion_map.get(addr, addr)
            remote = socket.create_connection((target_host, port), timeout=10.0)
            self.request.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")

            def _pipe(src: socket.socket, dst: socket.socket) -> None:
                try:
                    while True:
                        data = src.recv(4096)
                        if not data:
                            break
                        dst.sendall(data)
                except OSError:
                    pass
                finally:
                    try:
                        dst.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass

            t1 = threading.Thread(target=_pipe, args=(self.request, remote), daemon=True)
            t2 = threading.Thread(target=_pipe, args=(remote, self.request), daemon=True)
            t1.start()
            t2.start()
            t1.join()
            t2.join()
            remote.close()
        except OSError:
            pass


class LocalTorSocks5Proxy(socketserver.ThreadingMixIn, socketserver.TCPServer):
    """
    Lightweight RFC-1928 SOCKS5 proxy for single-machine functional demos when Tor
    is not installed. Maps a pinned .onion address to 127.0.0.1.
    """

    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, host: str = "127.0.0.1", port: int = 0, onion_map: Optional[dict] = None):
        self.onion_map = onion_map or {}
        super().__init__((host, port), _LocalSocks5Handler)


def start_local_socks5_proxy(onion_host: str) -> Tuple[LocalTorSocks5Proxy, threading.Thread]:
    proxy = LocalTorSocks5Proxy("127.0.0.1", 0, onion_map={onion_host: "127.0.0.1"})
    thread = threading.Thread(target=proxy.serve_forever, daemon=True, name="LocalSocks5Demo")
    thread.start()
    return proxy, thread
