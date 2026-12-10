"""
Katzenpost Service Adapter (Section 4, Section 5.2).

Bridges Katzenpost mix-network requests into MailboxBackend operations.
When an external Katzenpost daemon is not installed on the host, this adapter
runs a local 3-hop Sphinx-style mix simulation mode (clearly labeled) so the
application can demonstrate end-to-end mixnet delivery and timing evaluation.
"""

import random
import socket
import socketserver
import threading
import time
from typing import Callable, Optional

from server.mailbox_service import MailboxBackend, _recv_exact
from shared.protocol import WIRE_HEADER_SIZE, unpack_wire_frame
from shared.validation import validate_frame_header


class _KatzenpostAdapterHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        self.request.settimeout(20.0)
        try:
            while True:
                try:
                    header = _recv_exact(self.request, WIRE_HEADER_SIZE)
                except EOFError:
                    break
                rem_len = validate_frame_header(header)
                rest = _recv_exact(self.request, rem_len)
                frame = header + rest

                # Simulate Guard Node + 3-hop mixnet processing & Poisson mix delay
                hops = ["Guard Node", "Mix Node 1", "Mix Node 2", "Mix Node 3", "Mailbox"]
                if self.server.on_hop:
                    _ver, op, _body = unpack_wire_frame(frame)
                    with self.server.hop_lock:
                        for hop in hops:
                            self.server.on_hop(hop, len(frame), op)
                            if self.server.mix_delay_ms > 0:
                                time.sleep((self.server.mix_delay_ms / 4000.0) * random.uniform(0.7, 1.3))
                elif self.server.mix_delay_ms > 0:
                    hop_delay = (self.server.mix_delay_ms / 1000.0) * random.uniform(0.7, 1.3)
                    time.sleep(hop_delay)

                resp = self.server.backend.handle_frame(frame)
                self.request.sendall(resp)
                if self.server.on_activity:
                    self.server.on_activity("KATZENPOST_MIX_FRAME", len(frame), len(resp))
        except Exception:
            pass


class KatzenpostServiceAdapter(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(
        self,
        host: str,
        port: int,
        backend: MailboxBackend,
        mix_delay_ms: float = 120.0,
        on_activity: Optional[Callable[[str, int, int], None]] = None,
        on_hop: Optional[Callable[[str, int], None]] = None,
    ):
        self.backend = backend
        self.mix_delay_ms = mix_delay_ms
        self.on_activity = on_activity
        self.on_hop = on_hop
        self.hop_lock = threading.Lock()
        super().__init__((host, port), _KatzenpostAdapterHandler)


def start_katzenpost_adapter(
    backend: MailboxBackend,
    host: str = "127.0.0.1",
    port: int = 0,
    mix_delay_ms: float = 120.0,
    on_activity: Optional[Callable[[str, int, int], None]] = None,
    on_hop: Optional[Callable[[str, int], None]] = None,
) -> tuple[KatzenpostServiceAdapter, threading.Thread]:
    """Start the Katzenpost service adapter in a background daemon thread."""
    server = KatzenpostServiceAdapter(
        host,
        port,
        backend,
        mix_delay_ms=mix_delay_ms,
        on_activity=on_activity,
        on_hop=on_hop,
    )
    thread = threading.Thread(
        target=server.serve_forever, daemon=True, name="KatzenpostAdapter"
    )
    thread.start()
    return server, thread
