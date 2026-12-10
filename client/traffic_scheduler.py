"""
Traffic shaping and transmission scheduler (Section 5, Section 4.2, 4.4).

Implements:
- Fixed 4 KiB application frames
- Fixed send slots (default 5.0 seconds)
- Dummy cover envelopes to a preconfigured contact set when no real message is eligible
- Scheduled polling slots with fixed-size responses
- Scheduled retries and ACKs consuming normal send slots
"""

import threading
import time
from typing import Callable, Optional

from client.identity import LocalIdentity
from client.message_manager import MessageManager
from client.storage import ClientStorage
from client.transports.base import TransportBase, TransportError
from shared.protocol import (
    DEFAULT_POLL_INTERVAL_SEC,
    DEFAULT_SEND_INTERVAL_SEC,
    FRAME_SIZE,
    MessageType,
)


class TrafficScheduler:
    """Background send-slot and poll-slot scheduler."""

    def __init__(
        self,
        storage: ClientStorage,
        identity: LocalIdentity,
        message_manager: MessageManager,
        transport: TransportBase,
        send_interval_sec: float = DEFAULT_SEND_INTERVAL_SEC,
        poll_interval_sec: float = DEFAULT_POLL_INTERVAL_SEC,
        shaping_enabled: bool = True,
        cover_traffic_enabled: bool = True,
        on_event: Optional[Callable[[str, dict], None]] = None,
    ):
        self.storage = storage
        self.identity = identity
        self.message_manager = message_manager
        self.transport = transport
        self.send_interval_sec = send_interval_sec
        self.poll_interval_sec = poll_interval_sec
        self.shaping_enabled = shaping_enabled
        self.cover_traffic_enabled = cover_traffic_enabled
        self.on_event = on_event

        self._stop_event = threading.Event()
        self._send_thread: Optional[threading.Thread] = None
        self._poll_thread: Optional[threading.Thread] = None
        self._cover_idx = 0

        # Live telemetry counters
        self.real_frames_sent = 0
        self.ack_frames_sent = 0
        self.dummy_frames_sent = 0
        self.polls_completed = 0

    def _emit(self, event_type: str, data: dict) -> None:
        if self.on_event:
            self.on_event(event_type, data)

    def set_transport(self, transport: TransportBase) -> None:
        self.transport = transport

    def start(self) -> None:
        if self._send_thread and self._send_thread.is_alive():
            return
        self._stop_event.clear()
        self.transport.connect()
        self._send_thread = threading.Thread(
            target=self._send_loop, daemon=True, name=f"SendScheduler-{self.identity.display_name}"
        )
        self._poll_thread = threading.Thread(
            target=self._poll_loop, daemon=True, name=f"PollScheduler-{self.identity.display_name}"
        )
        self._send_thread.start()
        self._poll_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._send_thread:
            self._send_thread.join(timeout=2.0)
        if self._poll_thread:
            self._poll_thread.join(timeout=2.0)
        self.transport.close()

    def _send_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.run_send_slot()
            except Exception as exc:
                self._emit("SCHEDULER_ERROR", {"error": str(exc)})
            interval = self.send_interval_sec if self.shaping_enabled else 0.2
            self._stop_event.wait(interval)

    def _poll_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.run_poll_slot()
            except Exception as exc:
                self._emit("SCHEDULER_ERROR", {"error": str(exc)})
            interval = self.poll_interval_sec if self.shaping_enabled else 0.3
            self._stop_event.wait(interval)

    def run_send_slot(self) -> None:
        """Execute a single send slot: send 1 eligible outbox item or 1 dummy cover frame."""
        now = time.time()
        item = self.storage.fetch_eligible_outbox(now)

        if item is not None:
            if now > item["expires_at"]:
                self.storage.remove_outbox(item["local_id"])
                if item["msg_type"] == int(MessageType.TEXT):
                    self.storage.update_message_state(item["msg_id"], "out", "Expired")
                self._emit("MESSAGE_EXPIRED", {"msg_id": item["msg_id"]})
                return

            try:
                accepted = self.transport.submit(
                    item["mailbox_address"],
                    item["mailbox_id"],
                    item["write_capability"],
                    item["opaque_envelope"],
                )
                if accepted:
                    self.storage.remove_outbox(item["local_id"])
                    if item["msg_type"] == int(MessageType.TEXT):
                        self.real_frames_sent += 1
                        self.storage.update_message_state(item["msg_id"], "out", "Submitted")
                        self._emit(
                            "FRAME_SENT",
                            {
                                "kind": "TEXT",
                                "bytes": FRAME_SIZE,
                                "msg_id": item["msg_id"],
                                "transport": self.transport.name,
                            },
                        )
                    elif item["msg_type"] == int(MessageType.ACK):
                        self.ack_frames_sent += 1
                        self._emit(
                            "FRAME_SENT",
                            {
                                "kind": "ACK",
                                "bytes": FRAME_SIZE,
                                "msg_id": item["msg_id"],
                                "transport": self.transport.name,
                            },
                        )
            except TransportError as exc:
                retries = self.storage.reschedule_outbox_retry(
                    item["local_id"], now + self.send_interval_sec
                )
                if retries >= item["max_retries"]:
                    self.storage.remove_outbox(item["local_id"])
                    if item["msg_type"] == int(MessageType.TEXT):
                        self.storage.update_message_state(item["msg_id"], "out", "Failed")
                self._emit("TRANSPORT_ERROR", {"error": str(exc)})
            return

        # No eligible real/ACK message -> send dummy cover envelope if enabled
        if self.shaping_enabled and self.cover_traffic_enabled:
            contacts = [c for c in self.storage.list_contacts() if c.verified]
            if not contacts:
                return
            contact = contacts[self._cover_idx % len(contacts)]
            self._cover_idx += 1
            try:
                dummy_env = self.message_manager.build_dummy_envelope(contact)
                self.transport.submit(
                    contact.mailbox_address,
                    contact.mailbox_id,
                    contact.write_capability,
                    dummy_env,
                )
                self.dummy_frames_sent += 1
                self._emit(
                    "FRAME_SENT",
                    {
                        "kind": "DUMMY",
                        "bytes": FRAME_SIZE,
                        "to": contact.display_name,
                        "transport": self.transport.name,
                    },
                )
            except TransportError as exc:
                self._emit("TRANSPORT_ERROR", {"error": str(exc)})

    def run_poll_slot(self) -> None:
        """Execute a single scheduled poll slot."""
        try:
            res = self.transport.poll(
                self.identity.mailbox_address,
                self.identity.mailbox_id,
                self.identity.read_capability,
            )
            self.polls_completed += 1
            if res.has_message and res.envelope is not None and res.storage_id is not None:
                should_delete = self.message_manager.handle_incoming_envelope(res.envelope)
                if should_delete:
                    self.transport.delete(
                        self.identity.mailbox_address,
                        self.identity.mailbox_id,
                        self.identity.read_capability,
                        res.storage_id,
                    )
                self._emit(
                    "POLL_RESULT",
                    {"status": "ENVELOPE", "bytes": FRAME_SIZE, "transport": self.transport.name},
                )
            else:
                self._emit(
                    "POLL_RESULT",
                    {"status": "EMPTY", "bytes": FRAME_SIZE, "transport": self.transport.name},
                )
        except TransportError as exc:
            self._emit("TRANSPORT_ERROR", {"error": str(exc)})
