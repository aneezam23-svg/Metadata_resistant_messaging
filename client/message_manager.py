"""
Message lifecycle manager (Section 7, Section 2.3).

Handles:
- Cryptographically random message IDs
- 1 KiB UTF-8 text validation
- Sealing TEXT, ACK, and DUMMY envelopes
- Duplicate detection (seen_messages) & replay rejection
- Non-recursive delivery ACKs
- Bounded retries
"""

import hashlib
import random
import secrets
import time
from typing import Callable, Dict, Optional

from client.crypto_manager import CanonicalRecord, CryptoManager
from client.identity import ContactInfo, LocalIdentity
from client.storage import ClientStorage
from shared.protocol import (
    DEFAULT_EXPIRY_SECONDS,
    MessageType,
    MSG_ID_BYTES,
    PROTOCOL_VERSION,
)
from shared.validation import validate_text_length


def _conversation_id(fp_a: str, fp_b: str) -> str:
    pair = sorted([fp_a, fp_b])
    return hashlib.sha256(f"{pair[0]}:{pair[1]}".encode("ascii")).hexdigest()[:32]


class MessageManager:
    """Coordinates message creation, outbox queueing, and incoming envelope handling."""

    def __init__(
        self,
        storage: ClientStorage,
        identity: LocalIdentity,
        eligibility_min_sec: float = 5.0,
        eligibility_max_sec: float = 30.0,
        on_event: Optional[Callable[[str, dict], None]] = None,
    ):
        self.storage = storage
        self.identity = identity
        self.eligibility_min_sec = min(eligibility_min_sec, eligibility_max_sec)
        self.eligibility_max_sec = eligibility_max_sec
        self.on_event = on_event
        self._seq_counter = 1

    def _emit(self, event_type: str, data: dict) -> None:
        if self.on_event:
            self.on_event(event_type, data)

    def _contacts_by_fp(self) -> Dict[str, ContactInfo]:
        return {c.fingerprint: c for c in self.storage.list_contacts()}

    def queue_text_message(self, contact: ContactInfo, text: str) -> str:
        """
        Validate text (<= 1 KiB), assign random msg_id, seal envelope, and persist
        both the UI message ('Queued') and encrypted outbox entry.
        """
        if not contact.verified:
            raise ValueError(f"Contact '{contact.display_name}' fingerprint is not verified")
        validate_text_length(text)

        msg_id = secrets.token_hex(MSG_ID_BYTES)
        conv_id = _conversation_id(self.identity.fingerprint, contact.fingerprint)
        self._seq_counter += 1

        record = CanonicalRecord(
            version=PROTOCOL_VERSION,
            msg_id=msg_id,
            conv_id=conv_id,
            sender_fp=self.identity.fingerprint,
            recipient_fp=contact.fingerprint,
            msg_type=MessageType.TEXT,
            seq_num=self._seq_counter,
            text=text,
        )
        envelope = CryptoManager.seal_envelope(
            record,
            sender_sign_priv=self.identity.get_sign_priv(),
            recipient_enc_pub=contact.get_enc_pub(),
        )

        now = time.time()
        delay = random.uniform(self.eligibility_min_sec, self.eligibility_max_sec)
        local_msg_id = secrets.token_hex(16)
        local_outbox_id = secrets.token_hex(16)

        self.storage.save_message(
            local_id=local_msg_id,
            contact_id=contact.local_id,
            direction="out",
            msg_id=msg_id,
            text=text,
            state="Queued",
        )
        self.storage.enqueue_outbox(
            local_id=local_outbox_id,
            msg_id=msg_id,
            contact_id=contact.local_id,
            msg_type=int(MessageType.TEXT),
            opaque_envelope=envelope,
            mailbox_address=contact.mailbox_address,
            mailbox_id=contact.mailbox_id,
            write_capability=contact.write_capability,
            eligible_at=now + delay,
            expires_at=now + DEFAULT_EXPIRY_SECONDS,
        )
        self._emit(
            "MESSAGE_QUEUED",
            {
                "msg_id": msg_id,
                "contact_id": contact.local_id,
                "delay_sec": round(delay, 2),
            },
        )
        return msg_id

    def build_dummy_envelope(self, contact: ContactInfo) -> bytes:
        """Build a cover-traffic DUMMY envelope using the exact same crypto format."""
        msg_id = secrets.token_hex(MSG_ID_BYTES)
        conv_id = _conversation_id(self.identity.fingerprint, contact.fingerprint)
        record = CanonicalRecord(
            version=PROTOCOL_VERSION,
            msg_id=msg_id,
            conv_id=conv_id,
            sender_fp=self.identity.fingerprint,
            recipient_fp=contact.fingerprint,
            msg_type=MessageType.DUMMY,
            seq_num=0,
            text="",
        )
        return CryptoManager.seal_envelope(
            record,
            sender_sign_priv=self.identity.get_sign_priv(),
            recipient_enc_pub=contact.get_enc_pub(),
        )

    def _queue_ack(self, contact: ContactInfo, original_msg_id: str) -> None:
        """Schedule an encrypted delivery ACK through normal send slots."""
        ack_msg_id = secrets.token_hex(MSG_ID_BYTES)
        conv_id = _conversation_id(self.identity.fingerprint, contact.fingerprint)
        self._seq_counter += 1
        record = CanonicalRecord(
            version=PROTOCOL_VERSION,
            msg_id=ack_msg_id,
            conv_id=conv_id,
            sender_fp=self.identity.fingerprint,
            recipient_fp=contact.fingerprint,
            msg_type=MessageType.ACK,
            seq_num=self._seq_counter,
            text=original_msg_id,
        )
        envelope = CryptoManager.seal_envelope(
            record,
            sender_sign_priv=self.identity.get_sign_priv(),
            recipient_enc_pub=contact.get_enc_pub(),
        )
        now = time.time()
        ack_delay = random.uniform(self.eligibility_min_sec, self.eligibility_max_sec)
        self.storage.enqueue_outbox(
            local_id=secrets.token_hex(16),
            msg_id=ack_msg_id,
            contact_id=contact.local_id,
            msg_type=int(MessageType.ACK),
            opaque_envelope=envelope,
            mailbox_address=contact.mailbox_address,
            mailbox_id=contact.mailbox_id,
            write_capability=contact.write_capability,
            eligible_at=now + ack_delay,
            expires_at=now + DEFAULT_EXPIRY_SECONDS,
            max_retries=3,
        )

    def handle_incoming_envelope(self, envelope: bytes) -> bool:
        """
        Decrypt, verify, and process an envelope retrieved from the mailbox.
        Returns True if the envelope was valid and should be deleted from the server.
        """
        contacts = self._contacts_by_fp()

        def _lookup_sender(fp: str):
            c = contacts.get(fp)
            if c is None or not c.verified:
                return None
            return c.get_sign_pub()

        try:
            record, sender_fp = CryptoManager.open_envelope(
                envelope,
                recipient_enc_priv=self.identity.get_enc_priv(),
                expected_recipient_fp=self.identity.fingerprint,
                trusted_sender_lookup=_lookup_sender,
            )
        except Exception as exc:
            self._emit("ENVELOPE_REJECTED", {"reason": str(exc)})
            # Reject safely; delete malformed/untrusted item so it doesn't wedge the queue
            return True

        contact = contacts[sender_fp]

        if record.msg_type == MessageType.DUMMY:
            self._emit("DUMMY_RECEIVED", {"from": contact.display_name})
            return True

        if record.msg_type == MessageType.ACK:
            original_msg_id = record.text
            self.storage.update_message_state(original_msg_id, "out", "Delivered")
            self._emit(
                "ACK_RECEIVED",
                {"msg_id": original_msg_id, "contact_id": contact.local_id},
            )
            return True

        if record.msg_type == MessageType.TEXT:
            local_id = secrets.token_hex(16)
            inserted = self.storage.record_incoming_transaction(
                local_id=local_id,
                contact_id=contact.local_id,
                sender_fp=sender_fp,
                msg_id=record.msg_id,
                text=record.text,
                seen_expires_at=time.time() + DEFAULT_EXPIRY_SECONDS * 2,
            )
            # Always schedule ACK (even on duplicate TEXT) so lost ACKs don't cause endless retries
            self._queue_ack(contact, record.msg_id)
            if inserted:
                self._emit(
                    "MESSAGE_RECEIVED",
                    {
                        "msg_id": record.msg_id,
                        "contact_id": contact.local_id,
                        "from": contact.display_name,
                        "text": record.text,
                    },
                )
            else:
                self._emit("DUPLICATE_IGNORED", {"msg_id": record.msg_id})
            return True

        return True
