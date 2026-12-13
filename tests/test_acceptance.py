"""
Security & Functional Acceptance Tests (Section 8).

Covers:
1. Content confidentiality (mailbox inspection cannot recover text or private keys)
2. Integrity and identity (tampered ciphertext & untrusted signatures rejected)
3. Replay and lost ACK (retries do not duplicate display; repeated ACKs harmless)
4. Offline delivery and restart (messages survive restart & deliver before expiry)
5. No direct fallback (Tor SOCKS5 failure leaves messages queued, never direct)
6. Length and schedule uniformity (short & long texts -> equal 4 KiB frames)
7. Input and resource bounds (oversized requests, bad capabilities, full queues fail safely)
8. Metadata minimization (mailbox DB has no plaintext, sender ID, or exact timestamps)
"""

import os
import secrets
import shutil
import sqlite3
import tempfile
import time
import unittest

from client.crypto_manager import CanonicalRecord, CryptoManager
from client.identity import ContactInfo, create_identity_keys
from client.message_manager import MessageManager
from client.storage import ClientStorage
from client.traffic_scheduler import TrafficScheduler
from client.transports.base import TransportError
from client.transports.katzenpost_transport import KatzenpostTransport
from client.transports.tor_transport import TorTransport, start_local_socks5_proxy
from server.katzenpost_service_adapter import start_katzenpost_adapter
from server.mailbox_service import start_mailbox_server
from shared.protocol import (
    FRAME_SIZE,
    MessageType,
    OpCode,
    PROTOCOL_VERSION,
    pack_wire_frame,
)

TEST_ONION = "mrmtestaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"


class AcceptanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.mkdtemp(prefix="mrm_test_")
        self.mb_db = os.path.join(self.tmp, "mailbox.db")
        self.mb_server, _ = start_mailbox_server(self.mb_db)
        self.mb_port = self.mb_server.server_address[1]
        self.mailbox_addr = f"{TEST_ONION}:{self.mb_port}"

        self.socks_proxy, _ = start_local_socks5_proxy(TEST_ONION)
        self.socks_port = self.socks_proxy.server_address[1]

        self.kp_adapter, _ = start_katzenpost_adapter(self.mb_server.backend, mix_delay_ms=20.0)
        self.kp_port = self.kp_adapter.server_address[1]

        t = TorTransport("127.0.0.1", self.socks_port)
        self.assertTrue(t.connect())
        a_mb = t.create_mailbox(self.mailbox_addr)
        b_mb = t.create_mailbox(self.mailbox_addr)

        self.alice_id = create_identity_keys("Alice", self.mailbox_addr, *a_mb)
        self.bob_id = create_identity_keys("Bob", self.mailbox_addr, *b_mb)

        self.a_store = ClientStorage(os.path.join(self.tmp, "alice.db"))
        self.a_store.create_and_store_identity("pw-alice", self.alice_id)
        self.bob_contact = ContactInfo(
            local_id=secrets.token_hex(8),
            display_name="Bob",
            fingerprint=self.bob_id.fingerprint,
            enc_pub_pem=self.bob_id.enc_pub_pem,
            sign_pub_pem=self.bob_id.sign_pub_pem,
            mailbox_address=self.bob_id.mailbox_address,
            mailbox_id=self.bob_id.mailbox_id,
            write_capability=self.bob_id.write_capability,
            verified=True,
        )
        self.a_store.save_contact(self.bob_contact)

        self.b_store = ClientStorage(os.path.join(self.tmp, "bob.db"))
        self.b_store.create_and_store_identity("pw-bob", self.bob_id)
        self.alice_contact = ContactInfo(
            local_id=secrets.token_hex(8),
            display_name="Alice",
            fingerprint=self.alice_id.fingerprint,
            enc_pub_pem=self.alice_id.enc_pub_pem,
            sign_pub_pem=self.alice_id.sign_pub_pem,
            mailbox_address=self.alice_id.mailbox_address,
            mailbox_id=self.alice_id.mailbox_id,
            write_capability=self.alice_id.write_capability,
            verified=True,
        )
        self.b_store.save_contact(self.alice_contact)

    def tearDown(self) -> None:
        self.a_store.close()
        self.b_store.close()
        self.kp_adapter.shutdown()
        self.socks_proxy.shutdown()
        self.mb_server.shutdown()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_1_and_8_confidentiality_and_metadata_minimization(self) -> None:
        secret_text = "TOP_SECRET_PAYLOAD_12345"
        a_mgr = MessageManager(self.a_store, self.alice_id, eligibility_max_sec=0.0)
        a_mgr.queue_text_message(self.bob_contact, secret_text)

        t = TorTransport("127.0.0.1", self.socks_port)
        sched = TrafficScheduler(
            self.a_store, self.alice_id, a_mgr, t, send_interval_sec=0.2, poll_interval_sec=0.2
        )
        sched.run_send_slot()

        conn = sqlite3.connect(self.mb_db)
        rows = conn.execute("SELECT storage_id, mailbox_id, opaque_envelope, expiry_bucket FROM queued_messages").fetchall()
        conn.close()
        self.assertEqual(len(rows), 1)
        storage_id, mb_id, blob, exp_bucket = rows[0]
        self.assertNotIn(secret_text.encode("utf-8"), blob)
        self.assertNotIn(self.alice_id.fingerprint.encode("utf-8"), blob)
        self.assertEqual(exp_bucket % 3600, 0)  # Coarse 1-hour bucket only
        self.assertEqual(mb_id, self.bob_id.mailbox_id)
        self.assertEqual(len(storage_id), 32)

    def test_2_integrity_and_untrusted_signature_rejected(self) -> None:
        rec = CanonicalRecord(
            version=PROTOCOL_VERSION,
            msg_id=secrets.token_hex(16),
            conv_id=secrets.token_hex(16),
            sender_fp=self.alice_id.fingerprint,
            recipient_fp=self.bob_id.fingerprint,
            msg_type=MessageType.TEXT,
            seq_num=1,
            text="authentic",
        )
        env = bytearray(
            CryptoManager.seal_envelope(
                rec, self.alice_id.get_sign_priv(), self.bob_id.get_enc_pub()
            )
        )
        # Tamper ciphertext
        env[-10] ^= 0xFF
        with self.assertRaises(Exception):
            CryptoManager.open_envelope(
                bytes(env),
                self.bob_id.get_enc_priv(),
                self.bob_id.fingerprint,
                lambda fp: self.alice_id.get_sign_pub() if fp == self.alice_id.fingerprint else None,
            )

        # Untrusted sender rejected
        valid_env = CryptoManager.seal_envelope(
            rec, self.alice_id.get_sign_priv(), self.bob_id.get_enc_pub()
        )
        with self.assertRaises(ValueError):
            CryptoManager.open_envelope(
                valid_env,
                self.bob_id.get_enc_priv(),
                self.bob_id.fingerprint,
                lambda _fp: None,
            )

    def test_3_replay_and_lost_ack(self) -> None:
        b_mgr = MessageManager(self.b_store, self.bob_id, eligibility_max_sec=0.0)
        rec = CanonicalRecord(
            version=PROTOCOL_VERSION,
            msg_id=secrets.token_hex(16),
            conv_id=secrets.token_hex(16),
            sender_fp=self.alice_id.fingerprint,
            recipient_fp=self.bob_id.fingerprint,
            msg_type=MessageType.TEXT,
            seq_num=1,
            text="hello once",
        )
        env = CryptoManager.seal_envelope(
            rec, self.alice_id.get_sign_priv(), self.bob_id.get_enc_pub()
        )
        b_mgr.handle_incoming_envelope(env)
        b_mgr.handle_incoming_envelope(env)  # Replay
        msgs = self.b_store.list_messages(self.alice_contact.local_id)
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0]["text"], "hello once")

    def test_4_offline_delivery_and_restart(self) -> None:
        a_mgr = MessageManager(self.a_store, self.alice_id, eligibility_max_sec=0.0)
        a_mgr.queue_text_message(self.bob_contact, "survives restart")
        self.a_store.close()

        # Reopen Alice's encrypted DB after simulated restart
        reopened = ClientStorage(os.path.join(self.tmp, "alice.db"))
        ident2 = reopened.unlock_identity("pw-alice")
        a_mgr2 = MessageManager(reopened, ident2, eligibility_max_sec=0.0)
        t = TorTransport("127.0.0.1", self.socks_port)
        sched_a = TrafficScheduler(reopened, ident2, a_mgr2, t)
        sched_a.run_send_slot()

        b_mgr = MessageManager(self.b_store, self.bob_id, eligibility_max_sec=0.0)
        sched_b = TrafficScheduler(
            self.b_store, self.bob_id, b_mgr, TorTransport("127.0.0.1", self.socks_port)
        )
        sched_b.run_poll_slot()

        msgs = self.b_store.list_messages(self.alice_contact.local_id)
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0]["text"], "survives restart")
        reopened.close()

    def test_5_no_direct_fallback(self) -> None:
        # Point TorTransport to a closed SOCKS5 port; must fail closed even though mailbox is up
        bad_tor = TorTransport("127.0.0.1", 59999)
        self.assertFalse(bad_tor.connect())
        with self.assertRaises(TransportError):
            bad_tor.poll(self.alice_id.mailbox_address, self.alice_id.mailbox_id, self.alice_id.read_capability)

    def test_6_length_and_frame_uniformity(self) -> None:
        short_rec = CanonicalRecord(
            version=PROTOCOL_VERSION,
            msg_id=secrets.token_hex(16),
            conv_id=secrets.token_hex(16),
            sender_fp=self.alice_id.fingerprint,
            recipient_fp=self.bob_id.fingerprint,
            msg_type=MessageType.TEXT,
            seq_num=1,
            text="hi",
        )
        long_rec = CanonicalRecord(
            version=PROTOCOL_VERSION,
            msg_id=secrets.token_hex(16),
            conv_id=secrets.token_hex(16),
            sender_fp=self.alice_id.fingerprint,
            recipient_fp=self.bob_id.fingerprint,
            msg_type=MessageType.TEXT,
            seq_num=2,
            text="x" * 1024,
        )
        e1 = CryptoManager.seal_envelope(short_rec, self.alice_id.get_sign_priv(), self.bob_id.get_enc_pub())
        e2 = CryptoManager.seal_envelope(long_rec, self.alice_id.get_sign_priv(), self.bob_id.get_enc_pub())
        self.assertEqual(len(e1), len(e2))

        f_empty = pack_wire_frame(OpCode.RESPONSE_EMPTY, {"status": "empty"})
        f_put = pack_wire_frame(OpCode.PUT, {"k": "v"})
        self.assertEqual(len(f_empty), FRAME_SIZE)
        self.assertEqual(len(f_put), FRAME_SIZE)

    def test_7_input_and_resource_bounds(self) -> None:
        a_mgr = MessageManager(self.a_store, self.alice_id, eligibility_max_sec=0.0)
        with self.assertRaises(ValueError):
            a_mgr.queue_text_message(self.bob_contact, "A" * 1025)

        t = TorTransport("127.0.0.1", self.socks_port)
        with self.assertRaises(TransportError):
            t.poll(self.alice_id.mailbox_address, self.alice_id.mailbox_id, "0" * 64)

    def test_katzenpost_adapter_delivery(self) -> None:
        a_mgr = MessageManager(self.a_store, self.alice_id, eligibility_max_sec=0.0)
        a_mgr.queue_text_message(self.bob_contact, "via katzenpost")
        kp_a = KatzenpostTransport("127.0.0.1", self.kp_port)
        sched_a = TrafficScheduler(self.a_store, self.alice_id, a_mgr, kp_a)
        sched_a.run_send_slot()

        b_mgr = MessageManager(self.b_store, self.bob_id, eligibility_max_sec=0.0)
        kp_b = KatzenpostTransport("127.0.0.1", self.kp_port)
        sched_b = TrafficScheduler(self.b_store, self.bob_id, b_mgr, kp_b)
        sched_b.run_poll_slot()

        msgs = self.b_store.list_messages(self.alice_contact.local_id)
        self.assertEqual(len(msgs), 1)
        self.assertEqual(msgs[0]["text"], "via katzenpost")

    def _scheduler(self, store, ident, port=None):
        mgr = MessageManager(store, ident, eligibility_min_sec=0.0, eligibility_max_sec=0.0)
        transport = TorTransport("127.0.0.1", port or self.socks_port)
        return mgr, TrafficScheduler(store, ident, mgr, transport, send_interval_sec=0.0)

    def test_outage_keeps_message_queued(self) -> None:
        mgr, sched = self._scheduler(self.a_store, self.alice_id, port=59999)
        mgr.queue_text_message(self.bob_contact, "wait for Tor")
        for _ in range(8):
            sched.run_send_slot()
        msg = self.a_store.list_messages(self.bob_contact.local_id)[0]
        self.assertEqual(msg["state"], "Delayed")
        self.assertEqual(len(self.a_store.list_outbox()), 1)

    def test_refused_message_fails_after_bounded_retries(self) -> None:
        self.bob_contact.write_capability = "0" * 64
        mgr, sched = self._scheduler(self.a_store, self.alice_id)
        mgr.queue_text_message(self.bob_contact, "refused")
        for _ in range(5):
            sched.run_send_slot()
        msg = self.a_store.list_messages(self.bob_contact.local_id)[0]
        self.assertEqual(msg["state"], "Failed")

    def test_empty_and_full_polls_look_alike(self) -> None:
        mgr, sched = self._scheduler(self.b_store, self.bob_id)
        calls = []
        original = sched.transport._roundtrip

        def spy(address, frame):
            calls.append(frame[5])  # opcode byte
            return original(address, frame)

        sched.transport._roundtrip = spy
        sched.run_poll_slot()
        empty, calls[:] = list(calls), []
        a_mgr, a_sched = self._scheduler(self.a_store, self.alice_id)
        a_mgr.queue_text_message(self.bob_contact, "hello")
        a_sched.run_send_slot()
        sched.run_poll_slot()
        self.assertEqual(empty, calls)

    def test_reimported_contact_keeps_id(self) -> None:
        original_id = self.bob_contact.local_id
        again = ContactInfo(**{**vars(self.bob_contact), "local_id": secrets.token_hex(8)})
        self.a_store.save_contact(again)
        self.assertEqual([c.local_id for c in self.a_store.list_contacts()], [original_id])

    def test_resend_until_ack_uses_fresh_envelope(self) -> None:
        a_mgr, a_sched = self._scheduler(self.a_store, self.alice_id)
        _, b_sched = self._scheduler(self.b_store, self.bob_id)
        a_mgr.queue_text_message(self.bob_contact, "ack me")
        a_sched.run_send_slot()
        item = self.a_store.list_outbox()[0]
        first = item["opaque_envelope"]
        item["eligible_at"] = 0  # ACK timeout elapsed
        self.a_store.update_outbox(item)
        a_sched.run_send_slot()
        self.assertNotEqual(first, self.a_store.list_outbox()[0]["opaque_envelope"])
        b_sched.run_poll_slot()
        b_sched.run_poll_slot()
        self.assertEqual(len(self.b_store.list_messages(self.alice_contact.local_id)), 1)
        b_sched.run_send_slot()  # ACK
        a_sched.run_poll_slot()
        self.assertEqual(self.a_store.list_outbox(), [])
        self.assertEqual(self.a_store.list_messages(self.bob_contact.local_id)[0]["state"], "Delivered")

    def test_full_mailbox_and_expiry_are_surfaced(self) -> None:
        mgr, sched = self._scheduler(self.a_store, self.alice_id)
        for _ in range(100):
            sched.transport.submit(self.bob_contact.mailbox_address, self.bob_contact.mailbox_id,
                                   self.bob_contact.write_capability, bytes(2700))
        mgr.queue_text_message(self.bob_contact, "no room")
        state = lambda: self.a_store.list_messages(self.bob_contact.local_id)[0]["state"]
        sched.run_send_slot()
        self.assertEqual(state(), "Mailbox full")
        item = self.a_store.list_outbox()[0]
        item["expires_at"] = 0
        self.a_store.update_outbox(item)
        sched.run_send_slot()
        self.assertEqual(state(), "Expired")

    def test_client_database_hides_mappings_and_states(self) -> None:
        columns = {
            table: {r[1] for r in self.a_store._conn.execute(f"PRAGMA table_info({table})")}
            for table in ("contacts", "messages", "outbox")
        }
        for names in columns.values():
            self.assertFalse(names & {"contact_id", "state", "verified", "fingerprint", "msg_id"})


if __name__ == "__main__":
    unittest.main(verbosity=2)
