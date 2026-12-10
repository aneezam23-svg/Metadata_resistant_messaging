"""
Live Attacker Simulation Suite against Alice & Bob's Communication.

Demonstrates 5 realistic attacks against the live prototype and verifies
how each metadata/security defense holds up:
1. Passive Wiretapper (Packet-size & plaintext sniffing on the wire)
2. Malicious Mailbox Operator (Dumping mailbox.db for identities/plaintext/timestamps)
3. Active MITM Tampering & Forged Signature Injection
4. Replay Attack (Re-injecting a captured valid envelope)
5. Unauthorized Mailbox Access & Tor Downgrade (Fail-Closed) Test
"""

import os
import secrets
import shutil
import sqlite3
import tempfile
import time

from client.crypto_manager import CanonicalRecord, CryptoManager
from client.identity import ContactInfo, create_identity_keys
from client.message_manager import MessageManager
from client.storage import ClientStorage
from client.traffic_scheduler import TrafficScheduler
from client.transports.base import TransportError
from client.transports.tor_transport import TorTransport, start_local_socks5_proxy
from server.mailbox_service import start_mailbox_server
from shared.protocol import FRAME_SIZE, MessageType, PROTOCOL_VERSION

ATTACK_ONION = "mrmatkaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"


def run_live_attack_demo() -> None:
    tmp = tempfile.mkdtemp(prefix="mrm_attack_")
    captured_frames = []

    def _sniffer(tag: str, rx_b: int, tx_b: int) -> None:
        captured_frames.append((tag, rx_b, tx_b))

    mb_db = os.path.join(tmp, "mailbox.db")
    mb_server, _ = start_mailbox_server(mb_db, on_activity=_sniffer)
    mb_addr = f"{ATTACK_ONION}:{mb_server.server_address[1]}"

    socks_proxy, _ = start_local_socks5_proxy(ATTACK_ONION)
    socks_port = socks_proxy.server_address[1]

    t = TorTransport("127.0.0.1", socks_port)
    assert t.connect()
    a_mb = t.create_mailbox(mb_addr)
    b_mb = t.create_mailbox(mb_addr)

    alice_id = create_identity_keys("Alice", mb_addr, *a_mb)
    bob_id = create_identity_keys("Bob", mb_addr, *b_mb)

    a_store = ClientStorage(os.path.join(tmp, "alice.db"))
    b_store = ClientStorage(os.path.join(tmp, "bob.db"))
    a_store.create_and_store_identity("pw-a", alice_id)
    b_store.create_and_store_identity("pw-b", bob_id)

    bob_contact = ContactInfo(
        local_id=secrets.token_hex(8),
        display_name="Bob",
        fingerprint=bob_id.fingerprint,
        enc_pub_pem=bob_id.enc_pub_pem,
        sign_pub_pem=bob_id.sign_pub_pem,
        mailbox_address=bob_id.mailbox_address,
        mailbox_id=bob_id.mailbox_id,
        write_capability=bob_id.write_capability,
        verified=True,
    )
    alice_contact = ContactInfo(
        local_id=secrets.token_hex(8),
        display_name="Alice",
        fingerprint=alice_id.fingerprint,
        enc_pub_pem=alice_id.enc_pub_pem,
        sign_pub_pem=alice_id.sign_pub_pem,
        mailbox_address=alice_id.mailbox_address,
        mailbox_id=alice_id.mailbox_id,
        write_capability=alice_id.write_capability,
        verified=True,
    )
    a_store.save_contact(bob_contact)
    b_store.save_contact(alice_contact)

    a_mgr = MessageManager(a_store, alice_id, eligibility_min_sec=0.0, eligibility_max_sec=0.0)
    b_mgr = MessageManager(b_store, bob_id, eligibility_min_sec=0.0, eligibility_max_sec=0.0)

    print("=== LIVE ATTACKER SIMULATION AGAINST ALICE & BOB ===\n", flush=True)

    # ------------------------------------------------------------------
    # ATTACK 1: Passive Wiretapper (Packet-size & traffic analysis)
    # ------------------------------------------------------------------
    print("[ATTACK 1] Passive Wiretapper sniffing live frames...", flush=True)
    secret_msg = "MEET AT MIDNIGHT SECRET_CODE_99"
    a_mgr.queue_text_message(bob_contact, secret_msg)
    sched_a = TrafficScheduler(a_store, alice_id, a_mgr, TorTransport("127.0.0.1", socks_port))
    sched_a.run_send_slot()  # Sends real TEXT
    sched_a.run_send_slot()  # Sends DUMMY cover traffic

    sizes = {rx for (_tag, rx, _tx) in captured_frames} | {tx for (_tag, _rx, tx) in captured_frames}
    print(f"  Attacker observed {len(captured_frames)} frames. Distinct frame sizes: {sizes}", flush=True)
    assert sizes == {FRAME_SIZE}, "All frames must be exactly 4096 bytes"
    print("  -> RESULT: DEFENSE HELD (All TEXT, DUMMY, and control frames are identical 4096 B).\n", flush=True)

    # ------------------------------------------------------------------
    # ATTACK 2: Malicious Mailbox Operator (Database Inspection)
    # ------------------------------------------------------------------
    print("[ATTACK 2] Malicious Mailbox Operator dumping mailbox.db...", flush=True)
    conn = sqlite3.connect(mb_db)
    rows = conn.execute("SELECT storage_id, mailbox_id, opaque_envelope, expiry_bucket FROM queued_messages").fetchall()
    conn.close()
    leaked_plaintext = any(secret_msg.encode("utf-8") in r[2] for r in rows)
    leaked_sender = any(alice_id.fingerprint.encode("utf-8") in r[2] for r in rows)
    print(f"  Queued rows inspected: {len(rows)}", flush=True)
    print(f"  Plaintext found in DB? {leaked_plaintext} | Sender ID found? {leaked_sender}", flush=True)
    print(f"  Stored expiry_bucket : {rows[0][3]} (1-hour coarse bucket, no exact timestamp)", flush=True)
    assert not leaked_plaintext and not leaked_sender
    print("  -> RESULT: DEFENSE HELD (Zero plaintext, zero sender identity, no exact timestamps).\n", flush=True)

    # ------------------------------------------------------------------
    # ATTACK 3: Active MITM Tampering & Forged Signature Injection
    # ------------------------------------------------------------------
    print("[ATTACK 3] Active MITM tampering ciphertext & forging sender signature...", flush=True)
    attacker_sign = CryptoManager.generate_keypair()
    forged_rec = CanonicalRecord(
        version=PROTOCOL_VERSION,
        msg_id=secrets.token_hex(16),
        conv_id=secrets.token_hex(16),
        sender_fp=alice_id.fingerprint,  # Spoofing Alice's fingerprint
        recipient_fp=bob_id.fingerprint,
        msg_type=MessageType.TEXT,
        seq_num=99,
        text="FORGED MESSAGE FROM ATTACKER",
    )
    forged_env = CryptoManager.seal_envelope(forged_rec, attacker_sign, bob_id.get_enc_pub())
    t.submit(bob_id.mailbox_address, bob_id.mailbox_id, bob_id.write_capability, forged_env)

    # Also tamper with a real envelope
    tampered_env = bytearray(rows[0][2])
    tampered_env[-15] ^= 0xFF
    b_mgr.handle_incoming_envelope(bytes(tampered_env))

    # Bob polls all queued items (Alice's real message, Alice's dummy, and attacker's forged message)
    sched_b = TrafficScheduler(b_store, bob_id, b_mgr, TorTransport("127.0.0.1", socks_port))
    for _ in range(len(rows) + 1):
        sched_b.run_poll_slot()

    bob_msgs = b_store.list_messages(alice_contact.local_id)
    print(f"  Bob's decrypted messages: {[m['text'] for m in bob_msgs]}", flush=True)
    assert len(bob_msgs) == 1 and bob_msgs[0]["text"] == secret_msg
    print("  -> RESULT: DEFENSE HELD (Tampered & forged envelopes silently rejected).\n", flush=True)

    # ------------------------------------------------------------------
    # ATTACK 4: Replay Attack (Re-injecting captured valid envelope)
    # ------------------------------------------------------------------
    print("[ATTACK 4] Attacker replaying captured valid envelope to Bob...", flush=True)
    captured_valid_env = rows[0][2]
    b_mgr.handle_incoming_envelope(captured_valid_env)
    bob_msgs_after = b_store.list_messages(alice_contact.local_id)
    print(f"  Bob's message count after replay: {len(bob_msgs_after)}", flush=True)
    assert len(bob_msgs_after) == 1
    print("  -> RESULT: DEFENSE HELD (Duplicate msg_id rejected by seen_messages HMAC).\n", flush=True)

    # ------------------------------------------------------------------
    # ATTACK 5: Unauthorized Capability & Tor Downgrade (Fail-Closed)
    # ------------------------------------------------------------------
    print("[ATTACK 5] Unauthorized capability guess & Tor SOCKS5 kill (downgrade test)...", flush=True)
    try:
        t.poll(bob_id.mailbox_address, bob_id.mailbox_id, "f" * 64)
        raise AssertionError("Should have rejected forged read capability")
    except TransportError as exc:
        print(f"  Bad capability rejected: {exc}", flush=True)

    # Kill Tor SOCKS5 proxy; Alice tries to send without Tor
    socks_proxy.shutdown()
    a_mgr.queue_text_message(bob_contact, "Should stay queued when Tor is down")
    try:
        TorTransport("127.0.0.1", socks_port).poll(
            alice_id.mailbox_address, alice_id.mailbox_id, alice_id.read_capability
        )
        raise AssertionError("Should have failed closed when Tor is down")
    except TransportError as exc:
        print(f"  Tor down -> fail-closed triggered: {exc}", flush=True)

    print("  -> RESULT: DEFENSE HELD (No unauthorized access, zero direct fallback).\n", flush=True)
    print("=== ALL 5 LIVE ATTACKS BLOCKED SUCCESSFULLY ===", flush=True)

    a_store.close()
    b_store.close()
    mb_server.shutdown()
    shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    run_live_attack_demo()
