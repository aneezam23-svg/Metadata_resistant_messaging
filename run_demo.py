"""
Real-Time Interactive Demo Launcher for Metadata-Resistant Messaging.

Starts:
1. Python Mailbox Service (SQLite-backed, 4 KiB frames, capability auth, 24h expiry)
2. Local Tor-compatible SOCKS5 Proxy (with pinned .onion mapping)
3. Katzenpost Service Adapter (3-hop mixnet delay simulation)
4. Two pre-provisioned, mutually verified clients: Alice & Bob
   - Mode '--cli' (default for headless/terminal real-time output):
     Runs live real-time message exchange, cover traffic, ACKs, and prints
     every 4 KiB frame and delivery state transition in real time!
   - Mode '--gui':
     Launches two side-by-side Tkinter desktop windows for Alice and Bob.
"""

import argparse
import os
import secrets
import shutil
import time

from client.identity import ContactInfo, create_identity_keys
from client.message_manager import MessageManager
from client.storage import ClientStorage
from client.traffic_scheduler import TrafficScheduler
from client.transports.katzenpost_transport import KatzenpostTransport
from client.transports.tor_transport import TorTransport, start_local_socks5_proxy
from server.katzenpost_service_adapter import start_katzenpost_adapter
from server.mailbox_service import start_mailbox_server

DEMO_ONION_HOST = "mrmdemoaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"


def _provision_demo_clients(demo_dir: str, mailbox_addr: str, socks_port: int):
    alice_db = os.path.join(demo_dir, "alice.db")
    bob_db = os.path.join(demo_dir, "bob.db")

    t = TorTransport("127.0.0.1", socks_port)
    assert t.connect(), "Failed to connect to local SOCKS5 proxy"

    a_mb_id, a_rcap, a_wcap = t.create_mailbox(mailbox_addr)
    b_mb_id, b_rcap, b_wcap = t.create_mailbox(mailbox_addr)

    alice_id = create_identity_keys("Alice", mailbox_addr, a_mb_id, a_rcap, a_wcap)
    bob_id = create_identity_keys("Bob", mailbox_addr, b_mb_id, b_rcap, b_wcap)

    a_store = ClientStorage(alice_db)
    a_store.create_and_store_identity("demo", alice_id)
    a_store.save_contact(
        ContactInfo(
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
    )
    a_store.close()

    b_store = ClientStorage(bob_db)
    b_store.create_and_store_identity("demo", bob_id)
    b_store.save_contact(
        ContactInfo(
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
    )
    b_store.close()
    return alice_db, bob_db


def run_cli_realtime_demo() -> None:
    demo_dir = os.path.join(os.path.dirname(__file__), ".demo_runtime")
    shutil.rmtree(demo_dir, ignore_errors=True)
    os.makedirs(demo_dir, exist_ok=True)

    mb_server, _ = start_mailbox_server(os.path.join(demo_dir, "mailbox.db"))
    mb_port = mb_server.server_address[1]
    mailbox_addr = f"{DEMO_ONION_HOST}:{mb_port}"

    socks_proxy, _ = start_local_socks5_proxy(DEMO_ONION_HOST)
    socks_port = socks_proxy.server_address[1]

    from shared.protocol import OpCode
    hop_trace_active = {"flag": False}

    def _on_hop(hop_name: str, frame_bytes: int, op: OpCode) -> None:
        if hop_trace_active["flag"] and op == OpCode.PUT:
            if hop_name == "Guard Node":
                print("\n--- Live Mixnet Path ---\nAlice", flush=True)
            print(f" ↓\n{hop_name} ({frame_bytes} B)", flush=True)

    kp_adapter, _ = start_katzenpost_adapter(
        mb_server.backend, mix_delay_ms=120.0, on_hop=_on_hop
    )
    kp_port = kp_adapter.server_address[1]

    print("=== Metadata-Resistant Messaging: Real-Time Slot & Mixnet Demo ===", flush=True)
    print(f"Mailbox Service (.onion): {mailbox_addr}", flush=True)
    print(f"Local Tor SOCKS5 Proxy : 127.0.0.1:{socks_port}", flush=True)
    print(f"Katzenpost Mix Adapter : 127.0.0.1:{kp_port}", flush=True)
    print("Provisioning Alice & Bob (RSA-3072 + Encrypted SQLite)...", flush=True)

    alice_db, bob_db = _provision_demo_clients(demo_dir, mailbox_addr, socks_port)

    a_store = ClientStorage(alice_db)
    b_store = ClientStorage(bob_db)
    alice_id = a_store.unlock_identity("demo")
    bob_id = b_store.unlock_identity("demo")
    bob_contact = a_store.list_contacts()[0]

    # Random 0-10 sec wait before entering the eligible outbound pool
    a_mgr = MessageManager(
        a_store,
        alice_id,
        eligibility_min_sec=0.0,
        eligibility_max_sec=10.0,
    )
    b_mgr = MessageManager(b_store, bob_id, eligibility_min_sec=0.0, eligibility_max_sec=0.5)

    slot_counter = {"n": 0}

    def _alice_event(ev_type: str, data: dict) -> None:
        if ev_type == "FRAME_SENT":
            slot_counter["n"] += 1
            kind = "Real" if data["kind"] == "TEXT" else "Dummy"
            extra = f"  [msg={data['msg_id'][:8]}..]" if kind == "Real" else ""
            print(f"Slot {slot_counter['n']} = {kind} ({data['bytes']} B){extra}", flush=True)
            if kind == "Real":
                hop_trace_active["flag"] = False
        elif ev_type == "ACK_RECEIVED":
            print(f"  [ACK] Alice received encrypted ACK for {data['msg_id'][:8]}.. -> Delivered", flush=True)

    def _bob_event(ev_type: str, data: dict) -> None:
        if ev_type == "MESSAGE_RECEIVED":
            print(f" ↓\nBob (Decrypted & Verified: \"{data['text']}\")", flush=True)

    a_mgr.on_event = _alice_event
    b_mgr.on_event = _bob_event

    # Route Alice through the Guard Node + 3 Mix Nodes -> Mailbox -> Bob
    a_sched = TrafficScheduler(
        a_store,
        alice_id,
        a_mgr,
        KatzenpostTransport("127.0.0.1", kp_port),
        send_interval_sec=2.0,
        poll_interval_sec=2.0,
        on_event=_alice_event,
    )
    b_sched = TrafficScheduler(
        b_store,
        bob_id,
        b_mgr,
        TorTransport("127.0.0.1", socks_port),
        send_interval_sec=2.0,
        poll_interval_sec=2.0,
        on_event=_bob_event,
    )

    print("\n--- Pipeline Flow ---", flush=True)
    print("Queued", flush=True)
    print("↓", flush=True)
    print("Random 0-10 sec wait", flush=True)
    print("↓", flush=True)
    print("Put into outbound pool", flush=True)
    print("↓", flush=True)
    print("Take the message that has been eligible longest", flush=True)
    print("↓", flush=True)
    print("Send in a scheduled slot (mixed with Dummy cover traffic)\n", flush=True)

    m1 = a_mgr.queue_text_message(bob_contact, "Msg 1: Metadata-resistant check.")
    m2 = a_mgr.queue_text_message(bob_contact, "Msg 2: Pool randomization test.")
    m3 = a_mgr.queue_text_message(bob_contact, "Msg 3: Mixnet routing check.")
    print(f"Queued 3 messages into outbound pool: {m1[:8]}.., {m2[:8]}.., {m3[:8]}..\n", flush=True)

    # Enable live hop trace once any real message is eligible in the pool
    def _enable_trace_on_real():
        while not a_sched._stop_event.is_set():
            if not hop_trace_active["flag"] and a_sched.real_frames_sent < 3:
                if a_store.fetch_eligible_outbox(time.time()) is not None:
                    hop_trace_active["flag"] = True
            time.sleep(0.1)

    import threading
    threading.Thread(target=_enable_trace_on_real, daemon=True).start()

    a_sched.start()
    b_sched.start()

    # Run until all 3 messages are Delivered
    deadline = time.time() + 90.0
    delivered = False
    while time.time() < deadline:
        msgs = a_store.list_messages(bob_contact.local_id)
        if len(msgs) == 3 and all(m["state"] == "Delivered" for m in msgs):
            delivered = True
            break
        time.sleep(0.3)

    print("\n--- Summary ---", flush=True)
    for m in a_store.list_messages(bob_contact.local_id):
        print(f"  {m['msg_id'][:8]}.. \"{m['text']}\" -> {m['state']}", flush=True)
    print(
        f"Alice Slots Sent    : real={a_sched.real_frames_sent}, dummy={a_sched.dummy_frames_sent}",
        flush=True,
    )

    a_sched.stop()
    b_sched.stop()
    a_store.close()
    b_store.close()
    kp_adapter.shutdown()
    socks_proxy.shutdown()
    mb_server.shutdown()
    assert delivered, "Message was not delivered within deadline"


def run_gui_demo() -> None:
    # Imported here so the terminal demo works on machines without Tkinter.
    try:
        import tkinter as tk

        from client.ui import MessengerApp
    except ImportError as exc:
        raise SystemExit(f"--gui needs Tkinter (e.g. apt install python3-tk): {exc}")

    demo_dir = os.path.join(os.path.dirname(__file__), ".demo_runtime")
    shutil.rmtree(demo_dir, ignore_errors=True)
    os.makedirs(demo_dir, exist_ok=True)

    mb_server, _ = start_mailbox_server(os.path.join(demo_dir, "mailbox.db"))
    mb_port = mb_server.server_address[1]
    mailbox_addr = f"{DEMO_ONION_HOST}:{mb_port}"

    socks_proxy, _ = start_local_socks5_proxy(DEMO_ONION_HOST)
    socks_port = socks_proxy.server_address[1]

    kp_adapter, _ = start_katzenpost_adapter(mb_server.backend, mix_delay_ms=120.0)
    kp_port = kp_adapter.server_address[1]

    alice_db, bob_db = _provision_demo_clients(demo_dir, mailbox_addr, socks_port)

    root = tk.Tk()
    root.geometry("920x620+20+20")
    MessengerApp(
        root,
        alice_db,
        tor_socks_port=socks_port,
        katzenpost_port=kp_port,
        default_mailbox_address=mailbox_addr,
        send_interval_sec=5.0,
        poll_interval_sec=5.0,
        eligibility_min_sec=0.0,
        eligibility_max_sec=10.0,
        auto_passphrase="demo",
    )

    bob_win = tk.Toplevel(root)
    bob_win.geometry("920x620+960+20")
    MessengerApp(
        bob_win,
        bob_db,
        tor_socks_port=socks_port,
        katzenpost_port=kp_port,
        default_mailbox_address=mailbox_addr,
        send_interval_sec=5.0,
        poll_interval_sec=5.0,
        eligibility_min_sec=0.0,
        eligibility_max_sec=10.0,
        auto_passphrase="demo",
    )

    root.mainloop()
    kp_adapter.shutdown()
    socks_proxy.shutdown()
    mb_server.shutdown()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Metadata-Resistant Messaging Real-Time Demo")
    parser.add_argument("--gui", action="store_true", help="Launch Alice & Bob Tkinter windows")
    args = parser.parse_args()
    if args.gui:
        run_gui_demo()
    else:
        run_cli_realtime_demo()
