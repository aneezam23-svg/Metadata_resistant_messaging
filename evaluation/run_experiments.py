"""
Evaluation Harness & Timing-Correlation Analysis (Section 8, Section 6.2, 6.3).

Compares three configurations on controlled workloads:
1. Tor Baseline (shaping disabled)
2. Tor Privacy Mode (4 KiB frames, scheduled slots, random eligibility, cover traffic)
3. Katzenpost Mode (mixnet adapter with 3-hop mix delay + scheduled polling)

Measures:
- Mean & 95th-percentile delivery latency
- Idle bytes per hour (extrapolated from measured run)
- Bytes per delivered real message
- Real-to-cover traffic ratio
- Timing correlation (Pearson r between send-click timestamps and observed mailbox arrivals)
"""

import math
import os
import secrets
import shutil
import tempfile
import time
from typing import List, Tuple

from client.identity import ContactInfo, create_identity_keys
from client.message_manager import MessageManager
from client.storage import ClientStorage
from client.traffic_scheduler import TrafficScheduler
from client.transports.katzenpost_transport import KatzenpostTransport
from client.transports.tor_transport import TorTransport, start_local_socks5_proxy
from server.katzenpost_service_adapter import start_katzenpost_adapter
from server.mailbox_service import start_mailbox_server
from shared.protocol import FRAME_SIZE

EVAL_ONION = "mrmevalaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"


def _pearson(xs: List[float], ys: List[float]) -> float:
    n = min(len(xs), len(ys))
    if n < 2:
        return 0.0
    xs, ys = xs[:n], ys[:n]
    mx = sum(xs) / n
    my = sum(ys) / n
    num = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    denx = math.sqrt(sum((x - mx) ** 2 for x in xs))
    deny = math.sqrt(sum((y - my) ** 2 for y in ys))
    if denx == 0 or deny == 0:
        return 0.0
    return num / (denx * deny)


def run_mode(mode_name: str, shaping: bool, use_katzenpost: bool, num_messages: int = 5) -> dict:
    tmp = tempfile.mkdtemp(prefix=f"eval_{mode_name}_")
    arrival_times: List[float] = []

    def _on_srv(_tag: str, _rx: int, _tx: int) -> None:
        arrival_times.append(time.time())

    mb_server, _ = start_mailbox_server(os.path.join(tmp, "mb.db"), on_activity=_on_srv)
    mb_addr = f"{EVAL_ONION}:{mb_server.server_address[1]}"
    socks_proxy, _ = start_local_socks5_proxy(EVAL_ONION)
    socks_port = socks_proxy.server_address[1]
    kp_adapter, _ = start_katzenpost_adapter(mb_server.backend, mix_delay_ms=120.0)
    kp_port = kp_adapter.server_address[1]

    t_init = TorTransport("127.0.0.1", socks_port)
    t_init.connect()
    a_mb = t_init.create_mailbox(mb_addr)
    b_mb = t_init.create_mailbox(mb_addr)

    alice_id = create_identity_keys("Alice", mb_addr, *a_mb)
    bob_id = create_identity_keys("Bob", mb_addr, *b_mb)

    a_store = ClientStorage(os.path.join(tmp, "a.db"))
    b_store = ClientStorage(os.path.join(tmp, "b.db"))
    a_store.create_and_store_identity("pw", alice_id)
    b_store.create_and_store_identity("pw", bob_id)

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

    elig_max = 1.0 if shaping else 0.0
    slot_sec = 0.8 if shaping else 0.15

    a_mgr = MessageManager(a_store, alice_id, eligibility_max_sec=elig_max)
    b_mgr = MessageManager(b_store, bob_id, eligibility_max_sec=elig_max)

    if use_katzenpost:
        ta = KatzenpostTransport("127.0.0.1", kp_port)
        tb = KatzenpostTransport("127.0.0.1", kp_port)
    else:
        ta = TorTransport("127.0.0.1", socks_port)
        tb = TorTransport("127.0.0.1", socks_port)

    sa = TrafficScheduler(
        a_store,
        alice_id,
        a_mgr,
        ta,
        send_interval_sec=slot_sec,
        poll_interval_sec=slot_sec,
        shaping_enabled=shaping,
        cover_traffic_enabled=shaping,
    )
    sb = TrafficScheduler(
        b_store,
        bob_id,
        b_mgr,
        tb,
        send_interval_sec=slot_sec,
        poll_interval_sec=slot_sec,
        shaping_enabled=shaping,
        cover_traffic_enabled=shaping,
    )

    t0 = time.time()
    sa.start()
    sb.start()

    # Measure idle period first (2s)
    time.sleep(2.0)
    idle_bytes = ta.bytes_sent + ta.bytes_received
    idle_bph = (idle_bytes / 2.0) * 3600.0

    send_times: List[float] = []
    latencies: List[float] = []
    for i in range(num_messages):
        st = time.time()
        send_times.append(st)
        msg_id = a_mgr.queue_text_message(bob_contact, f"Eval msg {i}")
        # Wait for delivery
        while time.time() - st < 15.0:
            rows = a_store.list_messages(bob_contact.local_id)
            match = [r for r in rows if r["msg_id"] == msg_id]
            if match and match[0]["state"] == "Delivered":
                latencies.append(time.time() - st)
                break
            time.sleep(0.1)
        time.sleep(0.4)

    sa.stop()
    sb.stop()
    a_store.close()
    b_store.close()
    kp_adapter.shutdown()
    socks_proxy.shutdown()
    mb_server.shutdown()
    shutil.rmtree(tmp, ignore_errors=True)

    lat_sorted = sorted(latencies)
    mean_lat = sum(latencies) / len(latencies) if latencies else 0.0
    p95_idx = min(len(lat_sorted) - 1, int(0.95 * len(lat_sorted))) if lat_sorted else 0
    p95_lat = lat_sorted[p95_idx] if lat_sorted else 0.0

    total_bytes = ta.bytes_sent + ta.bytes_received
    bytes_per_real = total_bytes / max(1, len(latencies))
    cover_cnt = max(1, sa.dummy_frames_sent)
    real_to_cover = sa.real_frames_sent / cover_cnt

    # Measure timing correlation using binned traffic rates (1.0s bins):
    # Compares user send-click rate vs. observed server arrival rate.
    end_t = max(arrival_times) if arrival_times else time.time()
    num_bins = max(2, int((end_t - t0) / 1.0) + 1)
    user_bins = [0.0] * num_bins
    srv_bins = [0.0] * num_bins
    for st in send_times:
        idx = min(num_bins - 1, max(0, int(st - t0)))
        user_bins[idx] += 1.0
    for at in arrival_times:
        idx = min(num_bins - 1, max(0, int(at - t0)))
        srv_bins[idx] += 1.0

    return {
        "mode": mode_name,
        "delivered": f"{len(latencies)}/{num_messages}",
        "mean_latency_s": round(mean_lat, 3),
        "p95_latency_s": round(p95_lat, 3),
        "idle_mib_per_hr": round(idle_bph / (1024 * 1024), 2),
        "bytes_per_real_msg": int(bytes_per_real),
        "real_to_cover": round(real_to_cover, 2),
        "send_arrival_corr": round(_pearson(user_bins, srv_bins), 3),
    }


if __name__ == "__main__":
    print("Running Metadata-Resistant Messaging Evaluation Harness...\n", flush=True)
    results = [
        run_mode("Tor Baseline (No Shaping)", shaping=False, use_katzenpost=False),
        run_mode("Tor Privacy Mode (Shaped)", shaping=True, use_katzenpost=False),
        run_mode("Katzenpost Mode (Mixnet)", shaping=True, use_katzenpost=True),
    ]
    header = (
        f"{'Mode':<28} | {'Deliv':<6} | {'Mean(s)':<7} | {'P95(s)':<7} | "
        f"{'Idle MiB/h':<10} | {'B/RealMsg':<10} | {'Real:Cover':<10} | {'Corr(r)':<7}"
    )
    print(header)
    print("-" * len(header))
    for r in results:
        print(
            f"{r['mode']:<28} | {r['delivered']:<6} | {r['mean_latency_s']:<7} | "
            f"{r['p95_latency_s']:<7} | {r['idle_mib_per_hr']:<10} | "
            f"{r['bytes_per_real_msg']:<10} | {r['real_to_cover']:<10} | {r['send_arrival_corr']:<7}"
        )
