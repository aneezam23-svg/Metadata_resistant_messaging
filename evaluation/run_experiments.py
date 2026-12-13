"""Section 8 experiments: repeated runs, real timings, results saved to CSV.

Observer vantage point: the mailbox operator, timing every PUT to Bob's mailbox.
Everything runs on one machine, with a local stand-in for Tor and a simulated mixnet.
"""

import argparse
import csv
import os
import random
import statistics as st
import tempfile
import time

from client.identity import ContactInfo, create_identity_keys
from client.message_manager import MessageManager
from client.storage import ClientStorage
from client.traffic_scheduler import TrafficScheduler
from client.transports.katzenpost_transport import KatzenpostTransport
from client.transports.tor_transport import TorTransport, start_local_socks5_proxy
from server.katzenpost_service_adapter import start_katzenpost_adapter
from server.mailbox_service import start_mailbox_server
from shared.protocol import OpCode, unpack_wire_frame

ONION = "mrmeval" + "a" * 49 + ".onion"
MODES = [("Tor baseline", False, False), ("Tor privacy", True, False),
         ("Katzenpost simulation", True, True)]


def correlation(sends, puts, start, end, width):
    n = int((end - start) / width)
    bins = [[0] * n, [0] * n]
    for series, times in zip(bins, (sends, puts)):
        for t in times:
            i = int((t - start) / width)
            if 0 <= i < n:
                series[i] += 1
    try:
        return round(st.correlation(*bins), 3)
    except st.StatisticsError:  # constant series or too few bins
        return "constant rate"


def run(mode, shaped, mixnet, a):
    tmp = tempfile.mkdtemp(prefix="eval_")
    server, _ = start_mailbox_server(os.path.join(tmp, "mb.db"))
    proxy, _ = start_local_socks5_proxy(ONION)
    adapter, _ = start_katzenpost_adapter(server.backend)
    address = f"{ONION}:{server.server_address[1]}"
    tor = lambda: TorTransport("127.0.0.1", proxy.server_address[1])
    make = (lambda: KatzenpostTransport("127.0.0.1", adapter.server_address[1])) if mixnet else tor

    ids = [create_identity_keys(n, address, *tor().create_mailbox(address)) for n in ("Alice", "Bob")]
    stores = [ClientStorage(os.path.join(tmp, f"{i.display_name}.db")) for i in ids]
    contacts = []
    for store, me, peer in zip(stores, ids, ids[::-1]):
        store.create_and_store_identity("pw", me)
        contact = ContactInfo(os.urandom(8).hex(), peer.display_name, peer.fingerprint,
                              peer.enc_pub_pem, peer.sign_pub_pem, address,
                              peer.mailbox_id, peer.write_capability, True)
        store.save_contact(contact)
        contacts.append(contact)

    puts, sizes, handle = [], set(), server.backend.handle_frame

    def observe(frame, now=None):
        _, op, body = unpack_wire_frame(frame)
        if op == OpCode.PUT and body["mailbox_id"] == ids[1].mailbox_id:
            puts.append(time.time())
        response = handle(frame, now)
        sizes.update((len(frame), len(response)))
        return response

    server.backend.handle_frame = observe

    managers = [MessageManager(s, i, 0.0, 10.0 if shaped else 0.0) for s, i in zip(stores, ids)]
    scheds = [TrafficScheduler(s, i, m, make(), a.slot, a.slot, shaped, shaped)
              for s, i, m in zip(stores, ids, managers)]
    wire = lambda: scheds[0].transport.bytes_sent + scheds[0].transport.bytes_received
    start = time.time()
    for s in scheds:
        s.start()

    time.sleep(a.warmup)  # idle period
    idle_bytes, idle_puts, active = wire(), len(puts), time.time()
    sent, done = {}, {}

    def watch(seconds):
        end = time.time() + seconds
        while time.time() < end:
            for m in stores[0].list_messages(contacts[0].local_id):
                if m["state"] == "Delivered":
                    done.setdefault(m["msg_id"], time.time())
            time.sleep(0.2)

    for n in range(a.messages):
        t = time.time()
        sent[managers[0].queue_text_message(contacts[0], f"message {n}")] = t
        watch(random.expovariate(1 / a.gap))  # irregular, like a person typing
    last = time.time()
    while len(done) < len(sent) and time.time() - last < a.drain:
        watch(1)
    end = time.time()
    total, real, dummy = wire(), scheds[0].real_frames_sent, scheds[0].dummy_frames_sent
    for s in scheds:
        s.stop()
    for s in (server, proxy, adapter):
        s.shutdown()
        s.server_close()

    latency = sorted(done[i] - sent[i] for i in done)
    gaps = [y - x for x, y in zip(puts, puts[1:])]
    return {
        "mode": mode, "sent": len(sent), "delivered": len(latency),
        "mean_latency_s": round(st.mean(latency), 2) if latency else "",
        "p95_latency_s": round(latency[max(0, -(-95 * len(latency) // 100) - 1)], 2) if latency else "",
        "idle_bytes_per_hour": int(idle_bytes / a.warmup * 3600),
        "bytes_per_delivered": int(total / len(latency)) if latency else "",
        "real_to_cover": round(real / dummy, 3) if dummy else "no cover",
        "frame_sizes": " ".join(map(str, sorted(sizes))),
        "mean_send_interval_s": round(st.mean(gaps), 2) if gaps else "",
        "stdev_send_interval_s": round(st.pstdev(gaps), 2) if gaps else "",
        "idle_puts_per_min": round(idle_puts / a.warmup * 60, 1),
        "active_puts_per_min": round((len(puts) - idle_puts) / (end - active) * 60, 1),
        "send_arrival_corr": correlation(sent.values(), puts, start, end, a.bin),
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--runs", type=int, default=3)
    p.add_argument("--messages", type=int, default=30)
    p.add_argument("--gap", type=float, default=10.0, help="mean seconds between messages")
    p.add_argument("--slot", type=float, default=5.0)
    p.add_argument("--warmup", type=float, default=60.0)
    p.add_argument("--drain", type=float, default=180.0, help="max wait after last message")
    p.add_argument("--bin", type=float, default=10.0, help="correlation bin, seconds")
    p.add_argument("--out", default="results.csv")
    args = p.parse_args()
    config = {k: v for k, v in vars(args).items() if k != "out"}
    print("Configuration:", config, flush=True)
    rows = []
    for number in range(1, args.runs + 1):
        for mode in MODES:
            row = {"run": number, **run(*mode, args), **config}
            rows.append(row)
            print(f"run {number} | " + " | ".join(f"{k}={row[k]}" for k in list(row)[1:15]), flush=True)
            with open(args.out, "w", newline="") as fh:
                writer = csv.DictWriter(fh, fieldnames=list(row))
                writer.writeheader()
                writer.writerows(rows)
    print("Saved", args.out)
