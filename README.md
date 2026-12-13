# Metadata-Resistant Messaging Prototype

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/aneezam23-svg/Metadata_resistant_messaging)

A metadata-resistant one-to-one text messaging prototype built in Python. Beyond end-to-end encryption (RSA-3072 + AES-256-GCM + RSA-PSS), it minimizes observable communication metadata using fixed **4 KiB (`4096 B`) frames**, **random `0–10s` outbound pool delays**, **dummy cover traffic**, **delayed ACKs**, **fail-closed Tor SOCKS5 routing**, and a **locally simulated** Katzenpost path.

> **Status:** this is the Tor prototype. Katzenpost integration is **unfinished**: no official thin client, daemon or pinned versions; the adapter only simulates mix delays locally.

---

## For reviewers: run it in your browser (nothing to install or download)

You only need a free GitHub account.

1. Click the green **Code** button, then the **Codespaces** tab, then **Create codespace on main** (or click the badge above). Wait 1-2 minutes while it builds.
2. In the **Ports** tab at the bottom, find port **6080** (Desktop) and click the globe icon. A new browser tab opens with a desktop. Click **Connect** and enter the password `vscode`.
3. Go back to the Codespaces tab and run in the **Terminal**:
   ```bash
   python run_demo.py --gui
   ```
   Two live windows (Alice and Bob) appear in the desktop tab. Send a message from one and watch the traffic log on the right.

No desktop needed? The same terminal can run the other commands:

| What | Command |
|---|---|
| Terminal demo (slots, cover traffic, ACKs) | `python run_demo.py` |
| Five live attack simulations | `python -m evaluation.attack_demo` |
| Security acceptance tests | `python -m unittest tests/test_acceptance.py -v` |
| Performance and timing-correlation benchmark | `python -m evaluation.run_experiments` |

**Without logging in:** open the **Actions** tab, then **Run Metadata-Resistant Messaging Demo & Tests**, to read the output of the latest automated run (demo, attack simulation and tests). Click **Run workflow** to run it again (needs a GitHub login).

---

## Quick Start (local machine)

### 1. Install Dependencies
*(Requires Python 3.10+ with Tkinter included)*
```bash
pip install -r requirements.txt
```

### 2. Run the Real-Time Slot and Pool Demo (Terminal)
```bash
python run_demo.py
```
Demonstrates:
- `Queued -> Random 0-10s wait -> Outbound pool -> Oldest eligible -> Send`
- `Dummy (4096 B)` cover slots mixed with `Real (4096 B)` messages
- Simulated hop-by-hop routing (`Alice -> Guard Node -> Mix Node 1 -> Mix Node 2 -> Mix Node 3 -> Mailbox -> Bob`). The hops are a local simulation, not a real mix network
- Encrypted delivery `ACK` and `Delivered` state verification

### 3. Run the Interactive Desktop Chat UI (Alice & Bob)
```bash
python run_demo.py --gui
```
Opens two side-by-side Tkinter windows for Alice and Bob with live `4096 B` traffic and metadata logs, `Tor` / `Katzenpost (simulated)` transport switching, and `Queued / Submitted / Delivered` states.

### 4. Run the Live Attacker Simulation Suite
```bash
python -m evaluation.attack_demo
```
Simulates 5 live attacks (Passive Wiretapper, Malicious Mailbox Operator, Active MITM Tampering & Forged Signature, Replay Attack, and Unauthorized Capability / Tor Downgrade) and verifies all 5 are blocked in this lab setup.

### 5. Run the Security Acceptance Test Suite
```bash
python -m unittest tests/test_acceptance.py -v
```
Runs the acceptance tests (confidentiality, integrity/signature verification, replay protection, restart recovery, fail-closed Tor, frame uniformity, input bounds, and simulated-mixnet delivery).

### 6. Run the Performance & Timing-Correlation Benchmark
```bash
python -m evaluation.run_experiments
```
Compares Tor Baseline (no shaping), Tor Privacy Mode (shaped), and the simulated mixnet mode across latency, bandwidth, real-to-cover ratio, and timing correlation.

---

## Project Structure
- `shared/` — `protocol.py` (4 KiB framing, 1 KiB text limit), `validation.py`
- `client/` — `ui.py`, `identity.py`, `crypto_manager.py`, `storage.py`, `message_manager.py`, `traffic_scheduler.py`, `transports/` (`base.py`, `tor_transport.py`, `katzenpost_transport.py`)
- `server/` — `mailbox_service.py` (blind SQLite mailbox with capability hashes & 24h expiry buckets), `katzenpost_service_adapter.py`
- `tests/` — `test_acceptance.py`
- `evaluation/` — `attack_demo.py`, `run_experiments.py`

## Separate-process deployment (Tor)
1. Add to `torrc`: `HiddenServiceDir /var/lib/tor/mrm/` and `HiddenServicePort 9001 127.0.0.1:9001`
2. Server: `python -m server.mailbox_service`
3. Each client: `python -m client.ui --db alice.db --mailbox <address>.onion:9001`

## Limitations
Single-machine demos do not show real anonymity: the demo "Tor" is a local stand-in proxy and the Katzenpost path is simulated. Traffic correlation, mailbox linkability, session start/stop leakage, cover-traffic cost, denial of service and the lack of forward secrecy remain.
