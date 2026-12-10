# Metadata-Resistant Messaging Prototype

[![Open in GitHub Codespaces](https://github.com/codespaces/badge.svg)](https://codespaces.new/aneezam23-svg/Metadata_resistant_messaging)

A metadata-resistant one-to-one text messaging prototype built in Python. Beyond end-to-end encryption (RSA-3072 + AES-256-GCM + RSA-PSS), it minimizes observable communication metadata using fixed **4 KiB (`4096 B`) frames**, **random `5–30s` outbound pool delays**, **random pool message selection**, **dummy cover traffic**, **delayed ACKs**, **fail-closed Tor SOCKS5 routing**, and a **3-hop Katzenpost mixnet adapter**.

---

## Run Directly in GitHub (Zero Local Setup)

### Option 1: One-Click Cloud Terminal (GitHub Codespaces)
1. Click the **"Open in GitHub Codespaces"** badge above (or click **`<> Code` → `Codespaces` → `Create codespace on main`**).
2. Dependencies install automatically from `requirements.txt`.
3. Run any command in the cloud terminal:
   - `python run_demo.py`
   - `python -m evaluation.attack_demo`
   - `python -m unittest tests/test_acceptance.py -v`
   - `python -m evaluation.run_experiments`

### Option 2: Automated Cloud Run (GitHub Actions)
1. Click the **Actions** tab at the top of this repository.
2. Open **Run Metadata-Resistant Messaging Demo & Tests** to view all live outputs, or click **Run workflow** to execute everything fresh on GitHub's servers.

---

## Quick Start (For Evaluation & Testing)

### 1. Install Dependencies
*(Requires Python 3.10+ with Tkinter included)*
```bash
pip install -r requirements.txt
```

### 2. Run the Real-Time Slot, Pool & Mixnet Demo (Terminal)
```bash
python run_demo.py
```
Demonstrates:
- `Queued -> Random 5-30s wait -> Outbound pool -> Random selection -> Send`
- `Dummy (4096 B)` cover slots mixed with `Real (4096 B)` messages
- Live hop-by-hop routing: `Alice -> Guard Node -> Mix Node 1 -> Mix Node 2 -> Mix Node 3 -> Mailbox -> Bob`
- Encrypted delivery `ACK` and `Delivered` state verification

### 3. Run the Interactive Desktop Chat UI (Alice & Bob)
```bash
python run_demo.py --gui
```
Opens two side-by-side Tkinter windows for Alice and Bob with live `4096 B` traffic & metadata logs, `Tor` / `Katzenpost` transport switching, and `Queued / Submitted / Delivered` states.

### 4. Run the Live Attacker Simulation Suite
```bash
python -m evaluation.attack_demo
```
Simulates 5 live attacks (Passive Wiretapper, Malicious Mailbox Operator, Active MITM Tampering & Forged Signature, Replay Attack, and Unauthorized Capability / Tor Downgrade) and verifies all 5 are blocked.

### 5. Run the Security Acceptance Test Suite
```bash
python -m unittest tests/test_acceptance.py -v
```
Runs all 8 acceptance tests (confidentiality, integrity/signature verification, replay protection, restart recovery, fail-closed Tor, frame uniformity, input bounds, and Katzenpost delivery).

### 6. Run the Performance & Timing-Correlation Benchmark
```bash
python -m evaluation.run_experiments
```
Compares Tor Baseline (no shaping), Tor Privacy Mode (shaped), and Katzenpost Mode (mixnet) across latency, bandwidth, real-to-cover ratio, and timing correlation.

---

## Project Structure
- `shared/` — `protocol.py` (4 KiB framing, 1 KiB text limit), `validation.py`
- `client/` — `ui.py`, `identity.py`, `crypto_manager.py`, `storage.py`, `message_manager.py`, `traffic_scheduler.py`, `transports/` (`base.py`, `tor_transport.py`, `katzenpost_transport.py`)
- `server/` — `mailbox_service.py` (blind SQLite mailbox with capability hashes & 24h expiry buckets), `katzenpost_service_adapter.py`
- `tests/` — `test_acceptance.py`
- `evaluation/` — `attack_demo.py`, `run_experiments.py`
- `VIVA_QA.md` — Design & threat-model Q&A
