"""
Tkinter desktop interface (Section 2, Section 1.1 & 1.4).

Features:
- Identity creation & passphrase unlock
- Contact invitation export/import & fingerprint verification
- Conversation view with Queued / Submitted / Delivered states
- Transport mode selector (Tor SOCKS5 vs Katzenpost Mixnet) & connectivity indicator
- Real-time traffic-shaping & 4 KiB frame telemetry monitor
- Deliberately omits typing indicators, online presence, and automatic read receipts
- Thread-safe UI updates via queue.Queue + root.after()
"""

import queue
import secrets
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, simpledialog, ttk
from typing import Dict, Optional

from client.identity import (
    ContactInfo,
    LocalIdentity,
    create_identity_keys,
    export_invitation,
    format_fingerprint_blocks,
    parse_invitation,
)
from client.message_manager import MessageManager
from client.storage import ClientStorage
from client.traffic_scheduler import TrafficScheduler
from client.transports.katzenpost_transport import KatzenpostTransport
from client.transports.tor_transport import TorTransport
from shared.protocol import MAX_TEXT_BYTES


class MessengerApp:
    """Tkinter desktop client for Metadata-Resistant Messaging."""

    def __init__(
        self,
        root: tk.Tk,
        db_path: str,
        tor_socks_host: str = "127.0.0.1",
        tor_socks_port: int = 9050,
        katzenpost_host: str = "127.0.0.1",
        katzenpost_port: int = 9060,
        default_mailbox_address: str = "127.0.0.1:9001",
        allow_local_demo: bool = False,
        send_interval_sec: float = 5.0,
        poll_interval_sec: float = 5.0,
        eligibility_min_sec: float = 0.0,
        eligibility_max_sec: float = 10.0,
        auto_passphrase: Optional[str] = None,
    ):
        self.root = root
        self.db_path = db_path
        self.tor_socks_host = tor_socks_host
        self.tor_socks_port = tor_socks_port
        self.katzenpost_host = katzenpost_host
        self.katzenpost_port = katzenpost_port
        self.default_mailbox_address = default_mailbox_address
        self.allow_local_demo = allow_local_demo
        self.send_interval_sec = send_interval_sec
        self.poll_interval_sec = poll_interval_sec
        self.eligibility_min_sec = eligibility_min_sec
        self.eligibility_max_sec = eligibility_max_sec

        self.storage = ClientStorage(db_path)
        self.identity: Optional[LocalIdentity] = None
        self.msg_mgr: Optional[MessageManager] = None
        self.scheduler: Optional[TrafficScheduler] = None
        self.transport_mode = tk.StringVar(value="Tor")
        self.selected_contact_id: Optional[str] = None
        self.contacts_cache: Dict[str, ContactInfo] = {}

        self.ui_queue: queue.Queue = queue.Queue()
        self.jobs: queue.Queue = queue.Queue()
        threading.Thread(target=self._worker, daemon=True).start()

        self.root.title("Metadata-Resistant Messenger")
        self.root.geometry("920x620")
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        self._build_ui()
        self.root.after(100, self._process_ui_queue)

        if auto_passphrase is not None and self.storage.has_identity():
            self.root.after(150, lambda: self._unlock_with_passphrase(auto_passphrase))
        else:
            self.root.after(150, self._prompt_identity_setup_or_unlock)

    def _build_ui(self) -> None:
        # Top bar: identity, transport selector, connectivity status
        top = ttk.Frame(self.root, padding=8)
        top.pack(fill=tk.X)

        self.lbl_identity = ttk.Label(top, text="Identity: Locked", font=("Segoe UI", 10, "bold"))
        self.lbl_identity.pack(side=tk.LEFT)

        self.lbl_status = ttk.Label(top, text="● Disconnected", foreground="red")
        self.lbl_status.pack(side=tk.RIGHT, padx=(10, 0))

        self.cmb_transport = ttk.Combobox(
            top,
            textvariable=self.transport_mode,
            values=["Tor", "Katzenpost"],  # Katzenpost is a local simulation
            state="readonly",
            width=12,
        )
        self.cmb_transport.pack(side=tk.RIGHT)
        ttk.Label(top, text="Transport:").pack(side=tk.RIGHT, padx=(10, 4))
        self.cmb_transport.bind("<<ComboboxSelected>>", lambda _e: self._switch_transport())

        ttk.Button(top, text="Export Invite", command=self._export_invite).pack(
            side=tk.RIGHT, padx=4
        )
        ttk.Button(top, text="Import Invite", command=self._import_invite).pack(
            side=tk.RIGHT, padx=4
        )

        # Main split: Left contacts, Center chat, Right real-time metadata monitor
        paned = ttk.PanedWindow(self.root, orient=tk.HORIZONTAL)
        paned.pack(fill=tk.BOTH, expand=True, padx=8, pady=(0, 8))

        # Left: Contacts
        left = ttk.Frame(paned, width=200)
        paned.add(left, weight=0)
        ttk.Label(left, text="Verified Contacts", font=("Segoe UI", 9, "bold")).pack(
            anchor=tk.W, pady=(0, 4)
        )
        self.lst_contacts = tk.Listbox(left, height=20, width=24)
        self.lst_contacts.pack(fill=tk.BOTH, expand=True)
        self.lst_contacts.bind("<<ListboxSelect>>", lambda _e: self._on_select_contact())
        ttk.Button(left, text="Verify Fingerprint", command=self._verify_selected_contact).pack(
            fill=tk.X, pady=(4, 0)
        )

        # Center: Conversation
        center = ttk.Frame(paned, width=420)
        paned.add(center, weight=2)
        self.lbl_chat_header = ttk.Label(
            center, text="Select a contact", font=("Segoe UI", 9, "bold")
        )
        self.lbl_chat_header.pack(anchor=tk.W, pady=(0, 4))

        self.txt_chat = scrolledtext.ScrolledText(center, state=tk.DISABLED, wrap=tk.WORD)
        self.txt_chat.pack(fill=tk.BOTH, expand=True)

        send_bar = ttk.Frame(center)
        send_bar.pack(fill=tk.X, pady=(6, 0))
        self.ent_message = ttk.Entry(send_bar)
        self.ent_message.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 6))
        self.ent_message.bind("<Return>", lambda _e: self._send_message())
        ttk.Button(send_bar, text="Send (1 KiB max)", command=self._send_message).pack(
            side=tk.RIGHT
        )

        # Right: Real-time Metadata & Traffic Shaping Monitor
        right = ttk.Frame(paned, width=260)
        paned.add(right, weight=1)
        ttk.Label(
            right, text="Real-Time Traffic & Metadata Log", font=("Segoe UI", 9, "bold")
        ).pack(anchor=tk.W, pady=(0, 4))
        self.lbl_stats = ttk.Label(
            right,
            text="Real: 0 | ACK: 0 | Dummy: 0 | Polls: 0",
            font=("Consolas", 8),
        )
        self.lbl_stats.pack(anchor=tk.W, pady=(0, 4))
        self.txt_log = scrolledtext.ScrolledText(
            right, state=tk.DISABLED, wrap=tk.WORD, font=("Consolas", 8)
        )
        self.txt_log.pack(fill=tk.BOTH, expand=True)

    def _worker(self) -> None:
        """Runs key and network operations off the interface thread."""
        while True:
            job = self.jobs.get()
            try:
                job()
            except Exception as exc:
                self.ui_queue.put(("CALL", {"fn": lambda e=exc: messagebox.showerror("Error", str(e))}))

    def _enqueue_event(self, event_type: str, data: dict) -> None:
        self.ui_queue.put((event_type, data))

    def _append_log(self, line: str) -> None:
        self.txt_log.configure(state=tk.NORMAL)
        ts = time.strftime("%H:%M:%S")
        self.txt_log.insert(tk.END, f"[{ts}] {line}\n")
        self.txt_log.see(tk.END)
        self.txt_log.configure(state=tk.DISABLED)

    def _process_ui_queue(self) -> None:
        try:
            while True:
                ev_type, data = self.ui_queue.get_nowait()
                if ev_type == "CALL":
                    data["fn"]()
                elif ev_type == "FRAME_SENT":
                    self._append_log(
                        f"TX {data['kind']} 4096B via {data['transport']}"
                    )
                    if data["kind"] == "TEXT":
                        self._refresh_chat()  # show Queued -> Submitted
                elif ev_type in ("MESSAGE_EXPIRED", "MESSAGE_FAILED"):
                    self._refresh_chat()
                elif ev_type == "POLL_RESULT":
                    if data["status"] == "ENVELOPE":
                        self._append_log(f"RX ENVELOPE 4096B via {data['transport']}")
                    else:
                        self._append_log(f"RX EMPTY_PAD 4096B via {data['transport']}")
                elif ev_type == "MESSAGE_QUEUED":
                    self._append_log(f"QUEUED msg={data['msg_id'][:8]}.. delay={data['delay_sec']}s")
                    self._refresh_chat()
                elif ev_type == "MESSAGE_RECEIVED":
                    self._append_log(f"RECV TEXT from {data['from']}")
                    self._refresh_chat()
                elif ev_type == "ACK_RECEIVED":
                    self._append_log(f"DELIVERED ack msg={data['msg_id'][:8]}..")
                    self._refresh_chat()
                elif ev_type == "TRANSPORT_ERROR":
                    self.lbl_status.configure(text="● Disconnected (Fail-Closed)", foreground="red")
                    self._append_log(f"ERR {data['error'][:70]}")
                elif ev_type == "ENVELOPE_REJECTED":
                    self._append_log(f"REJECTED {data['reason']}")
                elif ev_type == "DUMMY_RECEIVED":
                    self._append_log(f"RX DUMMY discarded ({data['from']})")

                if self.scheduler:
                    self.lbl_stats.configure(
                        text=(
                            f"Real: {self.scheduler.real_frames_sent} | "
                            f"ACK: {self.scheduler.ack_frames_sent} | "
                            f"Dummy: {self.scheduler.dummy_frames_sent} | "
                            f"Polls: {self.scheduler.polls_completed}"
                        )
                    )
                    if self.scheduler.transport.is_connected():
                        self.lbl_status.configure(
                            text=f"● Connected ({self.scheduler.transport.name})",
                            foreground="green",
                        )
        except queue.Empty:
            pass
        self.root.after(150, self._process_ui_queue)

    def _make_transport(self):
        mode = self.transport_mode.get()
        if mode == "Katzenpost":
            return KatzenpostTransport(self.katzenpost_host, self.katzenpost_port)
        return TorTransport(
            self.tor_socks_host,
            self.tor_socks_port,
            allow_local_demo=self.allow_local_demo,
        )

    def _switch_transport(self) -> None:
        if not self.scheduler:
            return
        transport = self._make_transport()
        mode = self.transport_mode.get()

        def job():
            transport.connect()
            self.scheduler.set_transport(transport)
            self.storage.save_setting("transport", mode)

        self.jobs.put(job)

    def _prompt_identity_setup_or_unlock(self) -> None:
        if self.storage.has_identity():
            pw = simpledialog.askstring(
                "Unlock Identity", "Enter passphrase to unlock local identity:", show="*"
            )
            if pw is None:
                self.root.destroy()
                return
            self._unlock_with_passphrase(pw)
        else:
            name = simpledialog.askstring("Create Identity", "Enter local display name:")
            pw = simpledialog.askstring("Create Identity", "Set storage passphrase:", show="*")
            if not name or not pw:
                self.root.destroy()
                return
            transport = self._make_transport()

            def create():
                if not transport.connect():
                    raise RuntimeError("Cannot connect to transport to create mailbox.")
                caps = transport.create_mailbox(self.default_mailbox_address)
                ident = create_identity_keys(name, self.default_mailbox_address, *caps)
                self.storage.create_and_store_identity(pw, ident)
                self.ui_queue.put(("CALL", {"fn": lambda: self._start_session(ident)}))

            self.jobs.put(create)

    def _unlock_with_passphrase(self, pw: str) -> None:
        def unlock():
            ident = self.storage.unlock_identity(pw)
            self.ui_queue.put(("CALL", {"fn": lambda: self._start_session(ident)}))

        self.jobs.put(unlock)

    def _start_session(self, ident: LocalIdentity) -> None:
        self.identity = ident
        self.root.title(f"Metadata-Resistant Messenger — {ident.display_name}")
        self.lbl_identity.configure(
            text=f"{ident.display_name} (FP: {ident.fingerprint[:12]}...)"
        )
        self.msg_mgr = MessageManager(
            self.storage,
            ident,
            eligibility_min_sec=self.eligibility_min_sec,
            eligibility_max_sec=self.eligibility_max_sec,
            on_event=self._enqueue_event,
        )
        self.transport_mode.set(self.storage.get_setting("transport", "Tor"))
        transport = self._make_transport()
        self.scheduler = TrafficScheduler(
            self.storage,
            ident,
            self.msg_mgr,
            transport,
            send_interval_sec=self.send_interval_sec,
            poll_interval_sec=self.poll_interval_sec,
            on_event=self._enqueue_event,
        )
        self.jobs.put(self.scheduler.start)
        self._refresh_contacts()

    def _refresh_contacts(self) -> None:
        self.lst_contacts.delete(0, tk.END)
        self.contacts_cache.clear()
        for c in self.storage.list_contacts():
            self.contacts_cache[c.local_id] = c
            badge = "✓" if c.verified else "?"
            self.lst_contacts.insert(tk.END, f"[{badge}] {c.display_name} ({c.local_id[:6]})")
        if self.contacts_cache and self.selected_contact_id is None:
            self.lst_contacts.selection_set(0)
            self._on_select_contact()

    def _on_select_contact(self) -> None:
        sel = self.lst_contacts.curselection()
        if not sel:
            return
        contacts = list(self.contacts_cache.values())
        if sel[0] >= len(contacts):
            return
        c = contacts[sel[0]]
        self.selected_contact_id = c.local_id
        self.lbl_chat_header.configure(
            text=f"Chat with {c.display_name} — {'Verified' if c.verified else 'UNVERIFIED'}"
        )
        self._refresh_chat()

    def _refresh_chat(self) -> None:
        if not self.selected_contact_id:
            return
        msgs = self.storage.list_messages(self.selected_contact_id)
        self.txt_chat.configure(state=tk.NORMAL)
        self.txt_chat.delete("1.0", tk.END)
        for m in msgs:
            prefix = "You" if m["direction"] == "out" else "Peer"
            state_str = f" [{m['state']}]" if m["direction"] == "out" else ""
            self.txt_chat.insert(tk.END, f"{prefix}: {m['text']}{state_str}\n")
        self.txt_chat.see(tk.END)
        self.txt_chat.configure(state=tk.DISABLED)

    def _send_message(self) -> None:
        if not self.msg_mgr or not self.selected_contact_id:
            return
        text = self.ent_message.get().strip()
        if not text:
            return
        if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
            messagebox.showwarning("Too Long", f"Message exceeds {MAX_TEXT_BYTES} bytes.")
            return
        contact = self.contacts_cache.get(self.selected_contact_id)
        if not contact:
            return
        if not contact.verified:
            messagebox.showwarning("Unverified", "Verify contact fingerprint before messaging.")
            return
        self.ent_message.delete(0, tk.END)
        self.jobs.put(lambda: self.msg_mgr.queue_text_message(contact, text))

    def _export_invite(self) -> None:
        if not self.identity:
            return
        path = filedialog.asksaveasfilename(
            title="Export Invitation", defaultextension=".json", parent=self.root
        )
        if path:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(export_invitation(self.identity))

    def _import_invite(self) -> None:
        path = filedialog.askopenfilename(title="Import Invitation", parent=self.root)
        if not path:
            return
        label = simpledialog.askstring("Contact", "Local name for this contact:", parent=self.root)
        if not label:
            return
        try:
            with open(path, encoding="utf-8") as fh:
                raw = fh.read(16384)
            data = parse_invitation(raw)
            c = ContactInfo(
                local_id=secrets.token_hex(8),
                display_name=label,
                fingerprint=data["fingerprint"],
                enc_pub_pem=data["enc_pub_pem"].encode("utf-8"),
                sign_pub_pem=data["sign_pub_pem"].encode("utf-8"),
                mailbox_address=data["mailbox_address"],
                mailbox_id=data["mailbox_id"],
                write_capability=data["write_capability"],
                verified=False,
            )
            self.storage.save_contact(c)
            self._refresh_contacts()
        except Exception as exc:
            messagebox.showerror("Invalid Invitation", str(exc))

    def _verify_selected_contact(self) -> None:
        if not self.selected_contact_id:
            return
        c = self.contacts_cache.get(self.selected_contact_id)
        if not c:
            return
        ok = messagebox.askyesno(
            "Verify Fingerprint",
            f"Confirm fingerprint for {c.display_name}:\n\n{format_fingerprint_blocks(c.fingerprint)}",
        )
        if ok:
            self.storage.set_contact_verified(c.fingerprint, True)
            self._refresh_contacts()
            self._on_select_contact()

    def _on_close(self) -> None:
        if self.scheduler:
            self.scheduler.stop()
        self.storage.close()
        self.root.destroy()


def main() -> None:
    import argparse

    p = argparse.ArgumentParser(description="Messenger client (Tor)")
    p.add_argument("--db", required=True)
    p.add_argument("--mailbox", required=True, help="address.onion:port")
    p.add_argument("--socks-port", type=int, default=9050)
    a = p.parse_args()
    root = tk.Tk()
    MessengerApp(root, a.db, tor_socks_port=a.socks_port, default_mailbox_address=a.mailbox)
    root.mainloop()


if __name__ == "__main__":
    main()
