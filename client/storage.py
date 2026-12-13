"""
Encrypted client SQLite storage (Section 6).

Tables:
- identity: public keys, encrypted private-key blob, salt & scrypt KDF settings
- contacts: local random ID, encrypted invitation, label, verification state
- messages: local random ID, encrypted text, contact mapping, delivery state
- outbox: opaque encrypted envelope, protected destination & retry info
- seen_messages: locally keyed digest of sender and message ID, retention bound
- settings: transport selection, encrypted capabilities & config

SQLite does not encrypt its database by default. Sensitive values are encrypted
with AES-256-GCM before insertion using a random 256-bit storage key protected by
an scrypt-derived key. Unique nonces and record-bound AAD are used on every field.
"""

import hashlib
import hmac
import json
import os
import sqlite3
import threading
from contextlib import contextmanager
from typing import Any, Dict, List, Optional

from Crypto.Cipher import AES
from Crypto.Protocol.KDF import scrypt
from Crypto.Random import get_random_bytes

from client.identity import ContactInfo, LocalIdentity

# Calibrated scrypt parameters (N=2^14, r=8, p=1) for interactive desktop unlock
SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
STORAGE_KEY_BYTES = 32


class ClientStorage:
    """Thread-safe encrypted SQLite storage for a single client instance."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(db_path)), exist_ok=True)
        self._lock = threading.RLock()
        self._depth = 0
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._storage_key: Optional[bytes] = None
        self._seen_hmac_key: Optional[bytes] = None
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock, self._conn:
            self._conn.executescript(
                """
                PRAGMA journal_mode=WAL;
                CREATE TABLE IF NOT EXISTS identity (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    salt BLOB NOT NULL,
                    kdf_n INTEGER NOT NULL,
                    kdf_r INTEGER NOT NULL,
                    kdf_p INTEGER NOT NULL,
                    wrapped_storage_key BLOB NOT NULL,
                    storage_key_nonce BLOB NOT NULL,
                    storage_key_tag BLOB NOT NULL,
                    enc_pub_pem BLOB NOT NULL,
                    sign_pub_pem BLOB NOT NULL,
                    fingerprint TEXT NOT NULL,
                    encrypted_secret_blob BLOB NOT NULL,
                    secret_nonce BLOB NOT NULL,
                    secret_tag BLOB NOT NULL
                );
                CREATE TABLE IF NOT EXISTS contacts (
                    local_id TEXT PRIMARY KEY, fp_digest TEXT UNIQUE NOT NULL,
                    blob BLOB NOT NULL, nonce BLOB NOT NULL, tag BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS messages (
                    local_id TEXT PRIMARY KEY,
                    blob BLOB NOT NULL, nonce BLOB NOT NULL, tag BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS outbox (
                    local_id TEXT PRIMARY KEY, opaque_envelope BLOB NOT NULL,
                    blob BLOB NOT NULL, nonce BLOB NOT NULL, tag BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS seen_messages (
                    keyed_digest TEXT PRIMARY KEY,
                    expires_at REAL NOT NULL
                );
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    encrypted_value BLOB NOT NULL,
                    nonce BLOB NOT NULL,
                    tag BLOB NOT NULL
                );
                """
            )

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def has_identity(self) -> bool:
        with self._lock:
            row = self._conn.execute("SELECT 1 FROM identity WHERE id = 1").fetchone()
            return row is not None

    def _derive_kek(self, passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
        return scrypt(
            passphrase.encode("utf-8"),
            salt=salt,
            key_len=STORAGE_KEY_BYTES,
            N=n,
            r=r,
            p=p,
        )

    def _encrypt_field(self, record_type: str, local_id: str, plaintext: bytes) -> tuple[bytes, bytes, bytes]:
        if self._storage_key is None:
            raise RuntimeError("Storage is locked")
        nonce = get_random_bytes(12)
        aad = f"{record_type}:{local_id}".encode("utf-8")
        cipher = AES.new(self._storage_key, AES.MODE_GCM, nonce=nonce)
        cipher.update(aad)
        ct, tag = cipher.encrypt_and_digest(plaintext)
        return ct, nonce, tag

    def _decrypt_field(self, record_type: str, local_id: str, ct: bytes, nonce: bytes, tag: bytes) -> bytes:
        if self._storage_key is None:
            raise RuntimeError("Storage is locked")
        aad = f"{record_type}:{local_id}".encode("utf-8")
        cipher = AES.new(self._storage_key, AES.MODE_GCM, nonce=nonce)
        cipher.update(aad)
        return cipher.decrypt_and_verify(ct, tag)

    def create_and_store_identity(self, passphrase: str, ident: LocalIdentity) -> None:
        salt = get_random_bytes(16)
        kek = self._derive_kek(passphrase, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
        storage_key = get_random_bytes(STORAGE_KEY_BYTES)
        self._storage_key = storage_key
        self._seen_hmac_key = hashlib.sha256(storage_key + b"seen").digest()

        sk_nonce = get_random_bytes(12)
        sk_cipher = AES.new(kek, AES.MODE_GCM, nonce=sk_nonce)
        sk_cipher.update(b"storage_key:1")
        wrapped_sk, sk_tag = sk_cipher.encrypt_and_digest(storage_key)

        secret_payload = json.dumps(
            {
                "display_name": ident.display_name,
                "enc_priv_pem": ident.enc_priv_pem.decode("utf-8"),
                "sign_priv_pem": ident.sign_priv_pem.decode("utf-8"),
                "mailbox_address": ident.mailbox_address,
                "mailbox_id": ident.mailbox_id,
                "read_capability": ident.read_capability,
                "write_capability": ident.write_capability,
            }
        ).encode("utf-8")
        sec_ct, sec_nonce, sec_tag = self._encrypt_field("identity", "1", secret_payload)

        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO identity (
                    id, salt, kdf_n, kdf_r, kdf_p,
                    wrapped_storage_key, storage_key_nonce, storage_key_tag,
                    enc_pub_pem, sign_pub_pem, fingerprint,
                    encrypted_secret_blob, secret_nonce, secret_tag
                ) VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    salt,
                    SCRYPT_N,
                    SCRYPT_R,
                    SCRYPT_P,
                    wrapped_sk,
                    sk_nonce,
                    sk_tag,
                    ident.enc_pub_pem,
                    ident.sign_pub_pem,
                    ident.fingerprint,
                    sec_ct,
                    sec_nonce,
                    sec_tag,
                ),
            )

    def unlock_identity(self, passphrase: str) -> LocalIdentity:
        with self._lock:
            row = self._conn.execute("SELECT * FROM identity WHERE id = 1").fetchone()
        if row is None:
            raise ValueError("No identity stored in database")

        kek = self._derive_kek(passphrase, row["salt"], row["kdf_n"], row["kdf_r"], row["kdf_p"])
        sk_cipher = AES.new(kek, AES.MODE_GCM, nonce=row["storage_key_nonce"])
        sk_cipher.update(b"storage_key:1")
        storage_key = sk_cipher.decrypt_and_verify(
            row["wrapped_storage_key"], row["storage_key_tag"]
        )
        self._storage_key = storage_key
        self._seen_hmac_key = hashlib.sha256(storage_key + b"seen").digest()

        sec_raw = self._decrypt_field(
            "identity",
            "1",
            row["encrypted_secret_blob"],
            row["secret_nonce"],
            row["secret_tag"],
        )
        sec = json.loads(sec_raw.decode("utf-8"))
        return LocalIdentity(
            display_name=sec["display_name"],
            fingerprint=row["fingerprint"],
            enc_priv_pem=sec["enc_priv_pem"].encode("utf-8"),
            enc_pub_pem=bytes(row["enc_pub_pem"]),
            sign_priv_pem=sec["sign_priv_pem"].encode("utf-8"),
            sign_pub_pem=bytes(row["sign_pub_pem"]),
            mailbox_address=sec["mailbox_address"],
            mailbox_id=sec["mailbox_id"],
            read_capability=sec["read_capability"],
            write_capability=sec["write_capability"],
        )

    @contextmanager
    def transaction(self):
        """Serialized write transaction; nested uses commit once, at the outermost level."""
        with self._lock:
            self._depth += 1
            try:
                yield
                if self._depth == 1:
                    self._conn.commit()
            except BaseException:
                self._conn.rollback()
                raise
            finally:
                self._depth -= 1

    def _put(self, table: str, local_id: str, data: dict, **plain) -> None:
        ct, nonce, tag = self._encrypt_field(table, local_id, json.dumps(data).encode("utf-8"))
        cols = {"local_id": local_id, **plain, "blob": ct, "nonce": nonce, "tag": tag}
        # Table and column names are fixed literals from this module; values are bound.
        updates = ",".join(f"{c}=excluded.{c}" for c in cols if c != "local_id")
        with self.transaction():
            self._conn.execute(
                f"INSERT INTO {table} ({','.join(cols)}) VALUES ({','.join('?' * len(cols))}) "
                f"ON CONFLICT(local_id) DO UPDATE SET {updates}",
                tuple(cols.values()),
            )

    def _all(self, table: str) -> list:
        with self._lock:
            rows = self._conn.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
        out = []
        for r in rows:
            raw = self._decrypt_field(table, r["local_id"], r["blob"], r["nonce"], r["tag"])
            out.append((r, json.loads(raw.decode("utf-8"))))
        return out

    def save_contact(self, contact: ContactInfo) -> None:
        digest = self._seen_digest("contact", contact.fingerprint)
        data = dict(vars(contact))
        del data["local_id"]
        data["enc_pub_pem"] = contact.enc_pub_pem.decode("utf-8")
        data["sign_pub_pem"] = contact.sign_pub_pem.decode("utf-8")
        with self.transaction():
            row = self._conn.execute(
                "SELECT local_id FROM contacts WHERE fp_digest = ?", (digest,)
            ).fetchone()
            if row is not None:  # keep the ID that messages refer to
                contact.local_id = row["local_id"]
            self._put("contacts", contact.local_id, data, fp_digest=digest)

    def set_contact_verified(self, fingerprint: str, verified: bool = True) -> None:
        for c in self.list_contacts():
            if c.fingerprint == fingerprint:
                c.verified = verified
                self.save_contact(c)

    def list_contacts(self) -> List[ContactInfo]:
        result = []
        for row, d in self._all("contacts"):
            d["enc_pub_pem"] = d["enc_pub_pem"].encode("utf-8")
            d["sign_pub_pem"] = d["sign_pub_pem"].encode("utf-8")
            result.append(ContactInfo(local_id=row["local_id"], **d))
        return result

    def save_message(self, local_id, contact_id, direction, msg_id, text, state) -> None:
        self._put("messages", local_id, {
            "contact_id": contact_id, "direction": direction, "msg_id": msg_id,
            "text": text, "state": state,
        })

    def update_message_state(self, msg_id, direction, state, contact_id=None) -> None:
        with self.transaction():
            for row, d in self._all("messages"):
                if d["msg_id"] != msg_id or d["direction"] != direction:
                    continue
                if contact_id not in (None, d["contact_id"]) or d["state"] == "Delivered":
                    continue
                d["state"] = state
                self._put("messages", row["local_id"], d)

    def list_messages(self, contact_id: str) -> List[Dict[str, Any]]:
        return [{"local_id": r["local_id"], **d} for r, d in self._all("messages")
                if d["contact_id"] == contact_id]

    def enqueue_outbox(self, local_id, msg_id, contact_id, msg_type, opaque_envelope,
                       mailbox_address, mailbox_id, write_capability, eligible_at,
                       expires_at, max_retries=5, seq_num=0, text="") -> None:
        self._put("outbox", local_id, {
            "msg_id": msg_id, "contact_id": contact_id, "msg_type": msg_type,
            "mailbox_address": mailbox_address, "mailbox_id": mailbox_id,
            "write_capability": write_capability, "eligible_at": eligible_at,
            "expires_at": expires_at, "max_retries": max_retries, "seq_num": seq_num,
            "text": text, "attempted": False, "accepted": False, "resends": 0, "refusals": 0,
        }, opaque_envelope=opaque_envelope)

    def list_outbox(self) -> List[Dict[str, Any]]:
        return [{"local_id": r["local_id"], "opaque_envelope": bytes(r["opaque_envelope"]), **d}
                for r, d in self._all("outbox")]

    def update_outbox(self, item: Dict[str, Any]) -> None:
        data = {k: v for k, v in item.items() if k not in ("local_id", "opaque_envelope")}
        with self.transaction():
            # An ACK may have removed the item while it was being sent.
            if self._conn.execute(
                "SELECT 1 FROM outbox WHERE local_id = ?", (item["local_id"],)
            ).fetchone():
                self._put("outbox", item["local_id"], data,
                          opaque_envelope=item["opaque_envelope"])

    def fetch_eligible_outbox(self, now: float) -> Optional[Dict[str, Any]]:
        """The item that has been eligible longest, if any."""
        ready = [i for i in self.list_outbox() if i["eligible_at"] <= now]
        return min(ready, key=lambda i: i["eligible_at"], default=None)

    def remove_outbox(self, local_id: str) -> None:
        with self.transaction():
            self._conn.execute("DELETE FROM outbox WHERE local_id = ?", (local_id,))

    def purge_seen(self, now: float) -> None:
        with self.transaction():
            self._conn.execute("DELETE FROM seen_messages WHERE expires_at < ?", (now,))

    def _seen_digest(self, sender_fp: str, msg_id: str) -> str:
        if self._seen_hmac_key is None:
            raise RuntimeError("Storage is locked")
        return hmac.new(
            self._seen_hmac_key,
            f"{sender_fp}:{msg_id}".encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

    def is_message_seen(self, sender_fp: str, msg_id: str) -> bool:
        digest = self._seen_digest(sender_fp, msg_id)
        with self._lock:
            row = self._conn.execute(
                "SELECT 1 FROM seen_messages WHERE keyed_digest = ?", (digest,)
            ).fetchone()
            return row is not None

    def record_incoming_transaction(
        self,
        local_id: str,
        contact_id: str,
        sender_fp: str,
        msg_id: str,
        text: str,
        seen_expires_at: float,
    ) -> bool:
        """
        Atomically persist a valid incoming message and its duplicate-detection record
        in a single SQLite transaction (Section 7, step 6).
        Returns True if newly inserted, False if duplicate.
        """
        digest = self._seen_digest(sender_fp, msg_id)
        with self.transaction():
            if self._conn.execute(
                "SELECT 1 FROM seen_messages WHERE keyed_digest = ?", (digest,)
            ).fetchone():
                return False
            self._conn.execute(
                "INSERT INTO seen_messages (keyed_digest, expires_at) VALUES (?, ?)",
                (digest, seen_expires_at),
            )
            self.save_message(local_id, contact_id, "in", msg_id, text, "Delivered")
            return True

    def save_setting(self, key: str, value: Any) -> None:
        raw = json.dumps(value).encode("utf-8")
        ct, nonce, tag = self._encrypt_field("setting", key, raw)
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO settings (key, encrypted_value, nonce, tag)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET
                    encrypted_value=excluded.encrypted_value,
                    nonce=excluded.nonce,
                    tag=excluded.tag
                """,
                (key, ct, nonce, tag),
            )

    def get_setting(self, key: str, default: Any = None) -> Any:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM settings WHERE key = ?", (key,)
            ).fetchone()
        if row is None:
            return default
        raw = self._decrypt_field(
            "setting", key, row["encrypted_value"], row["nonce"], row["tag"]
        )
        return json.loads(raw.decode("utf-8"))
