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
import time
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
                    local_id TEXT PRIMARY KEY,
                    fingerprint TEXT UNIQUE NOT NULL,
                    encrypted_blob BLOB NOT NULL,
                    nonce BLOB NOT NULL,
                    tag BLOB NOT NULL,
                    verified INTEGER NOT NULL DEFAULT 0
                );
                CREATE TABLE IF NOT EXISTS messages (
                    local_id TEXT PRIMARY KEY,
                    contact_id TEXT NOT NULL,
                    direction TEXT NOT NULL,
                    msg_id TEXT NOT NULL,
                    encrypted_blob BLOB NOT NULL,
                    nonce BLOB NOT NULL,
                    tag BLOB NOT NULL,
                    state TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS outbox (
                    local_id TEXT PRIMARY KEY,
                    msg_id TEXT NOT NULL,
                    contact_id TEXT NOT NULL,
                    msg_type INTEGER NOT NULL,
                    opaque_envelope BLOB NOT NULL,
                    encrypted_meta BLOB NOT NULL,
                    nonce BLOB NOT NULL,
                    tag BLOB NOT NULL,
                    eligible_at REAL NOT NULL,
                    retry_count INTEGER NOT NULL DEFAULT 0,
                    max_retries INTEGER NOT NULL DEFAULT 5,
                    expires_at REAL NOT NULL
                );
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
            # Wait: messages had two PRIMARY KEYs above if not careful. Let's fix schema cleanly!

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

    def save_contact(self, contact: ContactInfo) -> None:
        payload = json.dumps(
            {
                "display_name": contact.display_name,
                "enc_pub_pem": contact.enc_pub_pem.decode("utf-8"),
                "sign_pub_pem": contact.sign_pub_pem.decode("utf-8"),
                "mailbox_address": contact.mailbox_address,
                "mailbox_id": contact.mailbox_id,
                "write_capability": contact.write_capability,
            }
        ).encode("utf-8")
        ct, nonce, tag = self._encrypt_field("contact", contact.local_id, payload)
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO contacts (local_id, fingerprint, encrypted_blob, nonce, tag, verified)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(fingerprint) DO UPDATE SET
                    encrypted_blob=excluded.encrypted_blob,
                    nonce=excluded.nonce,
                    tag=excluded.tag,
                    verified=excluded.verified
                """,
                (contact.local_id, contact.fingerprint, ct, nonce, tag, int(contact.verified)),
            )

    def set_contact_verified(self, fingerprint: str, verified: bool = True) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE contacts SET verified = ? WHERE fingerprint = ?",
                (int(verified), fingerprint),
            )

    def list_contacts(self) -> List[ContactInfo]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM contacts").fetchall()
        result: List[ContactInfo] = []
        for row in rows:
            raw = self._decrypt_field(
                "contact", row["local_id"], row["encrypted_blob"], row["nonce"], row["tag"]
            )
            d = json.loads(raw.decode("utf-8"))
            result.append(
                ContactInfo(
                    local_id=row["local_id"],
                    display_name=d["display_name"],
                    fingerprint=row["fingerprint"],
                    enc_pub_pem=d["enc_pub_pem"].encode("utf-8"),
                    sign_pub_pem=d["sign_pub_pem"].encode("utf-8"),
                    mailbox_address=d["mailbox_address"],
                    mailbox_id=d["mailbox_id"],
                    write_capability=d["write_capability"],
                    verified=bool(row["verified"]),
                )
            )
        return result

    def save_message(
        self,
        local_id: str,
        contact_id: str,
        direction: str,
        msg_id: str,
        text: str,
        state: str,
    ) -> None:
        payload = json.dumps({"text": text, "ts": time.time()}).encode("utf-8")
        ct, nonce, tag = self._encrypt_field("message", local_id, payload)
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO messages (local_id, contact_id, direction, msg_id, encrypted_blob, nonce, tag, state)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (local_id, contact_id, direction, msg_id, ct, nonce, tag, state),
            )

    def update_message_state(self, msg_id: str, direction: str, state: str) -> None:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE messages SET state = ? WHERE msg_id = ? AND direction = ?",
                (state, msg_id, direction),
            )

    def list_messages(self, contact_id: str) -> List[Dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM messages WHERE contact_id = ? ORDER BY rowid ASC",
                (contact_id,),
            ).fetchall()
        out = []
        for row in rows:
            raw = self._decrypt_field(
                "message", row["local_id"], row["encrypted_blob"], row["nonce"], row["tag"]
            )
            d = json.loads(raw.decode("utf-8"))
            out.append(
                {
                    "local_id": row["local_id"],
                    "contact_id": row["contact_id"],
                    "direction": row["direction"],
                    "msg_id": row["msg_id"],
                    "text": d["text"],
                    "state": row["state"],
                }
            )
        return out

    def enqueue_outbox(
        self,
        local_id: str,
        msg_id: str,
        contact_id: str,
        msg_type: int,
        opaque_envelope: bytes,
        mailbox_address: str,
        mailbox_id: str,
        write_capability: str,
        eligible_at: float,
        expires_at: float,
        max_retries: int = 5,
    ) -> None:
        meta = json.dumps(
            {
                "mailbox_address": mailbox_address,
                "mailbox_id": mailbox_id,
                "write_capability": write_capability,
            }
        ).encode("utf-8")
        ct, nonce, tag = self._encrypt_field("outbox", local_id, meta)
        with self._lock, self._conn:
            self._conn.execute(
                """
                INSERT INTO outbox (
                    local_id, msg_id, contact_id, msg_type, opaque_envelope,
                    encrypted_meta, nonce, tag, eligible_at, retry_count, max_retries, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?)
                """,
                (
                    local_id,
                    msg_id,
                    contact_id,
                    msg_type,
                    opaque_envelope,
                    ct,
                    nonce,
                    tag,
                    eligible_at,
                    max_retries,
                    expires_at,
                ),
            )

    def fetch_eligible_outbox(self, now: float) -> Optional[Dict[str, Any]]:
        """Randomly select one eligible message from the outbound pool."""
        import random

        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM outbox WHERE eligible_at <= ?",
                (now,),
            ).fetchall()
        if not rows:
            return None
        row = random.choice(rows)
        meta_raw = self._decrypt_field(
            "outbox", row["local_id"], row["encrypted_meta"], row["nonce"], row["tag"]
        )
        meta = json.loads(meta_raw.decode("utf-8"))
        return {
            "local_id": row["local_id"],
            "msg_id": row["msg_id"],
            "contact_id": row["contact_id"],
            "msg_type": row["msg_type"],
            "opaque_envelope": bytes(row["opaque_envelope"]),
            "mailbox_address": meta["mailbox_address"],
            "mailbox_id": meta["mailbox_id"],
            "write_capability": meta["write_capability"],
            "retry_count": row["retry_count"],
            "max_retries": row["max_retries"],
            "expires_at": row["expires_at"],
        }

    def remove_outbox(self, local_id: str) -> None:
        with self._lock, self._conn:
            self._conn.execute("DELETE FROM outbox WHERE local_id = ?", (local_id,))

    def reschedule_outbox_retry(self, local_id: str, next_eligible_at: float) -> int:
        with self._lock, self._conn:
            self._conn.execute(
                "UPDATE outbox SET retry_count = retry_count + 1, eligible_at = ? WHERE local_id = ?",
                (next_eligible_at, local_id),
            )
            row = self._conn.execute(
                "SELECT retry_count FROM outbox WHERE local_id = ?", (local_id,)
            ).fetchone()
            return row["retry_count"] if row else 0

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
        payload = json.dumps({"text": text, "ts": time.time()}).encode("utf-8")
        ct, nonce, tag = self._encrypt_field("message", local_id, payload)
        with self._lock, self._conn:
            existing = self._conn.execute(
                "SELECT 1 FROM seen_messages WHERE keyed_digest = ?", (digest,)
            ).fetchone()
            if existing is not None:
                return False
            self._conn.execute(
                "INSERT INTO seen_messages (keyed_digest, expires_at) VALUES (?, ?)",
                (digest, seen_expires_at),
            )
            self._conn.execute(
                """
                INSERT INTO messages (local_id, contact_id, direction, msg_id, encrypted_blob, nonce, tag, state)
                VALUES (?, ?, 'in', ?, ?, ?, ?, 'Delivered')
                """,
                (local_id, contact_id, msg_id, ct, nonce, tag),
            )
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
