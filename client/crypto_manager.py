"""
Cryptographic envelope construction and verification (Section 3).

Uses PyCryptodome:
- RSA-3072 (OAEP with SHA-256) for per-message AES key wrapping
- RSA-3072 (PSS with SHA-256) for sender authentication
- AES-256-GCM (96-bit nonce, 128-bit tag) for content confidentiality & integrity
- Fixed-size padded payload inside a 2700-byte opaque envelope
"""

import hashlib
import struct
from dataclasses import dataclass
from typing import Tuple

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Signature import pss

from shared.protocol import (
    AES_KEY_SIZE,
    ENVELOPE_HEADER_FORMAT,
    ENVELOPE_HEADER_SIZE,
    FIXED_ENVELOPE_SIZE,
    FIXED_PLAINTEXT_SIZE,
    GCM_NONCE_SIZE,
    GCM_TAG_SIZE,
    MessageType,
    PROTOCOL_VERSION,
    RSA_KEY_BITS,
    RSA_PSS_SIG_SIZE,
    RSA_WRAPPED_KEY_SIZE,
)
from shared.validation import validate_envelope_bytes

SIG_DOMAIN_SEPARATOR = b"MRM-SIG-V1"


@dataclass
class CanonicalRecord:
    version: int
    msg_id: str  # 32-char hex
    conv_id: str  # 32-char hex
    sender_fp: str  # 64-char hex SHA-256 fingerprint
    recipient_fp: str  # 64-char hex SHA-256 fingerprint
    msg_type: MessageType
    seq_num: int
    text: str  # UTF-8 text (empty for DUMMY, original msg_id for ACK)


def compute_bundle_fingerprint(enc_pub_der: bytes, sign_pub_der: bytes) -> str:
    """Compute SHA-256 fingerprint of the combined public-key bundle."""
    h = hashlib.sha256()
    h.update(b"MRM-FP-V1")
    h.update(struct.pack("!II", len(enc_pub_der), len(sign_pub_der)))
    h.update(enc_pub_der)
    h.update(sign_pub_der)
    return h.hexdigest()


def encode_canonical_record(rec: CanonicalRecord) -> bytes:
    """
    Domain-separated canonical encoding with fixed field order and explicit byte lengths.
    Omits precise timestamps to avoid timing metadata leakage.
    """
    msg_id_b = rec.msg_id.encode("ascii")
    conv_id_b = rec.conv_id.encode("ascii")
    sender_fp_b = rec.sender_fp.encode("ascii")
    recipient_fp_b = rec.recipient_fp.encode("ascii")
    text_b = rec.text.encode("utf-8")

    if len(msg_id_b) != 32 or len(conv_id_b) != 32:
        raise ValueError("msg_id and conv_id must be 32-char hex strings")
    if len(sender_fp_b) != 64 or len(recipient_fp_b) != 64:
        raise ValueError("Fingerprints must be 64-char hex strings")

    return b"".join(
        [
            SIG_DOMAIN_SEPARATOR,
            struct.pack("!B", rec.version),
            struct.pack("!H", len(msg_id_b)),
            msg_id_b,
            struct.pack("!H", len(conv_id_b)),
            conv_id_b,
            struct.pack("!H", len(sender_fp_b)),
            sender_fp_b,
            struct.pack("!H", len(recipient_fp_b)),
            recipient_fp_b,
            struct.pack("!BQH", int(rec.msg_type), rec.seq_num, len(text_b)),
            text_b,
        ]
    )


def decode_canonical_record(data: bytes) -> CanonicalRecord:
    """Decode and validate a canonical record."""
    offset = 0
    if not data.startswith(SIG_DOMAIN_SEPARATOR):
        raise ValueError("Invalid record domain separator")
    offset += len(SIG_DOMAIN_SEPARATOR)

    (version,) = struct.unpack_from("!B", data, offset)
    offset += 1
    if version != PROTOCOL_VERSION:
        raise ValueError(f"Unsupported record version: {version}")

    def _read_field() -> bytes:
        nonlocal offset
        (flen,) = struct.unpack_from("!H", data, offset)
        offset += 2
        val = data[offset : offset + flen]
        if len(val) != flen:
            raise ValueError("Truncated canonical record field")
        offset += flen
        return val

    msg_id = _read_field().decode("ascii")
    conv_id = _read_field().decode("ascii")
    sender_fp = _read_field().decode("ascii")
    recipient_fp = _read_field().decode("ascii")

    msg_type_val, seq_num, text_len = struct.unpack_from("!BQH", data, offset)
    offset += struct.calcsize("!BQH")
    text_bytes = data[offset : offset + text_len]
    if len(text_bytes) != text_len:
        raise ValueError("Truncated text in canonical record")
    offset += text_len
    if offset != len(data):
        raise ValueError("Trailing bytes in canonical record")

    return CanonicalRecord(
        version=version,
        msg_id=msg_id,
        conv_id=conv_id,
        sender_fp=sender_fp,
        recipient_fp=recipient_fp,
        msg_type=MessageType(msg_type_val),
        seq_num=seq_num,
        text=text_bytes.decode("utf-8"),
    )


class CryptoManager:
    """Handles RSA-3072 key generation, envelope sealing, and envelope verification."""

    @staticmethod
    def generate_keypair(bits: int = RSA_KEY_BITS) -> RSA.RsaKey:
        return RSA.generate(bits)

    @staticmethod
    def seal_envelope(
        record: CanonicalRecord,
        sender_sign_priv: RSA.RsaKey,
        recipient_enc_pub: RSA.RsaKey,
    ) -> bytes:
        """
        1. Encode canonical record and sign with RSA-PSS (SHA-256).
        2. Pad (record_len || record || signature) to FIXED_PLAINTEXT_SIZE.
        3. Encrypt with fresh AES-256-GCM key & 96-bit nonce, binding header as AAD.
        4. Wrap AES key with recipient's RSA-OAEP (SHA-256) public key.
        """
        canonical_bytes = encode_canonical_record(record)
        digest = SHA256.new(canonical_bytes)
        signature = pss.new(sender_sign_priv).sign(digest)
        if len(signature) != RSA_PSS_SIG_SIZE:
            raise ValueError("Unexpected RSA-PSS signature length")

        body_prefix = struct.pack("!H", len(canonical_bytes)) + canonical_bytes + signature
        if len(body_prefix) > FIXED_PLAINTEXT_SIZE:
            raise ValueError(
                f"Padded payload overflow: {len(body_prefix)} > {FIXED_PLAINTEXT_SIZE}"
            )
        pad_len = FIXED_PLAINTEXT_SIZE - len(body_prefix)
        padded_plaintext = body_prefix + get_random_bytes(pad_len)
        assert len(padded_plaintext) == FIXED_PLAINTEXT_SIZE

        aes_key = get_random_bytes(AES_KEY_SIZE)
        nonce = get_random_bytes(GCM_NONCE_SIZE)

        oaep_cipher = PKCS1_OAEP.new(recipient_enc_pub, hashAlgo=SHA256)
        wrapped_key = oaep_cipher.encrypt(aes_key)
        if len(wrapped_key) != RSA_WRAPPED_KEY_SIZE:
            raise ValueError("Unexpected RSA-OAEP wrapped key length")

        ct_len = len(padded_plaintext)
        aad = struct.pack("!B384s12sH", PROTOCOL_VERSION, wrapped_key, nonce, ct_len)

        aes_cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        aes_cipher.update(aad)
        ciphertext, tag = aes_cipher.encrypt_and_digest(padded_plaintext)

        header = struct.pack(
            ENVELOPE_HEADER_FORMAT,
            PROTOCOL_VERSION,
            wrapped_key,
            nonce,
            tag,
            ct_len,
        )
        envelope = header + ciphertext
        assert len(envelope) == FIXED_ENVELOPE_SIZE
        return envelope

    @staticmethod
    def open_envelope(
        envelope: bytes,
        recipient_enc_priv: RSA.RsaKey,
        expected_recipient_fp: str,
        trusted_sender_lookup,
    ) -> Tuple[CanonicalRecord, str]:
        """
        Authenticate, decrypt, and verify an envelope.

        trusted_sender_lookup(sender_fp) -> RSA.RsaKey (signing public key) or None.
        Returns (CanonicalRecord, sender_fp).
        """
        envelope = validate_envelope_bytes(envelope)
        version, wrapped_key, nonce, tag, ct_len = struct.unpack(
            ENVELOPE_HEADER_FORMAT, envelope[:ENVELOPE_HEADER_SIZE]
        )
        if version != PROTOCOL_VERSION:
            raise ValueError(f"Unsupported envelope version: {version}")
        if ct_len != FIXED_PLAINTEXT_SIZE:
            raise ValueError(f"Invalid ciphertext length: {ct_len}")

        ciphertext = envelope[ENVELOPE_HEADER_SIZE:]
        if len(ciphertext) != ct_len:
            raise ValueError("Ciphertext length mismatch")

        oaep_cipher = PKCS1_OAEP.new(recipient_enc_priv, hashAlgo=SHA256)
        aes_key = oaep_cipher.decrypt(wrapped_key)

        aad = struct.pack("!B384s12sH", version, wrapped_key, nonce, ct_len)
        aes_cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        aes_cipher.update(aad)
        padded_plaintext = aes_cipher.decrypt_and_verify(ciphertext, tag)

        (rec_len,) = struct.unpack_from("!H", padded_plaintext, 0)
        if rec_len == 0 or 2 + rec_len + RSA_PSS_SIG_SIZE > len(padded_plaintext):
            raise ValueError("Invalid canonical record length in padded payload")

        canonical_bytes = padded_plaintext[2 : 2 + rec_len]
        signature = padded_plaintext[2 + rec_len : 2 + rec_len + RSA_PSS_SIG_SIZE]

        record = decode_canonical_record(canonical_bytes)
        if record.recipient_fp != expected_recipient_fp:
            raise ValueError("Recipient fingerprint binding mismatch")

        sender_sign_pub = trusted_sender_lookup(record.sender_fp)
        if sender_sign_pub is None:
            raise ValueError(f"Untrusted or unknown sender fingerprint: {record.sender_fp}")

        digest = SHA256.new(canonical_bytes)
        pss.new(sender_sign_pub).verify(digest, signature)

        return record, record.sender_fp
