"""
Identity management, invitation export/import, and fingerprint verification (Section 3).

No phone numbers, email addresses, or public profiles are used.
"""

import json
from dataclasses import dataclass
from typing import Any, Dict

from Crypto.PublicKey import RSA

from client.crypto_manager import CryptoManager, compute_bundle_fingerprint
from shared.protocol import PROTOCOL_VERSION


@dataclass
class LocalIdentity:
    display_name: str
    fingerprint: str
    enc_priv_pem: bytes
    enc_pub_pem: bytes
    sign_priv_pem: bytes
    sign_pub_pem: bytes
    mailbox_address: str
    mailbox_id: str
    read_capability: str
    write_capability: str

    def get_enc_priv(self) -> RSA.RsaKey:
        return RSA.import_key(self.enc_priv_pem)

    def get_sign_priv(self) -> RSA.RsaKey:
        return RSA.import_key(self.sign_priv_pem)

    def get_enc_pub(self) -> RSA.RsaKey:
        return RSA.import_key(self.enc_pub_pem)

    def get_sign_pub(self) -> RSA.RsaKey:
        return RSA.import_key(self.sign_pub_pem)


@dataclass
class ContactInfo:
    local_id: str
    display_name: str
    fingerprint: str
    enc_pub_pem: bytes
    sign_pub_pem: bytes
    mailbox_address: str
    mailbox_id: str
    write_capability: str
    verified: bool = False

    def get_enc_pub(self) -> RSA.RsaKey:
        return RSA.import_key(self.enc_pub_pem)

    def get_sign_pub(self) -> RSA.RsaKey:
        return RSA.import_key(self.sign_pub_pem)


def create_identity_keys(
    display_name: str,
    mailbox_address: str,
    mailbox_id: str,
    read_capability: str,
    write_capability: str,
) -> LocalIdentity:
    """Generate fresh RSA-3072 encryption & signing key pairs and SHA-256 fingerprint."""
    enc_key = CryptoManager.generate_keypair()
    sign_key = CryptoManager.generate_keypair()

    enc_pub_der = enc_key.publickey().export_key(format="DER")
    sign_pub_der = sign_key.publickey().export_key(format="DER")
    fingerprint = compute_bundle_fingerprint(enc_pub_der, sign_pub_der)

    return LocalIdentity(
        display_name=display_name,
        fingerprint=fingerprint,
        enc_priv_pem=enc_key.export_key(format="PEM"),
        enc_pub_pem=enc_key.publickey().export_key(format="PEM"),
        sign_priv_pem=sign_key.export_key(format="PEM"),
        sign_pub_pem=sign_key.publickey().export_key(format="PEM"),
        mailbox_address=mailbox_address,
        mailbox_id=mailbox_id,
        read_capability=read_capability,
        write_capability=write_capability,
    )


def export_invitation(identity: LocalIdentity) -> str:
    """Export a JSON invitation bundle for out-of-band sharing."""
    payload: Dict[str, Any] = {
        "protocol_version": PROTOCOL_VERSION,
        "display_name": identity.display_name,
        "fingerprint": identity.fingerprint,
        "enc_pub_pem": identity.enc_pub_pem.decode("utf-8"),
        "sign_pub_pem": identity.sign_pub_pem.decode("utf-8"),
        "mailbox_address": identity.mailbox_address,
        "mailbox_id": identity.mailbox_id,
        "write_capability": identity.write_capability,
    }
    return json.dumps(payload, indent=2)


def parse_invitation(raw_json: str) -> Dict[str, Any]:
    """Parse and validate a contact invitation, verifying its SHA-256 fingerprint."""
    data = json.loads(raw_json)
    if data.get("protocol_version") != PROTOCOL_VERSION:
        raise ValueError("Incompatible invitation protocol version")

    enc_pub = RSA.import_key(data["enc_pub_pem"].encode("utf-8"))
    sign_pub = RSA.import_key(data["sign_pub_pem"].encode("utf-8"))

    computed_fp = compute_bundle_fingerprint(
        enc_pub.export_key(format="DER"),
        sign_pub.export_key(format="DER"),
    )
    if computed_fp != data["fingerprint"]:
        raise ValueError("Invitation fingerprint does not match public keys")

    return data


def format_fingerprint_blocks(fp: str) -> str:
    """Format a 64-char SHA-256 fingerprint into readable 8-char blocks for verification."""
    return " ".join(fp[i : i + 8].upper() for i in range(0, len(fp), 8))
