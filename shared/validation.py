"""
Input and protocol validation helpers (Section 3, Section 6).

Validates protocol versions, buffer lengths before allocation, capability formats,
and onion/transport addresses.
"""

import re
from typing import Optional

from shared.protocol import (
    CAPABILITY_BYTES,
    FIXED_ENVELOPE_SIZE,
    FRAME_SIZE,
    HEADER_MAGIC,
    MAILBOX_ID_BYTES,
    MAX_TEXT_BYTES,
    PROTOCOL_VERSION,
    WIRE_HEADER_FORMAT,
    WIRE_HEADER_SIZE,
    WIRE_PAYLOAD_MAX,
)
import struct

HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
ONION_V3_RE = re.compile(r"^[a-z2-7]{56}\.onion$")


def validate_text_length(text: str) -> bytes:
    """Validate that UTF-8 encoded text is non-empty and within MAX_TEXT_BYTES (1 KiB)."""
    if not isinstance(text, str):
        raise ValueError("Message text must be a string")
    encoded = text.encode("utf-8")
    if len(encoded) == 0:
        raise ValueError("Message text cannot be empty")
    if len(encoded) > MAX_TEXT_BYTES:
        raise ValueError(
            f"Message text is {len(encoded)} bytes, exceeding {MAX_TEXT_BYTES}-byte limit"
        )
    return encoded


def validate_hex_token(token: str, expected_bytes: int, name: str = "token") -> str:
    """Validate a fixed-length hex-encoded identifier or capability."""
    if not isinstance(token, str):
        raise ValueError(f"{name} must be a string")
    expected_len = expected_bytes * 2
    if len(token) != expected_len or not HEX_RE.fullmatch(token):
        raise ValueError(f"{name} must be a {expected_len}-char hex string")
    return token.lower()


def validate_mailbox_id(mailbox_id: str) -> str:
    return validate_hex_token(mailbox_id, MAILBOX_ID_BYTES, "mailbox_id")


def validate_capability(cap: str, name: str = "capability") -> str:
    return validate_hex_token(cap, CAPABILITY_BYTES, name)


def validate_envelope_bytes(envelope: bytes) -> bytes:
    """Validate that an opaque envelope has the exact fixed size."""
    if not isinstance(envelope, (bytes, bytearray)):
        raise ValueError("Envelope must be bytes")
    if len(envelope) != FIXED_ENVELOPE_SIZE:
        raise ValueError(
            f"Envelope size {len(envelope)} does not match fixed {FIXED_ENVELOPE_SIZE} bytes"
        )
    return bytes(envelope)


def validate_frame_header(header_bytes: bytes) -> int:
    """Validate wire header before allocating or reading the rest of a frame."""
    if len(header_bytes) != WIRE_HEADER_SIZE:
        raise ValueError("Incomplete wire header")
    magic, version, _op_val, payload_len = struct.unpack(WIRE_HEADER_FORMAT, header_bytes)
    if magic != HEADER_MAGIC:
        raise ValueError("Invalid frame magic")
    if version != PROTOCOL_VERSION:
        raise ValueError(f"Unsupported protocol version: {version}")
    if payload_len > WIRE_PAYLOAD_MAX:
        raise ValueError(f"Payload length {payload_len} exceeds max {WIRE_PAYLOAD_MAX}")
    return FRAME_SIZE - WIRE_HEADER_SIZE


def validate_onion_or_local_host(host: str, allow_local_demo: bool = False) -> bool:
    """
    Validate that a Tor target is a v3 .onion address.
    Only allows 127.0.0.1/localhost if explicitly configured for local demo mode.
    """
    if ONION_V3_RE.fullmatch(host.lower()):
        return True
    if allow_local_demo and host in ("127.0.0.1", "localhost"):
        return True
    return False
