"""
Shared wire protocol definitions and constants for Metadata-Resistant Messaging.

Defines fixed-size 4 KiB application frames, conservative 1 KiB UTF-8 text limits,
operation codes, and canonical binary/JSON framing helpers.
"""

import json
import struct
from enum import IntEnum
from typing import Any, Dict, Tuple

PROTOCOL_VERSION = 1

# Section 5: Fixed 4 KiB application frames and 1 KiB UTF-8 text limit
FRAME_SIZE = 4096
MAX_TEXT_BYTES = 1024

# Outer envelope & wire framing limits
HEADER_MAGIC = b"MRM1"
# Header: magic (4B) + version (1B) + op (1B) + payload_len (2B) = 8 bytes
WIRE_HEADER_FORMAT = "!4sBBH"
WIRE_HEADER_SIZE = struct.calcsize(WIRE_HEADER_FORMAT)
WIRE_PAYLOAD_MAX = FRAME_SIZE - WIRE_HEADER_SIZE  # 4088 bytes

# Envelope binary layout constants
RSA_KEY_BITS = 3072
RSA_WRAPPED_KEY_SIZE = RSA_KEY_BITS // 8  # 384 bytes
AES_KEY_SIZE = 32  # 256-bit
GCM_NONCE_SIZE = 12  # 96-bit
GCM_TAG_SIZE = 16  # 128-bit
RSA_PSS_SIG_SIZE = RSA_KEY_BITS // 8  # 384 bytes
FINGERPRINT_SIZE = 32  # SHA-256 digest

# Fixed padded inner plaintext size inside the 4 KiB frame:
# Envelope overhead in wire frame:
#   envelope_version (1B) + wrapped_key (384B) + nonce (12B) + tag (16B) + ct_len (2B) = 415B
# Plus wire header (8B) + mailbox_id (16B) + capability (32B) + op metadata (~64B)
# Let's fix the encrypted envelope size to exactly 3840 bytes so that
# any PUT request or FETCH response fits cleanly inside a 4096-byte frame.
ENVELOPE_HEADER_FORMAT = "!B384s12s16sH"
ENVELOPE_HEADER_SIZE = struct.calcsize(ENVELOPE_HEADER_FORMAT)  # 415 bytes
FIXED_ENVELOPE_SIZE = 2700
FIXED_PLAINTEXT_SIZE = FIXED_ENVELOPE_SIZE - ENVELOPE_HEADER_SIZE  # 2285 bytes

# Mailbox & capability sizes
MAILBOX_ID_BYTES = 16  # 32 hex chars
CAPABILITY_BYTES = 32  # 64 hex chars
STORAGE_ID_BYTES = 16  # 32 hex chars
MSG_ID_BYTES = 16  # 32 hex chars

# Expiry & quota defaults (Section 6)
DEFAULT_EXPIRY_SECONDS = 24 * 3600  # 24 hours
EXPIRY_BUCKET_SECONDS = 3600  # 1-hour bucket granularity (hides exact timestamps)
DEFAULT_MAILBOX_QUOTA = 100  # Max queued envelopes per mailbox
MAX_FETCH_PER_POLL = 1  # Bounded release per poll (1 envelope per fixed-size response)

# Traffic shaping defaults (Section 5)
DEFAULT_SEND_INTERVAL_SEC = 5.0
DEFAULT_ELIGIBILITY_MIN_SEC = 0.0
DEFAULT_ELIGIBILITY_MAX_SEC = 10.0
DEFAULT_POLL_INTERVAL_SEC = 5.0
# Wait for an ACK before resending; doubles each time (5, 10, 20, 40, 80 min)
ACK_TIMEOUT_SEC = 300.0


class OpCode(IntEnum):
    CREATE_MAILBOX = 1
    PUT = 2
    FETCH = 3
    DELETE = 4
    RESPONSE_OK = 10
    RESPONSE_EMPTY = 11
    RESPONSE_ERROR = 12


class MessageType(IntEnum):
    TEXT = 1
    ACK = 2
    DUMMY = 3


def pack_wire_frame(op: OpCode, body: Dict[str, Any]) -> bytes:
    """
    Pack an operation and JSON-serializable body into an exact FRAME_SIZE (4096 B) frame.
    Pads unused bytes with zero-bytes after a 4-byte JSON length prefix? No:
    WIRE_HEADER already carries payload_len; remaining bytes up to FRAME_SIZE are zero-padded.
    """
    raw_json = json.dumps(body, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(raw_json) > WIRE_PAYLOAD_MAX:
        raise ValueError(
            f"Wire payload {len(raw_json)} exceeds maximum {WIRE_PAYLOAD_MAX} bytes"
        )
    header = struct.pack(WIRE_HEADER_FORMAT, HEADER_MAGIC, PROTOCOL_VERSION, int(op), len(raw_json))
    pad_len = FRAME_SIZE - WIRE_HEADER_SIZE - len(raw_json)
    frame = header + raw_json + (b"\x00" * pad_len)
    assert len(frame) == FRAME_SIZE
    return frame


def unpack_wire_frame(frame: bytes) -> Tuple[int, OpCode, Dict[str, Any]]:
    """
    Unpack and validate an exact FRAME_SIZE (4096 B) frame.
    """
    if len(frame) != FRAME_SIZE:
        raise ValueError(f"Expected {FRAME_SIZE}-byte frame, got {len(frame)}")
    magic, version, op_val, payload_len = struct.unpack(
        WIRE_HEADER_FORMAT, frame[:WIRE_HEADER_SIZE]
    )
    if magic != HEADER_MAGIC:
        raise ValueError("Invalid protocol magic")
    if version != PROTOCOL_VERSION:
        raise ValueError(f"Unsupported protocol version: {version}")
    if payload_len > WIRE_PAYLOAD_MAX:
        raise ValueError(f"Invalid payload length: {payload_len}")
    raw_json = frame[WIRE_HEADER_SIZE : WIRE_HEADER_SIZE + payload_len]
    body = json.loads(raw_json.decode("utf-8"))
    if not isinstance(body, dict):
        raise ValueError("Wire body must be a JSON object")
    return version, OpCode(op_val), body
