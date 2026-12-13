"""
Abstract transport interface (Section 4).

Normalizes application outcomes (connect, submit, poll, delete, close) across
Tor and Katzenpost transports without exposing transport-specific details to
the message manager or UI.
"""

from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Optional, Tuple


class TransportError(Exception):
    """Raised when a transport operation fails or is disconnected (fail-closed)."""


class TransportRejected(TransportError):
    """The mailbox was reached and refused the request."""


@dataclass
class PollResult:
    has_message: bool
    storage_id: Optional[str] = None
    envelope: Optional[bytes] = None


class TransportBase(ABC):
    """Base class for anonymous transports."""

    name: str = "base"

    @abstractmethod
    def connect(self) -> bool:
        """Establish the selected transport and report readiness."""

    @abstractmethod
    def is_connected(self) -> bool:
        """Return True if transport is currently ready."""

    @abstractmethod
    def create_mailbox(self, mailbox_address: str) -> Tuple[str, str, str]:
        """Create a mailbox and return (mailbox_id, read_cap, write_cap)."""

    @abstractmethod
    def submit(
        self,
        mailbox_address: str,
        mailbox_id: str,
        write_capability: str,
        envelope: bytes,
    ) -> bool:
        """Send an opaque 2700-byte envelope to a mailbox. Returns True on authenticated acceptance."""

    @abstractmethod
    def poll(
        self,
        mailbox_address: str,
        mailbox_id: str,
        read_capability: str,
    ) -> PollResult:
        """Retrieve one opaque envelope or an equally sized empty response."""

    @abstractmethod
    def delete(
        self,
        mailbox_address: str,
        mailbox_id: str,
        read_capability: str,
        storage_id: str,
    ) -> bool:
        """Remove a stored envelope after local persistence."""

    @abstractmethod
    def close(self) -> None:
        """Stop cleanly while preserving unsent local messages."""
