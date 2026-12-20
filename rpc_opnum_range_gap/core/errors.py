"""Exceptions the core raises on purpose."""

from __future__ import annotations

from typing import Optional

__all__ = ["ParseError", "RpcOpnumError"]


class RpcOpnumError(Exception):
    """Base class of every error this core raises on purpose."""


class ParseError(RpcOpnumError, ValueError):
    """A malformed interface description or guard fact.

    ``field`` names the offending part of the input when it is known; ``reason``
    is the message without that prefix.
    """

    def __init__(self, message: str, field: Optional[str] = None) -> None:
        super().__init__(message if field is None else f"{field}: {message}")
        self.reason = message
        self.field = field
