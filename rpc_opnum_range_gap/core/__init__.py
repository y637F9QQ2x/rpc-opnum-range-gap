"""Pure-Python core of RPC Opnum Range-Gap Finder (no Binary Ninja, no I/O, no shared state)."""

from __future__ import annotations

from .errors import ParseError, RpcOpnumError
from .gap import MAX_OPNUMS, GapReport, analyze_interface
from .guards import (
    COMBINERS,
    MAX_GUARDS,
    MAX_HEX_DIGITS,
    RELATIONS,
    GuardFold,
    enforced_set,
    fold_guards,
    is_opnum_operand,
)
from .intervals import MAX_ENUMERATED, MAX_INTERVALS, IntervalSet
from .report import markdown_report, plaintext_report, rpc_opnum_range_gap, to_dict

__all__ = [
    "COMBINERS",
    "GapReport",
    "GuardFold",
    "IntervalSet",
    "MAX_ENUMERATED",
    "MAX_GUARDS",
    "MAX_HEX_DIGITS",
    "MAX_INTERVALS",
    "MAX_OPNUMS",
    "ParseError",
    "RELATIONS",
    "RpcOpnumError",
    "analyze_interface",
    "enforced_set",
    "fold_guards",
    "is_opnum_operand",
    "markdown_report",
    "plaintext_report",
    "rpc_opnum_range_gap",
    "to_dict",
]
