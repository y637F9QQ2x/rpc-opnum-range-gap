"""Compute the opnum range-gap: the opnums that escape a security callback's range restriction.

An RPC interface registers a dispatch table of ``opnum_count`` procedures (opnums ``0`` to
``opnum_count - 1``).  A security callback may gate a subset of them with range/relation checks
on the ProcNum operand.  When a procedure is added to the dispatch table but the callback's
range is not widened to cover it, that procedure stays reachable without the intended check -
the shape of CVE-2022-30216 (the srvsvc "Server" service), where a function added past the
callback's restricted opnum range remained remotely callable.

:func:`analyze_interface` folds the supplied guards into the enforced opnum set
(:mod:`.guards`), then takes the complement against the dispatch domain to yield the exact set
of opnums covered by no range check.  The dispatch domain is bounded (:data:`MAX_OPNUMS`); a
larger ``opnum_count`` is rejected rather than enumerated.  The module is pure: it never parses
bytes, only the supplied structured guard and cardinality data, and raises only
:class:`~.errors.ParseError`.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Sequence, Tuple

from .errors import ParseError
from .guards import enforced_set
from .intervals import IntervalSet

__all__ = ["MAX_OPNUMS", "GapReport", "analyze_interface"]

#: Largest dispatch table accepted: ProcNum is a 16-bit dispatch index, so a count beyond this
#: is malformed rather than a real interface, and is rejected before any enumeration.
MAX_OPNUMS = 1 << 16


@dataclass(frozen=True)
class GapReport:
    """The result of a range-gap analysis of one interface.

    ``enforced`` is the set of opnums the callback gates; ``uncovered`` is its complement
    within ``[0, opnum_count - 1]`` - the opnums that escape the range restriction.
    ``skipped_guards`` and ``warnings`` record guards that did not constrain the opnum.
    """

    opnum_count: int
    enforced: IntervalSet
    uncovered: IntervalSet
    combine: str
    guard_count: int
    skipped_guards: Tuple[Dict[str, Any], ...]
    warnings: Tuple[str, ...]

    @property
    def fully_covered(self) -> bool:
        """Whether every opnum of the dispatch table is gated (no gap)."""
        return self.uncovered.is_empty()

    @property
    def enforced_count(self) -> int:
        return self.enforced.cardinality()

    @property
    def uncovered_count(self) -> int:
        return self.uncovered.cardinality()


def _opnum_count(interface: Dict[str, Any]) -> int:
    value = interface.get("opnum_count")
    if isinstance(value, bool) or not isinstance(value, int):
        raise ParseError("opnum_count must be an integer")
    if value <= 0:
        raise ParseError(f"opnum_count must be positive, got {value}")
    if value > MAX_OPNUMS:
        raise ParseError(f"opnum_count {value} exceeds the maximum dispatch size {MAX_OPNUMS}")
    return value


def _guards(interface: Dict[str, Any]) -> Sequence[object]:
    guards = interface.get("callback_guards")
    if guards is None:
        return ()
    if not isinstance(guards, (list, tuple)):
        raise ParseError("callback_guards must be a list")
    return guards


def analyze_interface(interface: Dict[str, Any]) -> GapReport:
    """Analyze one interface description and return its :class:`GapReport`.

    ``interface`` is ``{"opnum_count": int, "callback_guards": [...], "combine": "union"}``;
    ``combine`` is optional and defaults to ``"union"``.
    """
    if not isinstance(interface, dict):
        raise ParseError("interface must be an object with 'opnum_count' and 'callback_guards'")
    opnum_count = _opnum_count(interface)
    guards = _guards(interface)
    combine = interface.get("combine", "union")
    if not isinstance(combine, str):
        raise ParseError("combine must be a string")
    enforced, skipped, warnings = enforced_set(opnum_count, guards, combine)
    uncovered = enforced.complement(0, opnum_count - 1)
    return GapReport(
        opnum_count=opnum_count,
        enforced=enforced,
        uncovered=uncovered,
        combine=combine,
        guard_count=len(guards),
        skipped_guards=tuple(skipped),
        warnings=tuple(warnings),
    )
