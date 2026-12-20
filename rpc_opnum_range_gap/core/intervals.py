"""Closed-interval integer sets over the opnum domain.

An :class:`IntervalSet` is an immutable, canonical union of disjoint, non-adjacent
closed integer intervals ``[lo, hi]`` (both ends included).  It supports the three
set operations the range-gap analysis needs - union, intersection and complement
within a bounded domain - plus cardinality and bounded enumeration.

The representation is kept small: overlapping and touching intervals are merged on
construction, so a set of every opnum from 0 to 73 is the single interval
``(0, 73)`` rather than 74 points.  Every operation is bounded: the number of
disjoint intervals in one set is capped (:data:`MAX_INTERVALS`), and enumerating a
set to an explicit list is capped (:data:`MAX_ENUMERATED`); exceeding either raises
:class:`~.errors.ParseError` rather than allocating without limit.  The class does
no I/O and holds no shared state.
"""

from __future__ import annotations

from typing import Iterable, List, Tuple

from .errors import ParseError

__all__ = ["MAX_ENUMERATED", "MAX_INTERVALS", "IntervalSet"]

#: Most disjoint intervals one set may hold; a malformed input that would exceed it raises.
MAX_INTERVALS = 1 << 16
#: Most integers one set may be enumerated to; :meth:`IntervalSet.to_list` raises above it.
MAX_ENUMERATED = 1 << 20


def _as_int(value: object, what: str) -> int:
    """``value`` as a plain integer, or :class:`ParseError` (booleans are not integers here)."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ParseError(f"{what} must be an integer, got {type(value).__name__}")
    return value


def _normalize(intervals: Iterable[object]) -> Tuple[Tuple[int, int], ...]:
    """Validate, drop empty, sort and merge overlapping or adjacent intervals into canonical form."""
    cleaned: List[Tuple[int, int]] = []
    for item in intervals:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise ParseError("an interval must be a (lo, hi) pair")
        lo = _as_int(item[0], "interval lower bound")
        hi = _as_int(item[1], "interval upper bound")
        if lo <= hi:  # lo > hi is the empty interval and is dropped
            cleaned.append((lo, hi))
    cleaned.sort()
    merged: List[Tuple[int, int]] = []
    for lo, hi in cleaned:
        if merged and lo <= merged[-1][1] + 1:
            prev_lo, prev_hi = merged[-1]
            if hi > prev_hi:
                merged[-1] = (prev_lo, hi)
        else:
            if len(merged) >= MAX_INTERVALS:
                raise ParseError(f"too many disjoint intervals (limit {MAX_INTERVALS})")
            merged.append((lo, hi))
    return tuple(merged)


class IntervalSet:
    """An immutable, canonical set of disjoint closed integer intervals."""

    __slots__ = ("_intervals",)

    def __init__(self, intervals: Iterable[object] = ()) -> None:
        self._intervals = _normalize(intervals)

    @classmethod
    def empty(cls) -> "IntervalSet":
        """The empty set."""
        return cls(())

    @classmethod
    def closed(cls, lo: object, hi: object) -> "IntervalSet":
        """The single closed interval ``[lo, hi]`` (empty when ``lo > hi``)."""
        return cls(((_as_int(lo, "lower bound"), _as_int(hi, "upper bound")),))

    def pairs(self) -> Tuple[Tuple[int, int], ...]:
        """The canonical ``(lo, hi)`` intervals, lowest first."""
        return self._intervals

    def is_empty(self) -> bool:
        return not self._intervals

    def cardinality(self) -> int:
        """How many integers the set contains (computed from the intervals, never enumerated)."""
        return sum(hi - lo + 1 for lo, hi in self._intervals)

    def __contains__(self, value: object) -> bool:
        if isinstance(value, bool) or not isinstance(value, int):
            return False
        for lo, hi in self._intervals:
            if lo <= value <= hi:
                return True
            if value < lo:
                break
        return False

    def union(self, other: "IntervalSet") -> "IntervalSet":
        """Every integer in this set or ``other``."""
        return IntervalSet(self._intervals + other._intervals)

    @classmethod
    def union_all(cls, sets: Iterable["IntervalSet"]) -> "IntervalSet":
        """Every integer in any of ``sets``, normalized once.

        Folding a union with repeated :meth:`union` re-sorts the whole accumulated run on
        every step, which is quadratic in the number of sets.  This gathers all intervals
        and normalizes a single time, so folding ``N`` disjoint sets is linearithmic.
        """
        collected: List[Tuple[int, int]] = []
        for item in sets:
            collected.extend(item._intervals)
        return cls(collected)

    def intersection(self, other: "IntervalSet") -> "IntervalSet":
        """Every integer in both this set and ``other`` (a merge walk over the two sorted runs)."""
        result: List[Tuple[int, int]] = []
        left = self._intervals
        right = other._intervals
        i = j = 0
        while i < len(left) and j < len(right):
            lo = max(left[i][0], right[j][0])
            hi = min(left[i][1], right[j][1])
            if lo <= hi:
                result.append((lo, hi))
            if left[i][1] < right[j][1]:
                i += 1
            else:
                j += 1
        return IntervalSet(result)

    def complement(self, lo: object, hi: object) -> "IntervalSet":
        """Every integer in ``[lo, hi]`` that is NOT in this set (the domain complement)."""
        low = _as_int(lo, "domain lower bound")
        high = _as_int(hi, "domain upper bound")
        if low > high:
            return IntervalSet.empty()
        gaps: List[Tuple[int, int]] = []
        cursor = low
        for start, end in self._intervals:
            if end < low or start > high:
                continue
            start = max(start, low)
            if start > cursor:
                gaps.append((cursor, start - 1))
            cursor = max(cursor, min(end, high) + 1)
            if cursor > high:
                break
        if cursor <= high:
            gaps.append((cursor, high))
        return IntervalSet(gaps)

    def to_list(self, limit: int = MAX_ENUMERATED) -> List[int]:
        """Every integer of the set, lowest first; :class:`ParseError` when it would exceed ``limit``."""
        total = self.cardinality()
        if total > limit:
            raise ParseError(f"cannot enumerate {total} opnums (limit {limit})")
        out: List[int] = []
        for lo, hi in self._intervals:
            out.extend(range(lo, hi + 1))
        return out

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, IntervalSet):
            return NotImplemented
        return self._intervals == other._intervals

    def __hash__(self) -> int:
        return hash(self._intervals)

    def __repr__(self) -> str:
        inside = ", ".join(f"[{lo}, {hi}]" for lo, hi in self._intervals)
        return f"IntervalSet({inside})"
