"""Fold security-callback range/relation guards on the ProcNum operand into the enforced opnum set.

The caller supplies the guard facts extracted for the ProcNum/opnum operand of the security
callback (by any tool that reads the callback's conditions, or by hand from its decompiled
code).  Each guard is an object:

    {"operand": "ProcNum", "relation": "<=" | "<" | ">=" | ">" | "==" | "range", "lo": int, "hi": int}

A bound is an integer, or a string of ``0x`` followed by one to eight hexadecimal digits (as
disassembly prints it); any other string is malformed.  The ``operand`` names which value the
predicate constrains; a guard on anything other than the opnum does not restrict which
procedures reach the dispatch table and is skipped (with a note).  A missing ``operand`` is
taken as the opnum, the contract default.  Each relation maps to a closed interval of opnums the
callback gates:

* ``==``   -> ``[value, value]``        (``value`` is ``lo``, or ``hi`` when ``lo`` is absent)
* ``<=``   -> ``[0, bound]``            (``bound`` is ``hi``, or ``lo`` when ``hi`` is absent)
* ``<``    -> ``[0, bound - 1]``        (``bound`` is ``hi``, or ``lo`` when ``hi`` is absent)
* ``>=``   -> ``[bound, domain_hi]``    (``bound`` is ``lo``, or ``hi`` when ``lo`` is absent)
* ``>``    -> ``[bound + 1, domain_hi]`` (``bound`` is ``lo``, or ``hi`` when ``lo`` is absent)
* ``range``-> ``[lo, hi]``              (both required, ``lo <= hi``)

The guards are combined into one enforced set: ``union`` (the default) treats each guard as a
set of gated opnums and takes their union, which matches a callback that gates opnums with a
chain of equalities or several ranges; ``intersection`` treats the guards as a conjunction, which
matches a single ``lo <= ProcNum <= hi`` window expressed as two bounds.  The result is clamped
to the dispatch domain ``[0, domain_hi]``.

A guard whose interval holds no opnum of the dispatch domain (a negative bound, a bound at or
beyond ``opnum_count``) gates nothing, and an intersection of guards that is empty gates
nothing either; both usually mean a mis-transcribed bound or a stale ``opnum_count``.
:func:`fold_guards` reports them as dead guards with a warning each, so they are never ignored
in silence.  The module is pure: no I/O, no shared state; it raises only
:class:`~.errors.ParseError` on malformed guard facts.
"""

from __future__ import annotations

from typing import Any, Dict, List, NamedTuple, Sequence, Tuple

from .errors import ParseError
from .intervals import IntervalSet

__all__ = [
    "COMBINERS",
    "MAX_GUARDS",
    "MAX_HEX_DIGITS",
    "RELATIONS",
    "GuardFold",
    "enforced_set",
    "fold_guards",
    "is_opnum_operand",
]

#: The relations a guard may carry.
RELATIONS = frozenset(("<=", "<", ">=", ">", "==", "range"))
#: Most hexadecimal digits a ``0x`` string bound may carry (a bound beyond 32 bits is malformed).
MAX_HEX_DIGITS = 8
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
#: The ways several guards may be folded into one enforced set.
COMBINERS = frozenset(("union", "intersection"))
#: Most guards folded in one call; a larger list is rejected rather than processed unbounded.
MAX_GUARDS = 1 << 16


#: Whole tokens that name the opnum on their own (written with no case or word boundary).
_WHOLE_OPNUM_TOKENS = frozenset(("opnum", "procnum"))
#: Tokens that introduce the procedure/operation an index belongs to.
_PROC_TOKENS = frozenset(("proc", "procedure", "op", "opcode", "operation"))
#: Tokens that name the index/number itself.
_NUM_TOKENS = frozenset(("num", "number", "no", "idx", "index"))


def _operand_tokens(operand: str) -> List[str]:
    """Split ``operand`` into lowercase words on non-alphanumeric, camelCase and letter/digit breaks.

    Word-boundary tokens are matched instead of a bare substring so that an unrelated name
    that merely embeds the letters (``stopnumber``, ``coopnumber``) is not taken as the opnum.
    """
    tokens: List[str] = []
    current: List[str] = []
    prev = ""
    for char in operand:
        if not char.isalnum():
            if current:
                tokens.append("".join(current))
                current = []
            prev = ""
            continue
        if current and ((prev.islower() and char.isupper()) or (prev.isdigit() != char.isdigit())):
            tokens.append("".join(current))
            current = []
        current.append(char.lower())
        prev = char
    if current:
        tokens.append("".join(current))
    return tokens


def is_opnum_operand(operand: object) -> bool:
    """Whether ``operand`` names the opnum/ProcNum (a missing operand is taken as the opnum)."""
    if operand is None:
        return True
    if not isinstance(operand, str):
        return False
    tokens = _operand_tokens(operand)
    if not tokens:
        return False
    if any(token in _WHOLE_OPNUM_TOKENS for token in tokens):
        return True
    return any(
        first in _PROC_TOKENS and second in _NUM_TOKENS
        for first, second in zip(tokens, tokens[1:])
    )


def _hex_value(text: str, what: str) -> int:
    """The value of a ``0x``-prefixed hexadecimal bound (one to :data:`MAX_HEX_DIGITS` digits)."""
    digits = text[2:] if text[:2] in ("0x", "0X") else ""
    if not digits or len(digits) > MAX_HEX_DIGITS or not all(char in _HEX_DIGITS for char in digits):
        shown = text if len(text) <= 32 else text[:32] + "..."
        raise ParseError(f"{what} must be an integer or a 0x-prefixed hex string of at most "
                         f"{MAX_HEX_DIGITS} digits, got {shown!r}")
    return int(digits, 16)


def _bound(guard: Dict[str, Any], primary: str, fallback: str, what: str) -> int:
    """The integer bound of a guard, read from ``primary`` or else ``fallback``."""
    value = guard.get(primary)
    if value is None:
        value = guard.get(fallback)
    if value is None:
        raise ParseError(f"guard needs {primary!r} for a {what}")
    if isinstance(value, str):
        return _hex_value(value, what)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ParseError(f"{what} must be an integer, got {type(value).__name__}")
    return value


def _guard_interval(guard: Dict[str, Any], domain_hi: int) -> IntervalSet:
    """The closed opnum interval one guard gates (before clamping to the domain)."""
    relation = guard.get("relation")
    if not isinstance(relation, str) or relation not in RELATIONS:
        raise ParseError(f"unknown relation {relation!r}; expected one of {sorted(RELATIONS)}")
    if relation == "==":
        value = _bound(guard, "lo", "hi", "== value")
        return IntervalSet.closed(value, value)
    if relation == "<=":
        return IntervalSet.closed(0, _bound(guard, "hi", "lo", "<= bound"))
    if relation == "<":
        return IntervalSet.closed(0, _bound(guard, "hi", "lo", "< bound") - 1)
    if relation == ">=":
        return IntervalSet.closed(_bound(guard, "lo", "hi", ">= bound"), domain_hi)
    if relation == ">":
        return IntervalSet.closed(_bound(guard, "lo", "hi", "> bound") + 1, domain_hi)
    low = guard.get("lo")
    high = guard.get("hi")
    if low is None or high is None:
        raise ParseError("a range guard needs both 'lo' and 'hi'")
    low_i = _bound(guard, "lo", "lo", "range lo")
    high_i = _bound(guard, "hi", "hi", "range hi")
    if low_i > high_i:
        raise ParseError(f"range lo ({low_i}) is greater than hi ({high_i})")
    return IntervalSet.closed(low_i, high_i)


class GuardFold(NamedTuple):
    """The outcome of folding guards: the enforced set and every note about the guards.

    ``skipped``/``warnings`` cover guards on another operand (one entry and one line each);
    ``dead``/``dead_warnings`` cover opnum guards that gate no opnum of the dispatch domain,
    and an intersection that is empty although opnum guards were given (``dead_warnings``
    carries one line for it; ``dead`` lists only the individual guards).
    """

    enforced: IntervalSet
    skipped: Tuple[Dict[str, Any], ...]
    warnings: Tuple[str, ...]
    dead: Tuple[Dict[str, Any], ...]
    dead_warnings: Tuple[str, ...]


def fold_guards(opnum_count: int, guards: Sequence[object], combine: str = "union") -> GuardFold:
    """Fold ``guards`` into the enforced opnum set, clamped to ``[0, opnum_count - 1]``.

    Besides the enforced set and the skipped guards (see :func:`enforced_set`), the result
    names every opnum guard whose interval holds no opnum of the domain, and notes an empty
    intersection of opnum guards, so a mis-transcribed bound or a stale ``opnum_count`` is
    reported rather than silently turning every opnum into an uncovered one.
    """
    if not isinstance(combine, str) or combine not in COMBINERS:
        raise ParseError(f"combine must be one of {sorted(COMBINERS)}, got {combine!r}")
    if len(guards) > MAX_GUARDS:
        raise ParseError(f"too many guards ({len(guards)}); the limit is {MAX_GUARDS}")
    domain_hi = opnum_count - 1
    domain = IntervalSet.closed(0, domain_hi)
    intervals: List[IntervalSet] = []
    skipped: List[Dict[str, Any]] = []
    warnings: List[str] = []
    dead: List[Dict[str, Any]] = []
    dead_warnings: List[str] = []
    for index, guard in enumerate(guards):
        if not isinstance(guard, dict):
            raise ParseError(f"guard #{index} must be an object, got {type(guard).__name__}")
        operand = guard.get("operand")
        if not is_opnum_operand(operand):
            skipped.append({"index": index, "operand": operand, "reason": "not an opnum operand"})
            warnings.append(
                f"guard #{index} on operand {operand!r} does not constrain the opnum and was skipped"
            )
            continue
        interval = _guard_interval(guard, domain_hi)
        if interval.intersection(domain).is_empty():
            relation = guard.get("relation")
            dead.append({"index": index, "operand": operand, "relation": relation,
                         "reason": "gates no opnum of the dispatch table"})
            dead_warnings.append(
                f"guard #{index} ({relation}) gates no opnum of the dispatch table (0 to {domain_hi}); "
                f"check its bound and the opnum_count"
            )
        intervals.append(interval)
    if not intervals:
        return GuardFold(IntervalSet.empty(), tuple(skipped), tuple(warnings), (), ())
    if combine == "union":
        enforced = IntervalSet.union_all(intervals)
    else:
        enforced = intervals[0]
        for interval in intervals[1:]:
            enforced = enforced.intersection(interval)
    enforced = enforced.intersection(domain)
    if combine == "intersection" and len(intervals) > 1 and enforced.is_empty() and not dead:
        dead_warnings.append(
            f"the intersection of the {len(intervals)} opnum guards is empty within the dispatch table "
            f"(0 to {domain_hi}): the bounds contradict each other, so no opnum is gated"
        )
    return GuardFold(enforced, tuple(skipped), tuple(warnings), tuple(dead), tuple(dead_warnings))


def enforced_set(
    opnum_count: int, guards: Sequence[object], combine: str = "union"
) -> Tuple[IntervalSet, Tuple[Dict[str, Any], ...], Tuple[str, ...]]:
    """Fold ``guards`` into the enforced opnum set, clamped to ``[0, opnum_count - 1]``.

    Returns ``(enforced, skipped, warnings)``: ``skipped`` records the guards that do not
    constrain the opnum (one entry each), and ``warnings`` carries a human-readable line for
    every skipped guard so no guard is dropped silently.  :func:`fold_guards` returns the same
    plus the dead-guard notes.
    """
    fold = fold_guards(opnum_count, guards, combine)
    return fold.enforced, fold.skipped, fold.warnings
