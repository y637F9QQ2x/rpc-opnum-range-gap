"""Randomized robustness checks: the core raises only ParseError and the set algebra holds its invariants."""

from __future__ import annotations

import random

from rpc_opnum_range_gap.core.errors import ParseError
from rpc_opnum_range_gap.core.gap import MAX_OPNUMS, analyze_interface
from rpc_opnum_range_gap.core.guards import MAX_GUARDS, enforced_set
from rpc_opnum_range_gap.core.intervals import MAX_INTERVALS, IntervalSet
from rpc_opnum_range_gap.core.report import rpc_opnum_range_gap

ITERATIONS = 2500
RELATIONS = ["<=", ">=", "==", "range", "!=", "<", None, 5, [], {}, ["=="]]
OPERANDS = ["ProcNum", "opnum", "OpNum", "AuthLevel", "SID", None, 7, ""]
COMBINERS = ["union", "intersection", "both", None, 3, [], {}, ["union"]]


def _random_value(rng):
    return rng.choice([rng.randrange(-20, 200), -1, 0, 1, True, "x", None, 1.5])


def _random_guard(rng):
    guard = {"relation": rng.choice(RELATIONS)}
    if rng.random() < 0.85:
        guard["operand"] = rng.choice(OPERANDS)
    if rng.random() < 0.85:
        guard["lo"] = _random_value(rng)
    if rng.random() < 0.85:
        guard["hi"] = _random_value(rng)
    # Occasionally hand in something that is not a guard object at all.
    return guard if rng.random() < 0.9 else rng.choice([5, "x", None, [1]])


def _random_interface(rng):
    interface = {}
    if rng.random() < 0.9:
        interface["opnum_count"] = rng.choice([rng.randrange(-5, 300), 0, 1, True, "x", None, 1 << 20])
    if rng.random() < 0.9:
        interface["callback_guards"] = [_random_guard(rng) for _ in range(rng.randrange(6))]
    if rng.random() < 0.3:
        interface["combine"] = rng.choice(COMBINERS)
    return interface if rng.random() < 0.95 else rng.choice([[1, 2], "x", None, 5])


def test_analyze_interface_raises_only_parse_error():
    rng = random.Random(0x30216)
    produced = 0
    for _ in range(ITERATIONS):
        interface = _random_interface(rng)
        try:
            report = analyze_interface(interface)
            result = rpc_opnum_range_gap(interface)
        except ParseError:
            continue
        produced += 1
        # Every opnum of the dispatch table is either covered or uncovered, never both.
        domain = set(range(report.opnum_count))
        enforced = set(report.enforced.to_list())
        uncovered = set(report.uncovered.to_list())
        assert enforced <= domain and uncovered <= domain
        assert enforced & uncovered == set()
        assert enforced | uncovered == domain
        assert report.enforced_count + report.uncovered_count == report.opnum_count
        assert result["uncovered_opnums"] == sorted(uncovered)
        assert len(result["per_opnum_verdict"]) == report.opnum_count
    assert produced > 0  # the generator must reach the happy path too


def test_enforced_set_raises_only_parse_error():
    rng = random.Random(0x2022)
    for _ in range(ITERATIONS):
        count = rng.randrange(1, 200)
        guards = [_random_guard(rng) for _ in range(rng.randrange(5))]
        combine = rng.choice(COMBINERS)
        try:
            enforced, skipped, warnings = enforced_set(count, guards, combine)
        except ParseError:
            continue
        assert len(skipped) == len(warnings)
        assert enforced.complement(0, count - 1).intersection(enforced).is_empty()
        for lo, hi in enforced.pairs():
            assert 0 <= lo <= hi <= count - 1


def test_interval_algebra_invariants():
    rng = random.Random(0x516)
    for _ in range(ITERATIONS):
        a = _random_set(rng)
        b = _random_set(rng)
        union = a.union(b)
        inter = a.intersection(b)
        assert inter.cardinality() <= min(a.cardinality(), b.cardinality())
        assert union.cardinality() >= max(a.cardinality(), b.cardinality())
        # intersection is a subset of both; union is a superset of both
        for value in inter.to_list():
            assert value in a and value in b
        for value in a.to_list():
            assert value in union
        # complement within a domain is disjoint from the set and together they fill the domain
        lo = rng.randrange(-10, 10)
        hi = lo + rng.randrange(0, 40)
        comp = a.intersection(IntervalSet.closed(lo, hi)).complement(lo, hi)
        inside = a.intersection(IntervalSet.closed(lo, hi))
        assert comp.intersection(inside).is_empty()
        assert comp.cardinality() + inside.cardinality() == hi - lo + 1


def _random_set(rng):
    intervals = []
    for _ in range(rng.randrange(4)):
        lo = rng.randrange(-20, 40)
        intervals.append((lo, lo + rng.randrange(-2, 12)))  # some are empty (hi < lo)
    return IntervalSet(intervals)


def test_union_fold_is_bounded_at_full_guard_scale():
    """Folding the maximum number of disjoint '==' guards stays bounded (no quadratic hang).

    This exercises the regime the small fuzz cases never reach: MAX_GUARDS disjoint singleton
    guards combined with the default 'union'.  The guarantee is functional - the result is
    correct and its interval count stays within MAX_INTERVALS - not a wall-clock budget, but a
    quadratic fold would never complete this at all.
    """
    guards = [{"relation": "==", "operand": "opnum", "lo": 2 * i} for i in range(MAX_GUARDS)]
    enforced, skipped, warnings = enforced_set(MAX_OPNUMS, guards, "union")
    # Even opnums 0..65534 fall inside the domain [0, 65535]; the odd 65535 ceiling is excluded.
    assert enforced.cardinality() == MAX_OPNUMS // 2
    assert len(enforced.pairs()) <= MAX_INTERVALS
    assert skipped == () and warnings == ()


def test_union_fold_matches_a_single_normalization():
    """union_all folding agrees with building one IntervalSet from every guarded point."""
    guards = [{"relation": "==", "operand": "opnum", "lo": 3 * i} for i in range(4000)]
    enforced, _, _ = enforced_set(1 << 16, guards, "union")
    expected = IntervalSet([(3 * i, 3 * i) for i in range(4000) if 3 * i <= (1 << 16) - 1])
    assert enforced == expected


def test_per_opnum_verdict_is_bounded_at_full_domain_scale():
    """to_dict over the full domain with many intervals stays bounded (no quadratic scan).

    The per-opnum verdict is built by a single linear pass, so a near-full dispatch domain with
    thousands of disjoint enforced intervals classifies every opnum once.  Asserted functionally:
    the verdict has exactly one entry per opnum and agrees with the interval membership.
    """
    count = MAX_OPNUMS - 1  # domain [0, 65534]
    guards = [{"relation": "==", "operand": "opnum", "lo": 2 * i} for i in range(count // 2 + 1)]
    result = rpc_opnum_range_gap({"opnum_count": count, "combine": "union", "callback_guards": guards})
    verdict = result["per_opnum_verdict"]
    assert len(verdict) == count
    covered = sum(1 for value in verdict.values() if value == "covered")
    assert covered == result["enforced_count"]
    # Every even opnum in the domain is covered, every odd one is not.
    assert verdict["0"] == "covered" and verdict["1"] == "uncovered"
    assert verdict[str(count - 1)] == "covered"  # 65534 is even


def test_interval_construction_raises_only_parse_error():
    rng = random.Random(0xBADBAD)
    shapes = [lambda r: (r.randrange(-5, 5), r.randrange(-5, 5)),
              lambda r: (r.choice(["x", None, True, 1.5]), r.randrange(5)),
              lambda r: (r.randrange(5),),
              lambda r: r.choice([5, "x", None]),
              lambda r: (r.randrange(5), r.choice([True, "y", 2.0]))]
    for _ in range(ITERATIONS):
        items = [rng.choice(shapes)(rng) for _ in range(rng.randrange(5))]
        try:
            interval_set = IntervalSet(items)
        except ParseError:
            continue
        # a successfully built set is canonical: sorted, disjoint and non-adjacent
        pairs = interval_set.pairs()
        for (lo1, hi1), (lo2, hi2) in zip(pairs, pairs[1:]):
            assert lo1 <= hi1 and hi1 + 1 < lo2
