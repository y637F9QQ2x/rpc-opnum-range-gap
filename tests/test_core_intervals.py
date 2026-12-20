"""The closed-interval integer set."""

from __future__ import annotations

import pytest

from rpc_opnum_range_gap.core.errors import ParseError
from rpc_opnum_range_gap.core.intervals import MAX_INTERVALS, IntervalSet


def test_empty_set():
    empty = IntervalSet.empty()
    assert empty.is_empty() and empty.pairs() == () and empty.cardinality() == 0
    assert empty.to_list() == []


def test_closed_interval_and_empty_when_reversed():
    assert IntervalSet.closed(3, 7).pairs() == ((3, 7),)
    assert IntervalSet.closed(5, 4).is_empty()  # lo > hi is empty
    assert IntervalSet.closed(4, 4).pairs() == ((4, 4),)


def test_construction_merges_overlapping_and_adjacent():
    merged = IntervalSet([(0, 3), (4, 6), (2, 2), (10, 12)])
    assert merged.pairs() == ((0, 6), (10, 12))  # 0-3 and 4-6 touch, so they merge
    assert IntervalSet([(0, 5), (1, 2)]).pairs() == ((0, 5),)  # nested
    assert IntervalSet([(5, 6), (0, 1)]).pairs() == ((0, 1), (5, 6))  # sorted


def test_construction_drops_empty_intervals():
    assert IntervalSet([(5, 4), (1, 1)]).pairs() == ((1, 1),)


def test_construction_rejects_bad_shapes_and_types():
    with pytest.raises(ParseError, match="must be a .lo, hi. pair"):
        IntervalSet([(1,)])
    with pytest.raises(ParseError, match="must be a .lo, hi. pair"):
        IntervalSet([5])
    with pytest.raises(ParseError, match="integer"):
        IntervalSet([("a", 2)])
    with pytest.raises(ParseError, match="integer"):
        IntervalSet([(True, 2)])  # booleans are not integers here


def test_closed_rejects_non_integers():
    with pytest.raises(ParseError):
        IntervalSet.closed("a", 2)


def test_cardinality_and_contains():
    interval_set = IntervalSet([(0, 2), (10, 10)])
    assert interval_set.cardinality() == 4
    assert 0 in interval_set and 2 in interval_set and 10 in interval_set
    assert 3 not in interval_set and 9 not in interval_set and -1 not in interval_set
    assert True not in interval_set and "x" not in interval_set  # non-ints are never members


def test_union():
    left = IntervalSet([(0, 2)])
    right = IntervalSet([(5, 7)])
    assert left.union(right).pairs() == ((0, 2), (5, 7))
    assert left.union(IntervalSet([(3, 4)])).pairs() == ((0, 4),)  # adjacency merges across the union


def test_union_all():
    assert IntervalSet.union_all(()).is_empty()
    assert IntervalSet.union_all([IntervalSet([(5, 6)])]).pairs() == ((5, 6),)
    sets = [IntervalSet([(2 * i, 2 * i)]) for i in range(5)]  # 0, 2, 4, 6, 8
    assert IntervalSet.union_all(sets).pairs() == ((0, 0), (2, 2), (4, 4), (6, 6), (8, 8))
    # union_all agrees with a repeated pairwise union, but normalizes only once
    touching = [IntervalSet([(0, 1)]), IntervalSet([(2, 3)]), IntervalSet([(1, 2)])]
    assert IntervalSet.union_all(touching).pairs() == ((0, 3),)


def test_intersection():
    left = IntervalSet([(0, 10), (20, 30)])
    right = IntervalSet([(5, 25)])
    assert left.intersection(right).pairs() == ((5, 10), (20, 25))
    assert left.intersection(IntervalSet.empty()).is_empty()
    assert IntervalSet([(0, 1)]).intersection(IntervalSet([(2, 3)])).is_empty()


def test_complement_within_domain():
    enforced = IntervalSet([(64, 73)])
    gap = enforced.complement(0, 74)
    assert gap.pairs() == ((0, 63), (74, 74))
    assert enforced.complement(64, 73).is_empty()  # fully covered
    assert IntervalSet.empty().complement(0, 5).pairs() == ((0, 5),)


def test_complement_edges():
    assert IntervalSet([(0, 3)]).complement(5, 2).is_empty()  # empty domain
    # intervals entirely outside the domain are ignored
    assert IntervalSet([(100, 200)]).complement(0, 10).pairs() == ((0, 10),)
    assert IntervalSet([(-5, -1)]).complement(0, 10).pairs() == ((0, 10),)
    # an interval that covers the whole domain leaves no gap
    assert IntervalSet([(0, 100)]).complement(0, 10).is_empty()
    # a trailing gap after the last interval
    assert IntervalSet([(0, 4)]).complement(0, 9).pairs() == ((5, 9),)


def test_to_list_and_limit():
    assert IntervalSet([(0, 2), (5, 5)]).to_list() == [0, 1, 2, 5]
    with pytest.raises(ParseError, match="cannot enumerate"):
        IntervalSet([(0, 10)]).to_list(limit=5)


def test_equality_and_hash_and_repr():
    a = IntervalSet([(0, 3)])
    b = IntervalSet([(0, 1), (2, 3)])  # same set, different construction
    assert a == b and hash(a) == hash(b)
    assert a != IntervalSet([(0, 2)])
    assert (a == "not a set") is False
    assert repr(a) == "IntervalSet([0, 3])"
    assert repr(IntervalSet.empty()) == "IntervalSet()"


def test_too_many_intervals_is_rejected():
    disjoint = [(i * 2, i * 2) for i in range(MAX_INTERVALS + 1)]
    with pytest.raises(ParseError, match="too many disjoint intervals"):
        IntervalSet(disjoint)
