"""Analyzing an interface description into a range-gap report."""

from __future__ import annotations

import pytest

from rpc_opnum_range_gap.core.errors import ParseError
from rpc_opnum_range_gap.core.gap import MAX_OPNUMS, analyze_interface


def test_cve_2022_30216_shape():
    # srvsvc: the callback gates opnums 64-73, but the dispatch table has 75 procedures,
    # so opnum 74 (added later) escapes the range restriction.
    report = analyze_interface({"opnum_count": 75,
                                "callback_guards": [{"operand": "ProcNum", "relation": "range",
                                                     "lo": 64, "hi": 73}]})
    assert report.opnum_count == 75
    assert report.enforced.pairs() == ((64, 73),)
    assert report.uncovered.pairs() == ((0, 63), (74, 74))
    assert report.enforced_count == 10 and report.uncovered_count == 65
    assert report.fully_covered is False
    assert report.guard_count == 1 and report.combine == "union"


def test_fully_covered():
    report = analyze_interface({"opnum_count": 8, "callback_guards": [{"relation": "range", "lo": 0, "hi": 7}]})
    assert report.fully_covered is True and report.uncovered.is_empty()
    assert report.uncovered_count == 0 and report.enforced_count == 8


def test_no_guards_means_nothing_is_covered():
    report = analyze_interface({"opnum_count": 4})
    assert report.enforced.is_empty() and report.uncovered.to_list() == [0, 1, 2, 3]
    assert report.guard_count == 0


def test_null_guards_is_treated_as_empty():
    report = analyze_interface({"opnum_count": 4, "callback_guards": None})
    assert report.uncovered_count == 4


def test_skipped_guards_are_recorded():
    report = analyze_interface({"opnum_count": 10,
                                "callback_guards": [{"operand": "AuthLevel", "relation": "<=", "hi": 2}]})
    assert report.skipped_guards and report.warnings
    assert report.uncovered_count == 10  # the non-opnum guard constrains nothing


def test_combine_intersection():
    report = analyze_interface({"opnum_count": 20, "combine": "intersection",
                                "callback_guards": [{"relation": ">=", "lo": 5}, {"relation": "<=", "hi": 9}]})
    assert report.enforced.to_list() == [5, 6, 7, 8, 9]


def test_interface_must_be_an_object():
    with pytest.raises(ParseError, match="must be an object"):
        analyze_interface([1, 2, 3])


def test_opnum_count_must_be_a_positive_integer():
    with pytest.raises(ParseError, match="must be an integer"):
        analyze_interface({"opnum_count": "x"})
    with pytest.raises(ParseError, match="must be an integer"):
        analyze_interface({"opnum_count": True})
    with pytest.raises(ParseError, match="must be positive"):
        analyze_interface({"opnum_count": 0})
    with pytest.raises(ParseError, match="must be positive"):
        analyze_interface({"opnum_count": -3})


def test_opnum_count_upper_bound():
    with pytest.raises(ParseError, match="exceeds the maximum"):
        analyze_interface({"opnum_count": MAX_OPNUMS + 1})
    report = analyze_interface({"opnum_count": MAX_OPNUMS, "callback_guards": [{"relation": "<=", "hi": 0}]})
    assert report.opnum_count == MAX_OPNUMS


def test_callback_guards_must_be_a_list():
    with pytest.raises(ParseError, match="must be a list"):
        analyze_interface({"opnum_count": 4, "callback_guards": {"relation": "=="}})


def test_combine_must_be_a_string():
    with pytest.raises(ParseError, match="combine must be a string"):
        analyze_interface({"opnum_count": 4, "combine": 5})


def test_dead_guards_are_carried_into_the_report():
    report = analyze_interface({"opnum_count": 75, "callback_guards": [{"relation": "range", "lo": 80, "hi": 90}]})
    assert report.uncovered_count == 75 and report.enforced.is_empty()
    assert report.warnings == ()  # the skipped-guard warnings stay as they were
    assert len(report.dead_guards) == 1 and len(report.dead_warnings) == 1
    assert report.all_warnings == report.dead_warnings


def test_all_warnings_lists_skipped_then_dead():
    report = analyze_interface({"opnum_count": 10, "callback_guards": [
        {"operand": "SID", "relation": "==", "lo": 1}, {"relation": "<=", "hi": -1}]})
    assert report.all_warnings == report.warnings + report.dead_warnings
    assert "does not constrain" in report.all_warnings[0] and "gates no opnum" in report.all_warnings[1]


def test_baseline_absent_by_default():
    report = analyze_interface({"opnum_count": 75})
    assert report.baseline_opnum_count is None and report.added.is_empty() and report.added_uncovered.is_empty()


def test_baseline_marks_the_appended_opnums():
    # The CVE-2022-30216 shape seen as a patch delta: the earlier build had 74 procedures.
    report = analyze_interface({"opnum_count": 75, "baseline_opnum_count": 74,
                                "callback_guards": [{"relation": "range", "lo": 64, "hi": 73}]})
    assert report.baseline_opnum_count == 74
    assert report.added.pairs() == ((74, 74),)
    assert report.added_uncovered.pairs() == ((74, 74),)


def test_baseline_with_every_added_opnum_covered():
    report = analyze_interface({"opnum_count": 80, "baseline_opnum_count": 74,
                                "callback_guards": [{"relation": ">=", "lo": 64}]})
    assert report.added.pairs() == ((74, 79),) and report.added_uncovered.is_empty()


@pytest.mark.parametrize("baseline", [75, 100])
def test_baseline_not_smaller_than_the_table_adds_nothing(baseline):
    report = analyze_interface({"opnum_count": 75, "baseline_opnum_count": baseline})
    assert report.added.is_empty() and report.added_uncovered.is_empty()


def test_baseline_larger_than_the_table_is_warned():
    report = analyze_interface({"opnum_count": 74, "baseline_opnum_count": 75,
                                "callback_guards": [{"relation": "range", "lo": "0x40", "hi": "0x49"}]})
    assert report.added.is_empty() and report.added_uncovered.is_empty()
    assert len(report.baseline_warnings) == 1
    assert "75 is larger than opnum_count 74" in report.baseline_warnings[0]
    assert report.all_warnings == report.baseline_warnings
    assert report.warnings == () and report.dead_warnings == ()


@pytest.mark.parametrize("baseline", [None, 74, 75])
def test_baseline_not_larger_than_the_table_has_no_baseline_warning(baseline):
    report = analyze_interface({"opnum_count": 75, "baseline_opnum_count": baseline})
    assert report.baseline_warnings == () and report.all_warnings == ()


def test_null_baseline_is_treated_as_absent():
    assert analyze_interface({"opnum_count": 4, "baseline_opnum_count": None}).baseline_opnum_count is None


def test_baseline_must_be_a_positive_bounded_integer():
    for bad in ("x", True, 1.5, [], "0x4a"):
        with pytest.raises(ParseError, match="baseline_opnum_count must be an integer"):
            analyze_interface({"opnum_count": 4, "baseline_opnum_count": bad})
    for bad in (0, -3):
        with pytest.raises(ParseError, match="baseline_opnum_count must be positive"):
            analyze_interface({"opnum_count": 4, "baseline_opnum_count": bad})
    with pytest.raises(ParseError, match="exceeds the maximum"):
        analyze_interface({"opnum_count": 4, "baseline_opnum_count": MAX_OPNUMS + 1})
