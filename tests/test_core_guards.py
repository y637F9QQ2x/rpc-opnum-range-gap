"""Folding ProcNum guards into the enforced opnum set."""

from __future__ import annotations

import pytest

from rpc_opnum_range_gap.core.errors import ParseError
from rpc_opnum_range_gap.core.guards import MAX_GUARDS, enforced_set, is_opnum_operand


def test_is_opnum_operand():
    assert is_opnum_operand(None) is True  # a missing operand is the opnum by default
    assert is_opnum_operand("ProcNum") and is_opnum_operand("opnum") and is_opnum_operand("OpNum")
    assert is_opnum_operand("proc_num") and is_opnum_operand("ProcedureNumber")
    assert is_opnum_operand("procedure index")
    assert is_opnum_operand("AuthenticationLevel") is False
    assert is_opnum_operand("") is False
    assert is_opnum_operand(5) is False


def test_is_opnum_operand_rejects_embedded_substrings():
    """A name that merely embeds the letters 'opnum'/'procnum' must not be taken as the opnum."""
    for name in ("stopnumber", "StopNumber", "coopnumber", "stop number", "Backstop",
                 "groupnumber", "coProcName", "AuthLevel", "InterfaceId", "ClientPid"):
        assert is_opnum_operand(name) is False, name
    for name in ("ProcNum", "opnum", "OpNum", "PROCNUM", "proc_num", "ProcedureNumber",
                 "procedure index", "OpNo", "ProcIndex", "operation number", "ProcNum2"):
        assert is_opnum_operand(name) is True, name


def test_embedded_substring_operand_is_skipped_not_folded():
    """A guard on 'StopNumber' does not constrain the opnum, so it is skipped, not enforced."""
    enforced, skipped, warnings = enforced_set(
        50, [{"operand": "StopNumber", "relation": "==", "lo": 7},
             {"operand": "ProcNum", "relation": "==", "lo": 3}], "union")
    assert enforced.to_list() == [3]
    assert len(skipped) == 1 and skipped[0]["operand"] == "StopNumber"
    assert len(warnings) == 1


def _only(interface_guards, count=100, combine="union"):
    enforced, skipped, warnings = enforced_set(count, interface_guards, combine)
    return enforced, skipped, warnings


def test_equality_guard():
    enforced, skipped, _ = _only([{"relation": "==", "lo": 9}])
    assert enforced.to_list() == [9] and skipped == ()


def test_equality_guard_uses_hi_when_lo_absent():
    enforced, _, _ = _only([{"relation": "==", "hi": 3}])
    assert enforced.to_list() == [3]


def test_less_equal_guard():
    enforced, _, _ = _only([{"relation": "<=", "hi": 5}])
    assert enforced.to_list() == [0, 1, 2, 3, 4, 5]


def test_greater_equal_guard_is_clamped_to_the_domain():
    enforced, _, _ = _only([{"relation": ">=", "lo": 97}], count=100)
    assert enforced.to_list() == [97, 98, 99]


def test_range_guard():
    enforced, _, _ = _only([{"relation": "range", "lo": 64, "hi": 73}])
    assert enforced.pairs() == ((64, 73),)


def test_union_of_several_guards():
    enforced, _, _ = _only([{"relation": "==", "lo": 1}, {"relation": "range", "lo": 5, "hi": 7}])
    assert enforced.to_list() == [1, 5, 6, 7]


def test_intersection_of_two_bounds():
    enforced, _, _ = _only([{"relation": ">=", "lo": 3}, {"relation": "<=", "hi": 8}], combine="intersection")
    assert enforced.to_list() == [3, 4, 5, 6, 7, 8]


def test_guards_on_other_operands_are_skipped_with_a_warning():
    enforced, skipped, warnings = _only([{"operand": "AuthLevel", "relation": "<=", "hi": 5},
                                         {"operand": "ProcNum", "relation": "==", "lo": 2}])
    assert enforced.to_list() == [2]
    assert len(skipped) == 1 and skipped[0]["operand"] == "AuthLevel" and skipped[0]["index"] == 0
    assert warnings and "does not constrain the opnum" in warnings[0]


def test_no_opnum_guards_gives_the_empty_set():
    enforced, skipped, _ = _only([{"operand": "SID", "relation": "==", "lo": 1}])
    assert enforced.is_empty() and len(skipped) == 1


def test_enforced_is_clamped_to_the_domain():
    enforced, _, _ = _only([{"relation": "<=", "hi": 500}], count=10)
    assert enforced.to_list() == list(range(10))


def test_bad_combine():
    with pytest.raises(ParseError, match="combine must be"):
        enforced_set(10, [], "maybe")


def test_guard_not_an_object():
    with pytest.raises(ParseError, match="must be an object"):
        enforced_set(10, [5])


def test_unknown_relation():
    with pytest.raises(ParseError, match="unknown relation"):
        enforced_set(10, [{"relation": "!="}])


def test_missing_bound():
    with pytest.raises(ParseError, match="needs 'hi'"):
        enforced_set(10, [{"relation": "<="}])
    with pytest.raises(ParseError, match="needs 'lo'"):
        enforced_set(10, [{"relation": ">="}])
    with pytest.raises(ParseError, match="needs 'lo'"):
        enforced_set(10, [{"relation": "=="}])


def test_non_integer_bound():
    with pytest.raises(ParseError, match="integer"):
        enforced_set(10, [{"relation": "==", "lo": "x"}])
    with pytest.raises(ParseError, match="integer"):
        enforced_set(10, [{"relation": "range", "lo": 1, "hi": True}])


def test_range_needs_both_bounds():
    with pytest.raises(ParseError, match="needs both"):
        enforced_set(10, [{"relation": "range", "lo": 1}])


def test_range_lo_greater_than_hi():
    with pytest.raises(ParseError, match="greater than"):
        enforced_set(10, [{"relation": "range", "lo": 9, "hi": 2}])


def test_too_many_guards():
    with pytest.raises(ParseError, match="too many guards"):
        enforced_set(10, [{"relation": "=="}] * (MAX_GUARDS + 1))


@pytest.mark.parametrize("relation", [[], {}, ["=="], {"==": 1}])
def test_unhashable_relation_is_a_parse_error(relation):
    with pytest.raises(ParseError, match="unknown relation"):
        enforced_set(10, [{"operand": "ProcNum", "relation": relation, "lo": 1}])


@pytest.mark.parametrize("combine", [[], {}, ["union"], {"union": 1}, None, 3])
def test_unhashable_or_non_string_combine_is_a_parse_error(combine):
    with pytest.raises(ParseError, match="combine must be one of"):
        enforced_set(10, [{"relation": "==", "lo": 1}], combine)
