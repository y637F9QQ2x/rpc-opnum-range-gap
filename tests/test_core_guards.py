"""Folding ProcNum guards into the enforced opnum set."""

from __future__ import annotations

import pytest

from rpc_opnum_range_gap.core.errors import ParseError
from rpc_opnum_range_gap.core.guards import MAX_GUARDS, enforced_set, fold_guards, is_opnum_operand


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


# ---------------------------------------------------------------------------
# Strict relations


def test_strict_less_than_guard():
    enforced, _, _ = _only([{"relation": "<", "hi": 5}])
    assert enforced.to_list() == [0, 1, 2, 3, 4]
    enforced, _, _ = _only([{"relation": "<", "lo": 3}])  # the bound falls back to 'lo'
    assert enforced.to_list() == [0, 1, 2]


def test_strict_greater_than_guard_is_clamped_to_the_domain():
    enforced, _, _ = _only([{"relation": ">", "lo": 96}], count=100)
    assert enforced.to_list() == [97, 98, 99]
    enforced, _, _ = _only([{"relation": ">", "hi": 7}], count=10)  # the bound falls back to 'hi'
    assert enforced.to_list() == [8, 9]


def test_strict_relations_agree_with_their_non_strict_forms():
    for bound in range(-2, 12):
        assert _only([{"relation": "<", "hi": bound}], count=10)[0] == \
            _only([{"relation": "<=", "hi": bound - 1}], count=10)[0]
        assert _only([{"relation": ">", "lo": bound}], count=10)[0] == \
            _only([{"relation": ">=", "lo": bound + 1}], count=10)[0]


def test_strict_window_by_intersection():
    # HLIL: if (ProcNum > 0x3f && ProcNum < 0x4a) -> opnums 64 to 73
    enforced, _, _ = _only([{"relation": ">", "lo": "0x3f"}, {"relation": "<", "hi": "0x4a"}],
                           count=75, combine="intersection")
    assert enforced.pairs() == ((64, 73),)


def test_strict_relation_missing_bound():
    with pytest.raises(ParseError, match="needs 'hi'"):
        enforced_set(10, [{"relation": "<"}])
    with pytest.raises(ParseError, match="needs 'lo'"):
        enforced_set(10, [{"relation": ">"}])


def test_not_equal_is_still_an_unknown_relation():
    with pytest.raises(ParseError, match="unknown relation"):
        enforced_set(10, [{"relation": "!=", "lo": 1}])


# ---------------------------------------------------------------------------
# Hexadecimal bounds


def test_hex_bounds_equal_their_integer_forms():
    assert _only([{"relation": "range", "lo": "0x40", "hi": "0X49"}])[0] == \
        _only([{"relation": "range", "lo": 64, "hi": 73}])[0]
    assert _only([{"relation": "==", "lo": "0xA"}])[0].to_list() == [10]
    assert _only([{"relation": "<=", "hi": "0x0"}])[0].to_list() == [0]
    assert _only([{"relation": ">=", "lo": "0xffffffff"}])[0].is_empty()


@pytest.mark.parametrize("bound", ["", "0x", "x40", "40", "0x4g", "0x 40", " 0x40", "0x40 ", "-0x1", "0x_40",
                                   "0x123456789", "0x" + "f" * 40, "0b101", "\u0661", "0x\u0661"])
def test_malformed_string_bounds_are_parse_errors(bound):
    with pytest.raises(ParseError, match="integer or a 0x-prefixed hex string"):
        enforced_set(10, [{"relation": "==", "lo": bound}])


def test_long_malformed_bound_is_shortened_in_the_message():
    with pytest.raises(ParseError) as info:
        enforced_set(10, [{"relation": "==", "lo": "z" * 1000}])
    assert len(str(info.value)) < 200


def test_hex_range_bounds_are_still_ordered():
    with pytest.raises(ParseError, match="greater than"):
        enforced_set(10, [{"relation": "range", "lo": "0x9", "hi": "0x2"}])


# ---------------------------------------------------------------------------
# Dead guards


@pytest.mark.parametrize("guard", [
    {"relation": "<=", "hi": -1},
    {"relation": "<", "hi": 0},
    {"relation": "==", "lo": -5},
    {"relation": "==", "lo": 75},
    {"relation": ">=", "lo": 75},
    {"relation": ">", "lo": 74},
    {"relation": "range", "lo": 80, "hi": 90},
    {"relation": "range", "lo": "0x50", "hi": "0x5a"},
])
def test_a_guard_that_gates_no_opnum_is_reported(guard):
    fold = fold_guards(75, [dict(guard, operand="ProcNum")])
    assert fold.enforced.is_empty()
    assert fold.skipped == () and fold.warnings == ()
    assert len(fold.dead) == 1 and fold.dead[0]["index"] == 0 and fold.dead[0]["relation"] == guard["relation"]
    assert len(fold.dead_warnings) == 1 and "gates no opnum of the dispatch table (0 to 74)" in fold.dead_warnings[0]


def test_dead_guards_are_listed_beside_live_ones():
    fold = fold_guards(75, [{"relation": "range", "lo": 64, "hi": 73}, {"relation": "==", "lo": 99},
                            {"operand": "AuthLevel", "relation": "==", "lo": 99}])
    assert fold.enforced.pairs() == ((64, 73),)
    assert [entry["index"] for entry in fold.dead] == [1]
    assert len(fold.skipped) == 1 and len(fold.warnings) == 1


def test_a_partly_clamped_guard_is_not_dead():
    fold = fold_guards(10, [{"relation": "range", "lo": -5, "hi": 2}, {"relation": "<=", "hi": 500}])
    assert fold.dead == () and fold.dead_warnings == ()


def test_contradictory_intersection_is_reported():
    fold = fold_guards(75, [{"relation": "<=", "hi": 10}, {"relation": ">=", "lo": 20}], "intersection")
    assert fold.enforced.is_empty() and fold.dead == ()
    assert len(fold.dead_warnings) == 1 and "intersection of the 2 opnum guards is empty" in fold.dead_warnings[0]


def test_intersection_with_a_dead_guard_reports_the_guard_only():
    fold = fold_guards(75, [{"relation": "<=", "hi": 10}, {"relation": ">=", "lo": 80}], "intersection")
    assert [entry["index"] for entry in fold.dead] == [1]
    assert len(fold.dead_warnings) == 1 and "intersection" not in fold.dead_warnings[0]


def test_narrow_but_non_empty_intersection_is_fine():
    fold = fold_guards(75, [{"relation": ">=", "lo": 5}, {"relation": "<=", "hi": 5}], "intersection")
    assert fold.enforced.to_list() == [5] and fold.dead_warnings == ()


def test_single_guard_intersection_is_not_a_contradiction():
    fold = fold_guards(75, [{"relation": "==", "lo": 3}], "intersection")
    assert fold.enforced.to_list() == [3] and fold.dead_warnings == ()


def test_union_of_only_skipped_guards_has_no_dead_notes():
    fold = fold_guards(10, [{"operand": "SID", "relation": "==", "lo": 99}])
    assert fold.enforced.is_empty() and fold.dead == () and fold.dead_warnings == ()


def test_enforced_set_is_fold_guards_without_the_dead_notes():
    guards = [{"relation": "==", "lo": 99}, {"operand": "SID", "relation": "==", "lo": 1}, {"relation": "==", "lo": 2}]
    fold = fold_guards(10, guards)
    assert enforced_set(10, guards) == (fold.enforced, fold.skipped, fold.warnings)


def test_fold_guards_validates_like_enforced_set():
    with pytest.raises(ParseError, match="combine must be"):
        fold_guards(10, [], "maybe")
    with pytest.raises(ParseError, match="too many guards"):
        fold_guards(10, [{"relation": "=="}] * (MAX_GUARDS + 1))
    with pytest.raises(ParseError, match="must be an object"):
        fold_guards(10, [None])
