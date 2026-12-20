"""Serializing a report to the tool result and to human-readable text."""

from __future__ import annotations

from rpc_opnum_range_gap.core.gap import analyze_interface
from rpc_opnum_range_gap.core.report import markdown_report, plaintext_report, rpc_opnum_range_gap, to_dict

CVE = {"opnum_count": 75, "callback_guards": [{"operand": "ProcNum", "relation": "range", "lo": 64, "hi": 73}]}


def test_to_dict_has_the_contract_keys_and_detail():
    result = to_dict(analyze_interface(CVE))
    for key in ("enforced_opnums", "uncovered_opnums", "per_opnum_verdict"):
        assert key in result
    assert result["opnum_count"] == 75 and result["combine"] == "union" and result["guard_count"] == 1
    assert result["enforced_opnums"] == list(range(64, 74))
    assert result["enforced_intervals"] == [[64, 73]]
    assert result["enforced_count"] == 10 and result["uncovered_count"] == 65
    assert result["uncovered_intervals"] == [[0, 63], [74, 74]]
    assert result["uncovered_opnums"][-1] == 74
    assert result["fully_covered"] is False
    assert result["skipped_guards"] == [] and result["warnings"] == []


def test_per_opnum_verdict_covers_every_opnum():
    result = to_dict(analyze_interface(CVE))
    verdict = result["per_opnum_verdict"]
    assert len(verdict) == 75
    assert verdict["63"] == "uncovered" and verdict["64"] == "covered"
    assert verdict["73"] == "covered" and verdict["74"] == "uncovered"
    assert set(verdict.values()) == {"covered", "uncovered"}


def test_rpc_opnum_range_gap_is_the_tool_entry():
    result = rpc_opnum_range_gap(CVE)
    assert result["uncovered_opnums"][-1] == 74


def test_to_dict_records_skipped_guards():
    result = to_dict(analyze_interface({"opnum_count": 4,
                                        "callback_guards": [{"operand": "SID", "relation": "==", "lo": 1}]}))
    assert result["skipped_guards"][0]["operand"] == "SID"
    assert result["warnings"] and result["fully_covered"] is False


def test_markdown_report_lists_the_uncovered_opnums():
    markdown = markdown_report(analyze_interface(CVE), "srvsvc")
    assert markdown.startswith("# srvsvc")
    assert "Dispatch table: 75 opnums" in markdown
    assert "## Uncovered opnums (escape the range restriction)" in markdown
    assert "0\\-63, 74" in markdown  # the hyphen in a range is Markdown-escaped
    assert "## Enforced opnum ranges" in markdown


def test_markdown_report_when_fully_covered():
    report = analyze_interface({"opnum_count": 4, "callback_guards": [{"relation": "range", "lo": 0, "hi": 3}]})
    markdown = markdown_report(report, "iface")
    assert "Every opnum of the dispatch table is covered" in markdown
    assert "## Uncovered opnums" not in markdown


def test_markdown_report_lists_skipped_guards():
    report = analyze_interface({"opnum_count": 4,
                                "callback_guards": [{"operand": "AuthLevel", "relation": "<=", "hi": 2}]})
    markdown = markdown_report(report, "iface")
    assert "## Skipped guards" in markdown and "AuthLevel" in markdown


def test_plaintext_report_includes_counts_and_warnings():
    report = analyze_interface({"opnum_count": 10,
                                "callback_guards": [{"operand": "SID", "relation": "==", "lo": 1}]})
    text = plaintext_report(report, "iface")
    assert "Dispatch table: 10 opnums (0 to 9)" in text
    assert "Uncovered (escaping) opnums: 10" in text
    assert "Warnings:" in text and "does not constrain the opnum" in text


def test_plaintext_report_without_warnings():
    text = plaintext_report(analyze_interface(CVE), "srvsvc")
    assert "Warnings:" not in text
    assert "Enforced (gated) opnums: 10 [64-73]" in text
