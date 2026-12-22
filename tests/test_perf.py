"""Worst-case scale runs: always run for their functional checks; wall-clock budgets are opt-in.

Set ``RPC_OPNUM_RANGE_GAP_PERF=1`` to also assert the elapsed-time budgets.  Shared CI runners are
several times slower than a workstation, so the budgets never run by default.
"""

from __future__ import annotations

import os
import time

from rpc_opnum_range_gap.core.gap import MAX_OPNUMS, analyze_interface
from rpc_opnum_range_gap.core.guards import MAX_GUARDS
from rpc_opnum_range_gap.core.report import markdown_report, plaintext_report, to_dict

#: Seconds the full worst case may take on a workstation when the opt-in budget is enabled.
BUDGET_SECONDS = 20.0


def _worst_case(combine):
    # MAX_GUARDS guards on the full 16-bit domain: every even opnum gated once and a second time by
    # a mix of strict, hex and dead guards, so the fold, the dead-guard checks and the per-opnum
    # verdict all run at their largest size.
    guards = []
    for i in range(MAX_GUARDS):
        kind = i % 4
        if kind == 0:
            guards.append({"operand": "ProcNum", "relation": "==", "lo": (2 * i) % MAX_OPNUMS})
        elif kind == 1:
            guards.append({"operand": "ProcNum", "relation": "==", "lo": hex((2 * i) % MAX_OPNUMS)})
        elif kind == 2:
            guards.append({"operand": "ProcNum", "relation": "range", "lo": 2 * i, "hi": 2 * i})
        else:
            guards.append({"operand": "ProcNum", "relation": "<", "hi": 0})  # dead
    return {"opnum_count": MAX_OPNUMS, "baseline_opnum_count": MAX_OPNUMS // 2, "combine": combine,
            "callback_guards": guards}


def test_worst_case_union_is_bounded():
    started = time.perf_counter()
    interface = _worst_case("union")
    report = analyze_interface(interface)
    result = to_dict(report)
    markdown = markdown_report(report, "worst case")
    text = plaintext_report(report, "worst case")
    elapsed = time.perf_counter() - started
    assert report.enforced_count + report.uncovered_count == MAX_OPNUMS
    assert len(result["per_opnum_verdict"]) == MAX_OPNUMS
    # Dead: every '<' 0 guard (a quarter), and the single-opnum range guards whose 2*i is past
    # the domain (an eighth: kind 2 with i >= MAX_OPNUMS // 2).
    assert len(report.dead_guards) == MAX_GUARDS // 4 + MAX_GUARDS // 8
    assert all(entry["relation"] in ("<", "range") for entry in report.dead_guards[:10])
    assert result["added_count"] == MAX_OPNUMS - MAX_OPNUMS // 2
    assert markdown.startswith("# worst case") and "Dispatch table" in text
    if os.environ.get("RPC_OPNUM_RANGE_GAP_PERF"):
        assert elapsed < BUDGET_SECONDS, elapsed


def test_worst_case_intersection_is_bounded():
    started = time.perf_counter()
    report = analyze_interface(_worst_case("intersection"))
    result = to_dict(report)
    elapsed = time.perf_counter() - started
    assert report.enforced.is_empty() and report.uncovered_count == MAX_OPNUMS
    assert len(result["per_opnum_verdict"]) == MAX_OPNUMS
    if os.environ.get("RPC_OPNUM_RANGE_GAP_PERF"):
        assert elapsed < BUDGET_SECONDS, elapsed
