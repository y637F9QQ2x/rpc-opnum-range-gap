"""Serialize a :class:`~.gap.GapReport` to the tool result and to human-readable reports.

:func:`rpc_opnum_range_gap` is the one entry point the orchestrator wraps: it takes the
interface description and returns the result dictionary with the three contract keys
(``enforced_opnums``, ``uncovered_opnums``, ``per_opnum_verdict``) plus the counts, the
interval summaries and the skipped-guard notes.  :func:`markdown_report` and
:func:`plaintext_report` render the same report for the Binary Ninja UI.  The module is pure
and raises only :class:`~.errors.ParseError`.
"""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .gap import GapReport, analyze_interface
from .intervals import IntervalSet

__all__ = [
    "markdown_report",
    "plaintext_report",
    "rpc_opnum_range_gap",
    "to_dict",
]

_MARKDOWN_SPECIAL = "\\`*_{}[]<>()#+-.!|"


def _intervals(interval_set: IntervalSet) -> List[List[int]]:
    return [[lo, hi] for lo, hi in interval_set.pairs()]


def _verdict(report: GapReport) -> Dict[str, str]:
    """``{opnum: "covered" | "uncovered"}`` for every opnum of the dispatch table.

    The enforced intervals are sorted and disjoint, so a single cursor that only advances
    classifies every opnum in one linear pass, rather than a membership scan per opnum
    (which would be quadratic in the opnum count times the interval count).
    """
    pairs = report.enforced.pairs()
    count = len(pairs)
    verdict: Dict[str, str] = {}
    index = 0
    for opnum in range(report.opnum_count):
        while index < count and opnum > pairs[index][1]:
            index += 1
        covered = index < count and pairs[index][0] <= opnum
        verdict[str(opnum)] = "covered" if covered else "uncovered"
    return verdict


def to_dict(report: GapReport) -> Dict[str, Any]:
    """The full result dictionary for ``report`` (the contract keys and the derived detail)."""
    return {
        "opnum_count": report.opnum_count,
        "combine": report.combine,
        "guard_count": report.guard_count,
        "enforced_opnums": report.enforced.to_list(),
        "enforced_intervals": _intervals(report.enforced),
        "enforced_count": report.enforced_count,
        "uncovered_opnums": report.uncovered.to_list(),
        "uncovered_intervals": _intervals(report.uncovered),
        "uncovered_count": report.uncovered_count,
        "per_opnum_verdict": _verdict(report),
        "fully_covered": report.fully_covered,
        "skipped_guards": [dict(entry) for entry in report.skipped_guards],
        "warnings": list(report.warnings),
    }


def rpc_opnum_range_gap(interface: Dict[str, Any]) -> Dict[str, Any]:
    """Analyze ``interface`` and return the result dictionary (the orchestrator tool entry)."""
    return to_dict(analyze_interface(interface))


def _escape(text: object) -> str:
    flat = " ".join(str(text).split())
    return "".join("\\" + char if char in _MARKDOWN_SPECIAL else char for char in flat)


def _ranges_text(interval_set: IntervalSet) -> str:
    if interval_set.is_empty():
        return "(none)"
    parts = [str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in interval_set.pairs()]
    return ", ".join(parts)


def markdown_report(report: GapReport, title: str) -> str:
    """A Markdown report: the summary, the uncovered opnums (the finding) and the enforced set."""
    lines = [f"# {_escape(title)}", ""]
    lines.append(f"- Dispatch table: {report.opnum_count} opnums (0 to {report.opnum_count - 1})")
    lines.append(f"- Guards folded ({report.combine}): {report.guard_count}")
    lines.append(f"- Enforced (gated) opnums: {report.enforced_count}")
    lines.append(f"- Uncovered (escaping) opnums: {report.uncovered_count}")
    lines.append("")
    if report.fully_covered:
        lines.append("Every opnum of the dispatch table is covered by the callback's range checks.")
    else:
        lines.append("## Uncovered opnums (escape the range restriction)")
        lines.append("")
        lines.append(f"These opnums are in the dispatch table but gated by no range check: "
                     f"{_escape(_ranges_text(report.uncovered))}.")
    lines.extend(["", "## Enforced opnum ranges", "", _escape(_ranges_text(report.enforced))])
    if report.skipped_guards:
        lines.extend(["", "## Skipped guards", ""])
        for entry in report.skipped_guards:
            lines.append(f"- guard #{entry.get('index')} on operand {_escape(entry.get('operand'))}: "
                         f"{_escape(entry.get('reason'))}")
    lines.append("")
    return "\n".join(lines)


def plaintext_report(report: GapReport, title: str) -> str:
    """The same report as plain text (for logs and the plain-text report pane)."""
    lines = [title, ""]
    lines.append(f"Dispatch table: {report.opnum_count} opnums (0 to {report.opnum_count - 1})")
    lines.append(f"Guards folded ({report.combine}): {report.guard_count}")
    lines.append(f"Enforced (gated) opnums: {report.enforced_count} [{_ranges_text(report.enforced)}]")
    lines.append(f"Uncovered (escaping) opnums: {report.uncovered_count} [{_ranges_text(report.uncovered)}]")
    if report.warnings:
        lines.append("")
        lines.append("Warnings:")
        lines.extend(f"  - {warning}" for warning in report.warnings)
    lines.append("")
    return "\n".join(lines)
