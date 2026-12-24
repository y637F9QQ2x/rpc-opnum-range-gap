"""Serialize a :class:`~.gap.GapReport` to the tool result and to human-readable reports.

:func:`rpc_opnum_range_gap` is the one entry point for callers of the pure core: it takes the
interface description and returns the result dictionary: the opnum lists and the per-opnum
verdict (``enforced_opnums``, ``uncovered_opnums``, ``per_opnum_verdict``) plus the counts, the
interval summaries, the skipped-guard and dead-guard notes and, with a baseline, the added
opnums.  :func:`markdown_report` and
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
    """The full result dictionary for ``report`` (the opnum lists, the verdict and the derived detail).

    The ``baseline_opnum_count`` and ``added_*`` keys are present only when the description
    gave a baseline, so the result for a description without one keeps its earlier keys.
    """
    result: Dict[str, Any] = {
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
        "dead_guards": [dict(entry) for entry in report.dead_guards],
        "warnings": list(report.all_warnings),
    }
    if report.baseline_opnum_count is not None:
        added_uncovered = report.added_uncovered
        result["baseline_opnum_count"] = report.baseline_opnum_count
        result["added_intervals"] = _intervals(report.added)
        result["added_count"] = report.added.cardinality()
        result["added_uncovered_opnums"] = added_uncovered.to_list()
        result["added_uncovered_intervals"] = _intervals(added_uncovered)
        result["added_uncovered_count"] = added_uncovered.cardinality()
    return result


def rpc_opnum_range_gap(interface: Dict[str, Any]) -> Dict[str, Any]:
    """Analyze ``interface`` and return the result dictionary (the core's single entry point)."""
    return to_dict(analyze_interface(interface))


def _escape(text: object) -> str:
    flat = " ".join(str(text).split())
    return "".join("\\" + char if char in _MARKDOWN_SPECIAL else char for char in flat)


def _ranges_text(interval_set: IntervalSet) -> str:
    if interval_set.is_empty():
        return "(none)"
    parts = [str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in interval_set.pairs()]
    return ", ".join(parts)


def _baseline_lines(report: GapReport) -> List[str]:
    """Plain lines on the opnums added since the baseline (empty without a baseline)."""
    if report.baseline_opnum_count is None:
        return []
    baseline = report.baseline_opnum_count
    if baseline > report.opnum_count:
        return [f"Baseline dispatch table: {baseline} opnums, larger than the current {report.opnum_count}: "
                f"the dispatch table shrank or the two counts are swapped, so no added opnum can be determined"]
    if report.added.is_empty():
        return [f"Baseline dispatch table: {baseline} opnums; no opnum was added since the baseline"]
    added_uncovered = report.added_uncovered
    return [f"Baseline dispatch table: {baseline} opnums; added since: {report.added.cardinality()} "
            f"[{_ranges_text(report.added)}]",
            f"Added and uncovered (escaping) opnums: {added_uncovered.cardinality()} "
            f"[{_ranges_text(added_uncovered)}]"]


def markdown_report(report: GapReport, title: str) -> str:
    """A Markdown report: the summary, the uncovered opnums (the finding) and the enforced set."""
    lines = [f"# {_escape(title)}", ""]
    lines.append(f"- Dispatch table: {report.opnum_count} opnums (0 to {report.opnum_count - 1})")
    lines.append(f"- Guards folded ({report.combine}): {report.guard_count}")
    lines.append(f"- Enforced (gated) opnums: {report.enforced_count}")
    lines.append(f"- Uncovered (escaping) opnums: {report.uncovered_count}")
    lines.extend(f"- {_escape(line)}" for line in _baseline_lines(report))
    lines.append("")
    if report.fully_covered:
        lines.append("Every opnum of the dispatch table is covered by the callback's range checks.")
    else:
        lines.append("## Uncovered opnums (escape the range restriction)")
        lines.append("")
        lines.append(f"These opnums are in the dispatch table but gated by no range check: "
                     f"{_escape(_ranges_text(report.uncovered))}.")
    if report.baseline_opnum_count is not None and not report.added_uncovered.is_empty():
        lines.extend(["", "## Added since the baseline and uncovered", ""])
        lines.append(f"These opnums were added to the dispatch table after the baseline build "
                     f"({report.baseline_opnum_count} opnums) and are gated by no range check: "
                     f"{_escape(_ranges_text(report.added_uncovered))}.")
    lines.extend(["", "## Enforced opnum ranges", "", _escape(_ranges_text(report.enforced))])
    if report.dead_warnings:
        lines.extend(["", "## Guards that gate no opnum", ""])
        lines.extend(f"- {_escape(warning)}" for warning in report.dead_warnings)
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
    lines.extend(_baseline_lines(report))
    if report.all_warnings:
        lines.append("")
        lines.append("Warnings:")
        lines.extend(f"  - {warning}" for warning in report.all_warnings)
    lines.append("")
    return "\n".join(lines)
