"""Bridge between Binary Ninja and the pure core.

This module and ``plugin.py`` are the only ones that import ``binaryninja``.  The core
computes the range gap from an interface description; the adapter only moves that description
between Binary Ninja and the core: it reads the JSON text the user supplies (a file or a typed
string), parses it, runs the core and shows the report.  It never derives the analysis from
raw bytes: the ProcNum guard facts and the dispatch-table opnum count come from whatever the
user used to read the security callback and the interface (a decompiler view, a callback
condition extractor, an interface inventory) and are handed in as structured data.

File reading is bounded (:data:`MAX_INTERFACE_BYTES`); malformed JSON and malformed interface
descriptions surface as :class:`AdapterError` with a clear message.
"""

from __future__ import annotations

import json
from typing import Any, Optional, Tuple

import binaryninja as bn

from .core.errors import ParseError
from .core.gap import GapReport, analyze_interface
from .core.report import markdown_report, plaintext_report, to_dict

__all__ = [
    "LOGGER_NAME",
    "MAX_INTERFACE_BYTES",
    "AdapterError",
    "analyze_interface_text",
    "log",
    "read_interface_file",
    "render_report",
    "report_for",
    "result_for",
    "show_report",
    "ui_enabled",
]

LOGGER_NAME = "RPC Opnum Range-Gap Finder"
#: Most bytes read from an interface description file; a larger file is refused.
MAX_INTERFACE_BYTES = 8 * 1024 * 1024


class AdapterError(Exception):
    """A problem reading or parsing an interface description; the message says what."""


def log(level: str, message: str) -> None:
    """Log through Binary Ninja under the plugin's logger name."""
    writer = {
        "debug": bn.log_debug,
        "info": bn.log_info,
        "warn": bn.log_warn,
        "error": bn.log_error,
    }.get(level, bn.log_info)
    writer(message, LOGGER_NAME)


def ui_enabled() -> bool:
    try:
        return bool(bn.core_ui_enabled())
    except Exception:
        return False


def read_interface_file(path: str) -> str:
    """Read the interface description file at ``path`` (bounded); :class:`AdapterError` on failure."""
    try:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_INTERFACE_BYTES + 1)
    except OSError as exc:
        raise AdapterError(f"could not read {path}: {exc}") from None
    if len(raw) > MAX_INTERFACE_BYTES:
        raise AdapterError(f"{path} is larger than {MAX_INTERFACE_BYTES} bytes")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AdapterError(f"{path} is not UTF-8 text: {exc}") from None


def analyze_interface_text(text: str, default_combine: Optional[str] = None) -> GapReport:
    """Parse ``text`` as an interface description (JSON) and analyze it.

    When ``default_combine`` is given and the description does not set ``combine`` itself, it
    is used (the UI setting, which the description can still override).  JSON errors and
    malformed descriptions are reported as :class:`AdapterError`.
    """
    try:
        interface = json.loads(text)
    except (ValueError, TypeError) as exc:
        raise AdapterError(f"the interface description is not valid JSON: {exc}") from None
    except RecursionError:
        raise AdapterError("the interface description is nested too deeply to parse") from None
    if default_combine is not None and isinstance(interface, dict) and "combine" not in interface:
        interface = {**interface, "combine": default_combine}
    try:
        return analyze_interface(interface)
    except ParseError as exc:
        raise AdapterError(f"the interface description is invalid: {exc}") from None


def report_for(report: GapReport, title: str) -> Tuple[str, str, dict]:
    """``(markdown, plaintext, result dict)`` for ``report``."""
    return markdown_report(report, title), plaintext_report(report, title), to_dict(report)


def render_report(report: GapReport, title: str) -> Tuple[str, str]:
    """``(markdown, plaintext)`` for ``report``, without building the result dictionary.

    The result dictionary holds one verdict per opnum (up to 65536 entries) and the explicit
    opnum lists; a report that only shows text does not need it.
    """
    return markdown_report(report, title), plaintext_report(report, title)


def result_for(report: GapReport) -> dict:
    """The result dictionary for ``report`` (for an export), without rendering the text reports."""
    return to_dict(report)


def show_report(bv: Any, title: str, markdown: str, plaintext: str) -> None:
    """Show the report in Binary Ninja's UI, or log it when there is no UI."""
    if not ui_enabled():
        log("info", plaintext)
        return
    shown = _show_on_view(bv, title, markdown, plaintext)
    if not shown:
        try:
            bn.show_markdown_report(title, markdown, plaintext)
        except Exception as exc:
            log("warn", f"could not show the report ({exc}); logging it instead")
            log("info", plaintext)


def _show_on_view(bv: Any, title: str, markdown: str, plaintext: str) -> bool:
    report = getattr(bv, "show_markdown_report", None)
    if not callable(report):
        return False
    try:
        report(title, markdown, plaintext)
        return True
    except Exception:
        return False


def file_name(bv: Any) -> str:
    """A short name for the current view, for report titles (``"view"`` when unknown)."""
    try:
        name = bv.file.filename
    except Exception:
        name = ""
    leaf = str(name or "").replace("\\", "/").rsplit("/", 1)[-1]
    return leaf or "view"


def saved_filename(bv: Any) -> Optional[str]:
    """A default output name for an export, derived from the view (None when unavailable)."""
    name = file_name(bv)
    return f"{name}.opnum-gap.json" if name else None
