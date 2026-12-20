"""Binary Ninja registration for RPC Opnum Range-Gap Finder: settings and commands.

The plugin exposes the range-gap analysis in the UI.  The caller supplies an interface
description - the dispatch-table opnum count and the ProcNum range/relation guards extracted
from the security callback by the research workflow's deep verbs - as JSON, in a file or typed
in; the plugin runs the pure core and shows which opnums escape the range restriction.  Each
command reports to the log and the status bar; with a UI it shows a Markdown report, and
failures open a message box.  :func:`register` is idempotent.
"""

from __future__ import annotations

import functools
import json
import traceback
from typing import Any, Callable, Optional, Tuple

import binaryninja as bn

from . import bn_adapter as adapter
from .core.guards import COMBINERS

__all__ = ["COMMANDS", "MENU", "SETTINGS", "SETTINGS_GROUP", "TITLE", "register"]

TITLE = "RPC Opnum Range-Gap Finder"
MENU = "RPC Opnum Range-Gap Finder"
SETTINGS_GROUP = "rpc_opnum_range_gap"
_IGNORED_SCOPES = ["SettingsProjectScope", "SettingsResourceScope"]

SETTINGS: Tuple[Tuple[str, dict], ...] = (
    ("combine", {
        "title": "Combine Guards By",
        "type": "string",
        "default": "union",
        "enum": sorted(COMBINERS),
        "description": ("How to fold several ProcNum guards into the enforced opnum set when the interface "
                        "description does not say: union (each guard gates its own opnums) or intersection (the "
                        "guards are one conjunction, such as a single lo <= ProcNum <= hi window). The description's "
                        "own 'combine' field overrides this."),
        "ignore": _IGNORED_SCOPES,
    }),
    ("showReport", {
        "title": "Show Report",
        "type": "boolean",
        "default": True,
        "description": "Show a Markdown report after an analysis. Without it, the result only goes to the log.",
        "ignore": _IGNORED_SCOPES,
    }),
)
_DEFAULTS = {name: props["default"] for name, props in SETTINGS}

_REGISTERED = False


def _key(name: str) -> str:
    return f"{SETTINGS_GROUP}.{name}"


def _register_settings() -> None:
    settings = bn.Settings()
    settings.register_group(SETTINGS_GROUP, TITLE)
    for name, props in SETTINGS:
        if settings.register_setting(_key(name), json.dumps(props)) is False and not settings.contains(_key(name)):
            adapter.log("warn", f"setting {_key(name)} could not be registered; its default is used")


def _setting_bool(name: str) -> bool:
    try:
        settings = bn.Settings()
        if not settings.contains(_key(name)):
            return bool(_DEFAULTS[name])
        return bool(settings.get_bool(_key(name)))
    except Exception:
        return bool(_DEFAULTS[name])


def _setting_string(name: str) -> str:
    try:
        settings = bn.Settings()
        if not settings.contains(_key(name)):
            return str(_DEFAULTS[name])
        value = settings.get_string(_key(name))
        return value if isinstance(value, str) and value else str(_DEFAULTS[name])
    except Exception:
        return str(_DEFAULTS[name])


def _ui() -> bool:
    return adapter.ui_enabled()


def _message(text: str, *, error: bool = False) -> None:
    adapter.log("error" if error else "info", text)
    if _ui():
        try:
            icon = bn.MessageBoxIcon.ErrorIcon if error else bn.MessageBoxIcon.InformationIcon
            bn.show_message_box(TITLE, text, bn.MessageBoxButtonSet.OKButtonSet, icon)
        except Exception:
            pass


def _present(bv: Any, report: adapter.GapReport, title: str) -> None:
    markdown, plaintext, result = adapter.report_for(report, title)
    summary = (f"{title}: {report.uncovered_count} of {report.opnum_count} opnums escape the range "
               f"restriction (guards folded: {report.guard_count}, {report.combine})")
    adapter.log("info", summary)
    for warning in report.warnings:
        adapter.log("warn", warning)
    if _setting_bool("showReport"):
        adapter.show_report(bv, title, markdown, plaintext)
    else:
        adapter.log("info", plaintext)
    _ = result  # the dictionary form is used by the export command and the orchestrator


def _analyze_text(bv: Any, text: str, source: str) -> Optional[adapter.GapReport]:
    try:
        report = adapter.analyze_interface_text(text, default_combine=_setting_string("combine"))
    except adapter.AdapterError as exc:
        _message(f"{TITLE}: {exc}", error=True)
        return None
    _present(bv, report, f"{TITLE}: {source}")
    return report


def analyze_from_file(bv: Any) -> Optional[adapter.GapReport]:
    """Command: pick a JSON interface description, analyze it and show the report."""
    path = bn.get_open_filename_input("Interface description (JSON)", "*.json")
    if not path:
        return None
    path = str(path)
    try:
        text = adapter.read_interface_file(path)
    except adapter.AdapterError as exc:
        _message(f"{TITLE}: {exc}", error=True)
        return None
    leaf = path.replace("\\", "/").rsplit("/", 1)[-1]
    return _analyze_text(bv, text, leaf)


def analyze_from_text(bv: Any) -> Optional[adapter.GapReport]:
    """Command: paste a JSON interface description and analyze it."""
    text = bn.get_text_line_input("Interface description (JSON)", TITLE)
    if text is None:
        return None
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    if not str(text).strip():
        _message(f"{TITLE}: no interface description was given.", error=True)
        return None
    return _analyze_text(bv, str(text), "pasted description")


def analyze_file_and_export(bv: Any) -> Optional[str]:
    """Command: analyze a JSON interface description and write the full result to a JSON file."""
    path = bn.get_open_filename_input("Interface description (JSON)", "*.json")
    if not path:
        return None
    try:
        text = adapter.read_interface_file(str(path))
        report = adapter.analyze_interface_text(text, default_combine=_setting_string("combine"))
    except adapter.AdapterError as exc:
        _message(f"{TITLE}: {exc}", error=True)
        return None
    _, _, result = adapter.report_for(report, TITLE)
    out = bn.get_save_filename_input("Write the range-gap result to", "*.json", adapter.saved_filename(bv) or "result.json")
    if not out:
        return None
    out = str(out)
    try:
        with open(out, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(result, indent=2) + "\n")
    except OSError as exc:
        _message(f"{TITLE}: could not write {out}: {exc}", error=True)
        return None
    _message(f"{TITLE}: wrote the range-gap result ({report.uncovered_count} uncovered opnums) to {out}.")
    return out


def _safe(action: Callable[..., Any]) -> Callable[..., Any]:
    @functools.wraps(action)
    def wrapper(*args: Any) -> Any:
        try:
            return action(*args)
        except Exception:
            adapter.log("error", f"{action.__name__} failed:\n{traceback.format_exc()}")
            if _ui():
                _message(f"{TITLE}: the command failed; the details are in the log.", error=True)
            return None

    return wrapper


def _valid_view(bv: Any) -> bool:
    return bv is not None


def _guard(predicate: Callable[..., bool]) -> Callable[..., bool]:
    @functools.wraps(predicate)
    def wrapper(*args: Any) -> bool:
        try:
            return bool(predicate(*args))
        except Exception:
            return False

    return wrapper


#: ``(menu name, description, action, is_valid)`` for every command, in menu order.
COMMANDS: Tuple[Tuple[str, str, Callable[..., Any], Callable[..., bool]], ...] = (
    (f"{MENU}\\Analyze Interface from File...",
     "Load a JSON interface description and report the opnums that escape the callback's range restriction",
     analyze_from_file, _valid_view),
    (f"{MENU}\\Analyze Interface from Text...",
     "Paste a JSON interface description and report the opnums that escape the callback's range restriction",
     analyze_from_text, _valid_view),
    (f"{MENU}\\Analyze File and Export Result...",
     "Analyze a JSON interface description and write the full range-gap result to a JSON file",
     analyze_file_and_export, _valid_view),
)


def register() -> bool:
    """Register the settings and commands once; later calls do nothing and return False."""
    global _REGISTERED
    if _REGISTERED:
        return False
    _REGISTERED = True
    try:
        _register_settings()
    except Exception as exc:
        adapter.log("warn", f"the settings could not be registered ({exc}); their defaults are used")
    for name, description, action, is_valid in COMMANDS:
        bn.PluginCommand.register(name, description, _safe(action), _guard(is_valid))
    return True
