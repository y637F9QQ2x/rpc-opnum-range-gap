"""Binary Ninja registration for RPC Opnum Range-Gap Finder: settings and commands.

The plugin exposes the range-gap analysis in the UI.  The caller supplies an interface
description (the dispatch-table opnum count and the ProcNum range/relation guards read from the
security callback) as JSON, in a file or pasted in; the plugin runs the pure core and shows which
opnums escape the range restriction.  Each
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


#: Most skipped-guard warnings quoted in the log; the report and the export list every one.
MAX_LOGGED_WARNINGS = 10


def _on_main(func: Callable[[], Any]) -> None:
    """Run ``func`` on the UI thread when there is a UI, or right here when there is none."""
    if _ui():
        bn.execute_on_main_thread(func)
    else:
        func()


def _log_warnings(warnings: Tuple[str, ...]) -> None:
    """One warn line for the skipped guards: the count and the first few, never one call per guard."""
    if not warnings:
        return
    shown = warnings[:MAX_LOGGED_WARNINGS]
    more = len(warnings) - len(shown)
    lines = [f"{len(warnings)} guard(s) do not constrain the opnum and were skipped:"]
    lines.extend(f"  - {warning}" for warning in shown)
    if more:
        lines.append(f"  ... and {more} more; the full list is in the report and the exported result")
    adapter.log("warn", "\n".join(lines))


def _log_dead_guards(warnings: Tuple[str, ...]) -> None:
    """One warn line for the guards that gate no opnum: the count and the first few."""
    if not warnings:
        return
    shown = warnings[:MAX_LOGGED_WARNINGS]
    more = len(warnings) - len(shown)
    lines = [f"{len(warnings)} opnum guard note(s): these gate no opnum of the dispatch table:"]
    lines.extend(f"  - {warning}" for warning in shown)
    if more:
        lines.append(f"  ... and {more} more; the full list is in the report and the exported result")
    adapter.log("warn", "\n".join(lines))


def _present(bv: Any, report: adapter.GapReport, title: str, markdown: str, plaintext: str) -> None:
    """Log the summary and show (or log) the report; called on the UI thread when there is a UI."""
    summary = (f"{title}: {report.uncovered_count} of {report.opnum_count} opnums escape the range "
               f"restriction (guards folded: {report.guard_count}, {report.combine})")
    if report.baseline_opnum_count is not None and report.baseline_opnum_count <= report.opnum_count:
        summary += (f"; {report.added_uncovered.cardinality()} of the {report.added.cardinality()} opnums "
                    f"added since the baseline ({report.baseline_opnum_count}) escape it")
    adapter.log("info", summary)
    _log_warnings(report.warnings)
    _log_dead_guards(report.dead_warnings)
    for warning in report.baseline_warnings:
        adapter.log("warn", warning)
    if _setting_bool("showReport"):
        adapter.show_report(bv, title, markdown, plaintext)
    else:
        adapter.log("info", plaintext)


class _Cancelled(Exception):
    """The user cancelled the background task."""


class _Task(bn.BackgroundTaskThread):
    """A cancellable background task: read, parse and analyze an interface description, then report.

    The dialogs run on the calling thread before the task starts; the work runs here, with progress
    text and a cancellation check between its phases, and the outcome is shown on the UI thread.
    ``result`` holds the command's return value once the task has finished (the fake API in the
    tests runs ``start`` synchronously, so a test can read it straight after ``start``).
    """

    def __init__(self, label: str, work: Callable[["_Task"], Any]) -> None:
        super().__init__(f"{TITLE}: {label}", True)
        self._work = work
        self.result: Any = None

    def step(self, text: str) -> None:
        """Stop if the user cancelled, else show ``text`` as the progress of the next phase."""
        if self.cancelled:
            raise _Cancelled()
        self.progress = f"{TITLE}: {text}"

    def run(self) -> None:
        try:
            self._work(self)
        except _Cancelled:
            adapter.log("warn", f"{TITLE}: the analysis was cancelled")
        except adapter.AdapterError as exc:
            _on_main(functools.partial(_message, f"{TITLE}: {exc}", error=True))
        except Exception:
            adapter.log("error", f"{TITLE}: the background task failed:\n{traceback.format_exc()}")
            if _ui():
                _on_main(functools.partial(_message, f"{TITLE}: the command failed; the details are in the log.",
                                           error=True))


def _analyze(task: _Task, text: str, combine: str) -> adapter.GapReport:
    task.step("parsing and analyzing the interface description")
    report = adapter.analyze_interface_text(text, default_combine=combine)
    task.step("building the report")
    return report


def _report_work(bv: Any, load: Callable[[], str], source: str, combine: str) -> Callable[[_Task], None]:
    def work(task: _Task) -> None:
        task.step("reading the interface description")
        text = load()
        report = _analyze(task, text, combine)
        title = f"{TITLE}: {source}"
        markdown, plaintext = adapter.render_report(report, title)
        task.step("showing the report")
        _on_main(functools.partial(_present, bv, report, title, markdown, plaintext))
        task.result = report

    return work


def _start(label: str, work: Callable[[_Task], Any]) -> Any:
    task = _Task(label, work)
    task.start()
    return task.result


def analyze_from_file(bv: Any) -> Optional[adapter.GapReport]:
    """Command: pick a JSON interface description, analyze it and show the report."""
    path = bn.get_open_filename_input("Interface description (JSON)", "*.json")
    if not path:
        return None
    path = str(path)
    leaf = path.replace("\\", "/").rsplit("/", 1)[-1]
    work = _report_work(bv, functools.partial(adapter.read_interface_file, path), leaf, _setting_string("combine"))
    return _start("analyzing", work)


_PASTE_PROMPT = "Interface description (JSON)"


def _ask_description() -> Optional[Any]:
    """Ask for a pasted description: a multi-line field with a UI, a text line without one.

    A pretty-printed JSON description spans several lines, which a one-line field cannot take;
    Binary Ninja's multi-line form field is not supported on the command line, so headless runs
    keep the text-line prompt.  ``None`` means the user cancelled.
    """
    if _ui():
        field = bn.MultilineTextField(_PASTE_PROMPT)
        if not bn.get_form_input([field], TITLE):
            return None
        return field.result
    return bn.get_text_line_input(_PASTE_PROMPT, TITLE)


def analyze_from_text(bv: Any) -> Optional[adapter.GapReport]:
    """Command: paste a JSON interface description and analyze it."""
    text = _ask_description()
    if text is None:
        return None
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    if not str(text).strip():
        _message(f"{TITLE}: no interface description was given.", error=True)
        return None
    pasted = str(text)
    work = _report_work(bv, lambda: pasted, "pasted description", _setting_string("combine"))
    return _start("analyzing", work)


def _write_export(task: _Task, bv: Any, report: adapter.GapReport, payload: str) -> None:
    """Ask where to write the result and write it (on the UI thread when there is a UI)."""
    out = bn.get_save_filename_input("Write the range-gap result to", "*.json", adapter.saved_filename(bv) or "result.json")
    if not out:
        return
    out = str(out)
    try:
        with open(out, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(payload)
    except OSError as exc:
        _message(f"{TITLE}: could not write {out}: {exc}", error=True)
        return
    _message(f"{TITLE}: wrote the range-gap result ({report.uncovered_count} uncovered opnums) to {out}.")
    task.result = out


def analyze_file_and_export(bv: Any) -> Optional[str]:
    """Command: analyze a JSON interface description and write the full result to a JSON file."""
    path = bn.get_open_filename_input("Interface description (JSON)", "*.json")
    if not path:
        return None
    path = str(path)
    combine = _setting_string("combine")

    def work(task: _Task) -> None:
        task.step("reading the interface description")
        text = adapter.read_interface_file(path)
        report = _analyze(task, text, combine)
        result = adapter.result_for(report)
        payload = json.dumps(result, indent=2) + "\n"
        task.step("writing the result")
        _on_main(functools.partial(_write_export, task, bv, report, payload))

    return _start("exporting", work)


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
