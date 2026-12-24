"""The Binary Ninja commands, settings and reporting, driven through the fake API."""

from __future__ import annotations

import json

import binaryninja as bn
import pytest

from rpc_opnum_range_gap import plugin

CVE_INTERFACE = {"opnum_count": 75, "callback_guards": [{"operand": "ProcNum", "relation": "range",
                                                         "lo": 64, "hi": 73}]}


@pytest.fixture(autouse=True)
def _settings():
    plugin._register_settings()
    yield


@pytest.fixture
def ui():
    bn.STATE["ui"] = True
    yield
    bn.STATE["ui"] = False


def _write(tmp_path, name, obj):
    path = tmp_path / name
    path.write_text(json.dumps(obj), encoding="utf-8")
    return str(path)


def test_settings_registered_and_read():
    assert bn.Settings().contains(plugin._key("combine"))
    assert plugin._setting_string("combine") == "union"
    assert plugin._setting_bool("showReport") is True
    bn.Settings().set_string(plugin._key("combine"), "intersection")
    bn.Settings().set_bool(plugin._key("showReport"), False)
    assert plugin._setting_string("combine") == "intersection"
    assert plugin._setting_bool("showReport") is False


def test_settings_defaults_when_backend_fails(monkeypatch):
    monkeypatch.setattr(bn.Settings, "get_bool", lambda self, key, resource=None: 1 / 0)
    monkeypatch.setattr(bn.Settings, "get_string", lambda self, key, resource=None: 1 / 0)
    assert plugin._setting_bool("showReport") is True
    assert plugin._setting_string("combine") == "union"


def test_settings_registration_failure_is_logged(monkeypatch):
    bn.Settings.reset()
    monkeypatch.setattr(bn.Settings, "register_setting", lambda self, key, properties: False)
    plugin._register_settings()
    assert sum("could not be registered" in t for _l, t, _g in bn.LOG) == len(plugin.SETTINGS)


def test_analyze_from_text_reports(ui):
    bn.queue_response("get_form_input", json.dumps(CVE_INTERFACE))
    bv = bn.BinaryView(b"\x00" * 16, filename="srvsvc.dll")
    report = plugin.analyze_from_text(bv)
    assert report is not None and report.uncovered_count == 65 and 74 in report.uncovered.to_list()
    view, title, markdown, _plain = bn.REPORTS[-1]
    assert view is bv and title.endswith("pasted description")
    assert "Uncovered opnums" in markdown and "74" in markdown


def test_analyze_from_text_cancelled():
    assert plugin.analyze_from_text(bn.BinaryView(b"")) is None


def test_analyze_from_text_empty_is_an_error():
    bn.queue_response("get_text_line_input", "   ")
    assert plugin.analyze_from_text(bn.BinaryView(b"")) is None
    assert any("no interface description" in t for _l, t, _g in bn.LOG)


def test_analyze_from_text_invalid_json_is_an_error():
    bn.queue_response("get_text_line_input", "{not json")
    assert plugin.analyze_from_text(bn.BinaryView(b"")) is None
    assert any("not valid JSON" in t for _l, t, _g in bn.LOG)


def test_analyze_from_text_invalid_interface_is_an_error():
    bn.queue_response("get_text_line_input", json.dumps({"opnum_count": -1}))
    assert plugin.analyze_from_text(bn.BinaryView(b"")) is None
    assert any("is invalid" in t for _l, t, _g in bn.LOG)


def test_combine_setting_applies_when_description_is_silent():
    bn.Settings().set_string(plugin._key("combine"), "intersection")
    interface = {"opnum_count": 10, "callback_guards": [{"relation": ">=", "lo": 2}, {"relation": "<=", "hi": 5}]}
    bn.queue_response("get_text_line_input", json.dumps(interface))
    report = plugin.analyze_from_text(bn.BinaryView(b""))
    assert report.combine == "intersection" and report.enforced.to_list() == [2, 3, 4, 5]


def test_analyze_from_file_reports(tmp_path, ui):
    path = _write(tmp_path, "iface.json", CVE_INTERFACE)
    bn.queue_response("get_open_filename_input", path)
    report = plugin.analyze_from_file(bn.BinaryView(b""))
    assert report is not None and report.uncovered_count == 65


def test_analyze_from_file_cancelled():
    bn.queue_response("get_open_filename_input", "")
    assert plugin.analyze_from_file(bn.BinaryView(b"")) is None


def test_analyze_from_file_unreadable(tmp_path):
    bn.queue_response("get_open_filename_input", str(tmp_path / "missing.json"))
    assert plugin.analyze_from_file(bn.BinaryView(b"")) is None
    assert any("could not read" in t for _l, t, _g in bn.LOG)


def test_show_report_off_logs_plaintext():
    bn.Settings().set_bool(plugin._key("showReport"), False)
    bn.queue_response("get_text_line_input", json.dumps(CVE_INTERFACE))
    report = plugin.analyze_from_text(bn.BinaryView(b""))
    assert report is not None and not bn.REPORTS
    assert any("Uncovered (escaping) opnums" in t for _l, t, _g in bn.LOG)


def test_export_writes_result(tmp_path):
    path = _write(tmp_path, "iface.json", CVE_INTERFACE)
    out = tmp_path / "result.json"
    bn.queue_response("get_open_filename_input", path)
    bn.queue_response("get_save_filename_input", str(out))
    written = plugin.analyze_file_and_export(bn.BinaryView(b"", filename="srvsvc.dll"))
    assert written == str(out)
    result = json.loads(out.read_text(encoding="utf-8"))
    assert result["uncovered_opnums"][-1] == 74 and result["per_opnum_verdict"]["74"] == "uncovered"
    assert result["per_opnum_verdict"]["64"] == "covered"


def test_export_cancelled_before_file(tmp_path):
    bn.queue_response("get_open_filename_input", "")
    assert plugin.analyze_file_and_export(bn.BinaryView(b"")) is None


def test_export_cancelled_before_output(tmp_path):
    path = _write(tmp_path, "iface.json", CVE_INTERFACE)
    bn.queue_response("get_open_filename_input", path)
    bn.queue_response("get_save_filename_input", "")
    assert plugin.analyze_file_and_export(bn.BinaryView(b"")) is None


def test_export_invalid_interface(tmp_path):
    path = _write(tmp_path, "iface.json", {"opnum_count": 0})
    bn.queue_response("get_open_filename_input", path)
    assert plugin.analyze_file_and_export(bn.BinaryView(b"")) is None
    assert any("is invalid" in t for _l, t, _g in bn.LOG)


def test_safe_wrapper_catches_exceptions(monkeypatch, ui):
    monkeypatch.setattr(plugin, "analyze_from_text", lambda bv: 1 / 0)
    wrapped = plugin._safe(plugin.analyze_from_text)
    assert wrapped(bn.BinaryView(b"")) is None
    assert any("failed" in t for lvl, t, _g in bn.LOG if lvl == "error")


def test_guard_never_raises():
    guard = plugin._guard(lambda bv: 1 / 0)
    assert guard(None) is False


def test_report_without_ui_logs_plaintext():
    bn.queue_response("get_text_line_input", json.dumps(CVE_INTERFACE))
    report = plugin.analyze_from_text(bn.BinaryView(b""))
    assert report is not None and not bn.REPORTS
    assert any("Dispatch table: 75 opnums" in t for _l, t, _g in bn.LOG)


def _many_skipped(count):
    guards = [{"operand": f"AuthLevel{i}", "relation": "==", "lo": 1} for i in range(count)]
    guards.append({"operand": "ProcNum", "relation": "range", "lo": 0, "hi": 3})
    return {"opnum_count": 8, "callback_guards": guards}


def test_skipped_guard_warnings_are_logged_once_and_capped(ui):
    count = plugin.MAX_LOGGED_WARNINGS + 500
    bn.queue_response("get_form_input", json.dumps(_many_skipped(count)))
    report = plugin.analyze_from_text(bn.BinaryView(b""))
    assert report is not None and len(report.warnings) == count
    warns = [t for lvl, t, _g in bn.LOG if lvl == "warn"]
    assert len(warns) == 1
    assert f"{count} guard(s)" in warns[0] and "and 500 more" in warns[0]
    assert warns[0].count("does not constrain the opnum") == plugin.MAX_LOGGED_WARNINGS
    # The report still lists every skipped guard: nothing is dropped silently.
    _view, _title, markdown, _plain = bn.REPORTS[-1]
    assert markdown.count("not an opnum operand") == count


def test_few_skipped_guard_warnings_are_all_quoted():
    bn.queue_response("get_text_line_input", json.dumps(_many_skipped(2)))
    plugin.analyze_from_text(bn.BinaryView(b""))
    warns = [t for lvl, t, _g in bn.LOG if lvl == "warn"]
    assert len(warns) == 1 and warns[0].count("does not constrain the opnum") == 2 and "more" not in warns[0]


def test_export_keeps_every_skipped_guard(tmp_path):
    count = plugin.MAX_LOGGED_WARNINGS + 20
    path = _write(tmp_path, "iface.json", _many_skipped(count))
    out = tmp_path / "result.json"
    bn.queue_response("get_open_filename_input", path)
    bn.queue_response("get_save_filename_input", str(out))
    assert plugin.analyze_file_and_export(bn.BinaryView(b"")) == str(out)
    result = json.loads(out.read_text(encoding="utf-8"))
    assert len(json.dumps(result).split("not an opnum operand")) - 1 >= count


class _Recorder(plugin._Task):
    instances = []

    def __init__(self, label, work):
        super().__init__(label, work)
        _Recorder.instances.append(self)


@pytest.fixture
def recorder(monkeypatch):
    _Recorder.instances = []
    monkeypatch.setattr(plugin, "_Task", _Recorder)
    return _Recorder


@pytest.mark.parametrize("command", ["text", "file", "export"])
def test_commands_run_in_a_cancellable_background_task(tmp_path, recorder, command):
    path = _write(tmp_path, "iface.json", CVE_INTERFACE)
    if command == "text":
        bn.queue_response("get_text_line_input", json.dumps(CVE_INTERFACE))
        result = plugin.analyze_from_text(bn.BinaryView(b""))
    elif command == "file":
        bn.queue_response("get_open_filename_input", path)
        result = plugin.analyze_from_file(bn.BinaryView(b""))
    else:
        bn.queue_response("get_open_filename_input", path)
        bn.queue_response("get_save_filename_input", str(tmp_path / "out.json"))
        result = plugin.analyze_file_and_export(bn.BinaryView(b""))
    assert result is not None
    (task,) = recorder.instances
    assert isinstance(task, bn.BackgroundTaskThread)
    assert task.can_cancel is True and task.started and task.finished
    assert any("reading" in text for text in task.progress_history)
    assert any("analyzing" in text for text in task.progress_history)


def test_ui_work_is_sent_to_the_main_thread(ui):
    bn.queue_response("get_form_input", json.dumps(CVE_INTERFACE))
    assert plugin.analyze_from_text(bn.BinaryView(b"")) is not None
    assert bn.MAIN_THREAD_CALLS and bn.REPORTS


def test_no_main_thread_dispatch_without_ui():
    bn.queue_response("get_text_line_input", json.dumps(CVE_INTERFACE))
    assert plugin.analyze_from_text(bn.BinaryView(b"")) is not None
    assert not bn.MAIN_THREAD_CALLS


@pytest.mark.parametrize("cancel_at", ["reading", "parsing", "building", "showing"])
def test_cancel_stops_between_phases(monkeypatch, ui, cancel_at):
    original = plugin._Task.step

    def cancelling_step(self, text):
        if text.startswith(cancel_at):
            self.cancel()  # the user presses Cancel just before this phase
        original(self, text)

    monkeypatch.setattr(plugin._Task, "step", cancelling_step)
    bn.queue_response("get_form_input", json.dumps(CVE_INTERFACE))
    assert plugin.analyze_from_text(bn.BinaryView(b"")) is None
    assert not bn.REPORTS
    assert any("cancelled" in t for lvl, t, _g in bn.LOG if lvl == "warn")


def test_cancelled_export_writes_nothing(tmp_path, monkeypatch):
    original = plugin._Task.step

    def cancelling_step(self, text):
        if text.startswith("writing"):
            self.cancel()
        original(self, text)

    monkeypatch.setattr(plugin._Task, "step", cancelling_step)
    path = _write(tmp_path, "iface.json", CVE_INTERFACE)
    out = tmp_path / "result.json"
    bn.queue_response("get_open_filename_input", path)
    bn.queue_response("get_save_filename_input", str(out))
    assert plugin.analyze_file_and_export(bn.BinaryView(b"")) is None
    assert not out.exists()


def test_background_failure_is_logged_and_shown(monkeypatch, ui):
    monkeypatch.setattr(plugin.adapter, "analyze_interface_text", lambda text, default_combine=None: 1 / 0)
    bn.queue_response("get_form_input", json.dumps(CVE_INTERFACE))
    assert plugin.analyze_from_text(bn.BinaryView(b"")) is None
    assert any("background task failed" in t for lvl, t, _g in bn.LOG if lvl == "error")
    assert any("the command failed" in text for _title, text, _b, _i in bn.MESSAGES)


def test_background_failure_without_ui_only_logs(monkeypatch):
    monkeypatch.setattr(plugin.adapter, "analyze_interface_text", lambda text, default_combine=None: 1 / 0)
    bn.queue_response("get_text_line_input", json.dumps(CVE_INTERFACE))
    assert plugin.analyze_from_text(bn.BinaryView(b"")) is None
    assert any("background task failed" in t for lvl, t, _g in bn.LOG if lvl == "error")
    assert not bn.MESSAGES


def test_export_write_failure_is_reported(tmp_path):
    path = _write(tmp_path, "iface.json", CVE_INTERFACE)
    bn.queue_response("get_open_filename_input", path)
    bn.queue_response("get_save_filename_input", str(tmp_path / "missing-dir" / "out.json"))
    assert plugin.analyze_file_and_export(bn.BinaryView(b"")) is None
    assert any("could not write" in t for lvl, t, _g in bn.LOG if lvl == "error")


def test_export_unreadable_file_is_reported(tmp_path):
    bn.queue_response("get_open_filename_input", str(tmp_path / "missing.json"))
    assert plugin.analyze_file_and_export(bn.BinaryView(b"")) is None
    assert any("could not read" in t for lvl, t, _g in bn.LOG if lvl == "error")


# ---------------------------------------------------------------------------
# Pasted descriptions


def test_ui_paste_uses_a_multiline_form_field(ui):
    pretty = json.dumps(CVE_INTERFACE, indent=2)
    assert "\n" in pretty
    bn.queue_response("get_form_input", pretty)
    report = plugin.analyze_from_text(bn.BinaryView(b""))
    assert report is not None and report.uncovered_count == 65
    asked = [name for name, _args in bn.PROMPTS]
    assert "get_form_input" in asked and "get_text_line_input" not in asked
    (_name, (shown, title)), = [p for p in bn.PROMPTS if p[0] == "get_form_input"]
    assert shown == ["Interface description (JSON)"] and title == plugin.TITLE


@pytest.mark.parametrize("answer", [None, False])
def test_ui_paste_cancelled(ui, answer):
    bn.queue_response("get_form_input", answer)
    assert plugin.analyze_from_text(bn.BinaryView(b"")) is None
    assert not bn.REPORTS and not bn.MESSAGES


def test_ui_paste_empty_is_an_error(ui):
    bn.queue_response("get_form_input", "  \n ")
    assert plugin.analyze_from_text(bn.BinaryView(b"")) is None
    assert any("no interface description" in text for _title, text, _b, _i in bn.MESSAGES)


def test_headless_paste_uses_a_text_line():
    bn.queue_response("get_text_line_input", json.dumps(CVE_INTERFACE))
    assert plugin.analyze_from_text(bn.BinaryView(b"")) is not None
    asked = [name for name, _args in bn.PROMPTS]
    assert "get_text_line_input" in asked and "get_form_input" not in asked


def test_fake_text_line_answers_bytes_like_the_real_api():
    bn.queue_response("get_text_line_input", "abc")
    assert bn.get_text_line_input("p", "t") == b"abc"
    assert bn.get_text_line_input("p", "t") is None


@pytest.mark.parametrize("value", [json.dumps(CVE_INTERFACE), json.dumps(CVE_INTERFACE).encode("utf-8")])
def test_text_line_answer_as_bytes_or_str(monkeypatch, value):
    monkeypatch.setattr(bn, "get_text_line_input", lambda prompt, title: value)
    report = plugin.analyze_from_text(bn.BinaryView(b""))
    assert report is not None and report.uncovered_count == 65


@pytest.mark.parametrize("ui_on", [False, True])
def test_non_utf8_bytes_are_decoded_with_replacement(monkeypatch, ui_on):
    bn.STATE["ui"] = ui_on
    monkeypatch.setattr(bn, "get_text_line_input", lambda prompt, title: b"{\xff")
    if ui_on:
        bn.queue_response("get_form_input", "{\ufffd")
    assert plugin.analyze_from_text(bn.BinaryView(b"")) is None
    assert any("not valid JSON" in t for _l, t, _g in bn.LOG)


# ---------------------------------------------------------------------------
# Report work


def test_report_commands_do_not_build_the_result_dictionary(monkeypatch, tmp_path, ui):
    def refuse(report):
        raise AssertionError("to_dict was built for a report-only command")

    monkeypatch.setattr(plugin.adapter, "to_dict", refuse)
    bn.queue_response("get_form_input", json.dumps(CVE_INTERFACE))
    assert plugin.analyze_from_text(bn.BinaryView(b"")) is not None
    bn.queue_response("get_open_filename_input", _write(tmp_path, "iface.json", CVE_INTERFACE))
    assert plugin.analyze_from_file(bn.BinaryView(b"")) is not None
    assert len(bn.REPORTS) == 2


def test_export_does_not_render_the_text_reports(monkeypatch, tmp_path):
    def refuse(*args):
        raise AssertionError("a text report was rendered for an export")

    monkeypatch.setattr(plugin.adapter, "markdown_report", refuse)
    monkeypatch.setattr(plugin.adapter, "plaintext_report", refuse)
    out = tmp_path / "result.json"
    bn.queue_response("get_open_filename_input", _write(tmp_path, "iface.json", CVE_INTERFACE))
    bn.queue_response("get_save_filename_input", str(out))
    assert plugin.analyze_file_and_export(bn.BinaryView(b"")) == str(out)
    assert json.loads(out.read_text(encoding="utf-8"))["uncovered_count"] == 65


# ---------------------------------------------------------------------------
# Dead guards and the baseline


def test_dead_guards_are_logged_in_one_warn_line():
    interface = {"opnum_count": 75, "callback_guards": [{"relation": "range", "lo": 80, "hi": 90}]}
    bn.queue_response("get_text_line_input", json.dumps(interface))
    report = plugin.analyze_from_text(bn.BinaryView(b""))
    assert report is not None and len(report.dead_warnings) == 1
    warns = [t for lvl, t, _g in bn.LOG if lvl == "warn"]
    assert len(warns) == 1 and "gate no opnum" in warns[0] and "gates no opnum" in warns[0]


def test_many_dead_guards_are_capped_in_the_log(tmp_path, ui):
    count = plugin.MAX_LOGGED_WARNINGS + 7
    interface = {"opnum_count": 8, "callback_guards": [{"relation": "==", "lo": 100 + i} for i in range(count)]}
    bn.queue_response("get_form_input", json.dumps(interface))
    report = plugin.analyze_from_text(bn.BinaryView(b""))
    assert report is not None and len(report.dead_warnings) == count
    (warn,) = [t for lvl, t, _g in bn.LOG if lvl == "warn"]
    assert f"{count} opnum guard note(s)" in warn and "and 7 more" in warn
    assert warn.count("gates no opnum") == plugin.MAX_LOGGED_WARNINGS
    _view, _title, markdown, _plain = bn.REPORTS[-1]
    assert markdown.count("gates no opnum") == count


def test_skipped_and_dead_guards_are_logged_separately():
    interface = {"opnum_count": 8, "callback_guards": [{"operand": "SID", "relation": "==", "lo": 1},
                                                       {"relation": "<", "hi": 0}]}
    bn.queue_response("get_text_line_input", json.dumps(interface))
    assert plugin.analyze_from_text(bn.BinaryView(b"")) is not None
    warns = [t for lvl, t, _g in bn.LOG if lvl == "warn"]
    assert len(warns) == 2
    assert "1 guard(s) do not constrain" in warns[0] and "1 opnum guard note(s)" in warns[1]


def test_baseline_is_in_the_summary_and_the_export(tmp_path):
    interface = dict(CVE_INTERFACE, baseline_opnum_count=74)
    bn.queue_response("get_text_line_input", json.dumps(interface))
    assert plugin.analyze_from_text(bn.BinaryView(b"")) is not None
    assert any("1 of the 1 opnums added since the baseline (74) escape it" in t
               for lvl, t, _g in bn.LOG if lvl == "info")
    out = tmp_path / "result.json"
    bn.queue_response("get_open_filename_input", _write(tmp_path, "iface.json", interface))
    bn.queue_response("get_save_filename_input", str(out))
    assert plugin.analyze_file_and_export(bn.BinaryView(b"")) == str(out)
    result = json.loads(out.read_text(encoding="utf-8"))
    assert result["added_uncovered_opnums"] == [74]


def test_baseline_larger_than_the_table_is_logged_at_warn_level():
    interface = dict(CVE_INTERFACE, opnum_count=74, baseline_opnum_count=75)
    bn.queue_response("get_text_line_input", json.dumps(interface))
    report = plugin.analyze_from_text(bn.BinaryView(b""))
    assert report is not None and len(report.baseline_warnings) == 1
    warns = [t for lvl, t, _g in bn.LOG if lvl == "warn"]
    assert warns == [report.baseline_warnings[0]]
    assert "baseline_opnum_count 75 is larger than opnum_count 74" in warns[0]


def test_baseline_larger_than_the_table_leaves_the_added_clause_out_of_the_summary():
    interface = dict(CVE_INTERFACE, opnum_count=74, baseline_opnum_count=75)
    bn.queue_response("get_text_line_input", json.dumps(interface))
    assert plugin.analyze_from_text(bn.BinaryView(b"")) is not None
    infos = [t for lvl, t, _g in bn.LOG if lvl == "info"]
    assert any("opnums escape the range restriction" in t for t in infos)
    assert not any("added since the baseline" in t for t in infos)


def test_baseline_equal_to_the_table_logs_no_warning():
    interface = dict(CVE_INTERFACE, baseline_opnum_count=CVE_INTERFACE["opnum_count"])
    bn.queue_response("get_text_line_input", json.dumps(interface))
    assert plugin.analyze_from_text(bn.BinaryView(b"")) is not None
    assert not [t for lvl, t, _g in bn.LOG if lvl == "warn"]


def test_summary_without_a_baseline_does_not_mention_it():
    bn.queue_response("get_text_line_input", json.dumps(CVE_INTERFACE))
    assert plugin.analyze_from_text(bn.BinaryView(b"")) is not None
    assert not any("baseline" in t for _l, t, _g in bn.LOG)
