"""The Binary Ninja adapter: reading, parsing and reporting, driven through the fake API."""

from __future__ import annotations

import json

import binaryninja as bn
import pytest

from rpc_opnum_range_gap import bn_adapter as adapter

CVE_INTERFACE = {"opnum_count": 75, "callback_guards": [{"relation": "range", "lo": 64, "hi": 73}]}


def test_log_levels():
    for level in ("debug", "info", "warn", "error", "other"):
        adapter.log(level, f"message {level}")
    levels = [lvl for lvl, _t, _g in bn.LOG]
    assert levels == ["debug", "info", "warn", "error", "info"]
    assert all(g == adapter.LOGGER_NAME for _l, _t, g in bn.LOG)


def test_ui_enabled_reflects_state(monkeypatch):
    assert adapter.ui_enabled() is False
    bn.STATE["ui"] = True
    assert adapter.ui_enabled() is True
    monkeypatch.setattr(bn, "core_ui_enabled", lambda: 1 / 0)
    assert adapter.ui_enabled() is False


def test_read_interface_file(tmp_path):
    path = tmp_path / "iface.json"
    path.write_text(json.dumps(CVE_INTERFACE), encoding="utf-8")
    assert json.loads(adapter.read_interface_file(str(path))) == CVE_INTERFACE


def test_read_interface_file_missing(tmp_path):
    with pytest.raises(adapter.AdapterError, match="could not read"):
        adapter.read_interface_file(str(tmp_path / "missing.json"))


def test_read_interface_file_too_large(tmp_path, monkeypatch):
    monkeypatch.setattr(adapter, "MAX_INTERFACE_BYTES", 4)
    path = tmp_path / "big.json"
    path.write_text("123456789", encoding="utf-8")
    with pytest.raises(adapter.AdapterError, match="larger than"):
        adapter.read_interface_file(str(path))


def test_read_interface_file_not_utf8(tmp_path):
    path = tmp_path / "bad.bin"
    path.write_bytes(b"\xff\xfe\x00bad")
    with pytest.raises(adapter.AdapterError, match="not UTF-8"):
        adapter.read_interface_file(str(path))


def test_analyze_interface_text_success():
    report = adapter.analyze_interface_text(json.dumps(CVE_INTERFACE))
    assert report.opnum_count == 75 and report.uncovered_count == 65


def test_analyze_interface_text_invalid_json():
    with pytest.raises(adapter.AdapterError, match="not valid JSON"):
        adapter.analyze_interface_text("{oops")


def test_analyze_interface_text_invalid_interface():
    with pytest.raises(adapter.AdapterError, match="is invalid"):
        adapter.analyze_interface_text(json.dumps({"opnum_count": "x"}))


def test_default_combine_applied_and_overridden():
    interface = {"opnum_count": 10, "callback_guards": [{"relation": ">=", "lo": 2}, {"relation": "<=", "hi": 5}]}
    union = adapter.analyze_interface_text(json.dumps(interface), default_combine="union")
    assert union.combine == "union"
    inter = adapter.analyze_interface_text(json.dumps(interface), default_combine="intersection")
    assert inter.combine == "intersection" and inter.enforced.to_list() == [2, 3, 4, 5]
    explicit = dict(interface, combine="union")
    kept = adapter.analyze_interface_text(json.dumps(explicit), default_combine="intersection")
    assert kept.combine == "union"


def test_report_for_shapes():
    report = adapter.analyze_interface_text(json.dumps(CVE_INTERFACE))
    markdown, plaintext, result = adapter.report_for(report, "title")
    assert markdown.startswith("# title") and "Dispatch table" in plaintext
    assert result["uncovered_opnums"][-1] == 74


def test_show_report_without_ui_logs():
    adapter.show_report(None, "t", "# md", "plain")
    assert any(t == "plain" for _l, t, _g in bn.LOG)
    assert not bn.REPORTS


def test_show_report_on_view():
    bn.STATE["ui"] = True
    bv = bn.BinaryView(b"")
    adapter.show_report(bv, "t", "# md", "plain")
    view, title, markdown, plaintext = bn.REPORTS[-1]
    assert view is bv and title == "t" and markdown == "# md" and plaintext == "plain"


def test_show_report_without_view_uses_module_report():
    bn.STATE["ui"] = True
    adapter.show_report(None, "t", "# md", "plain")
    view, title, _md, _plain = bn.REPORTS[-1]
    assert view is None and title == "t"


def test_show_report_falls_back_when_view_report_raises():
    bn.STATE["ui"] = True

    class Bad:
        def show_markdown_report(self, *args):
            raise RuntimeError("no")

    adapter.show_report(Bad(), "t", "# md", "plain")
    assert bn.REPORTS and bn.REPORTS[-1][0] is None


def test_show_report_logs_when_module_report_raises(monkeypatch):
    bn.STATE["ui"] = True
    monkeypatch.setattr(bn, "show_markdown_report", lambda *a, **k: 1 / 0)
    adapter.show_report(None, "t", "# md", "plain")
    assert any("could not show the report" in t for _l, t, _g in bn.LOG)
    assert any(t == "plain" for _l, t, _g in bn.LOG)


def test_file_name_and_saved_filename():
    assert adapter.file_name(bn.BinaryView(b"", filename="C:/x/srvsvc.dll")) == "srvsvc.dll"
    assert adapter.file_name(bn.BinaryView(b"", filename="")) == "view"
    assert adapter.saved_filename(bn.BinaryView(b"", filename="srvsvc.dll")) == "srvsvc.dll.opnum-gap.json"


def test_file_name_when_view_raises():
    class Bad:
        @property
        def file(self):
            raise RuntimeError("no")

    assert adapter.file_name(Bad()) == "view"


@pytest.mark.parametrize("relation", [[], {}])
def test_unhashable_relation_is_an_adapter_error(relation):
    text = json.dumps({"opnum_count": 4, "callback_guards": [{"operand": "ProcNum", "relation": relation, "lo": 1}]})
    with pytest.raises(adapter.AdapterError, match="is invalid"):
        adapter.analyze_interface_text(text)


@pytest.mark.parametrize("opener, closer", [("[", "]"), ('{"a":', "}")])
def test_deeply_nested_json_is_an_adapter_error(opener, closer):
    depth = 200_000  # well under MAX_INTERFACE_BYTES, far beyond the recursion limit
    text = opener * depth + "0" + closer * depth
    assert len(text.encode("utf-8")) <= adapter.MAX_INTERFACE_BYTES
    with pytest.raises(adapter.AdapterError, match="nested too deeply"):
        adapter.analyze_interface_text(text)
