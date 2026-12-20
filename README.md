# RPC Opnum Range-Gap Finder

Finds the opnums of an RPC interface that escape a security callback's opnum range
restriction. A Windows RPC interface registers a dispatch table of N procedures
(opnums `0` to `N-1`), and an `RPC_IF_CALLBACK` security callback may gate a subset
of them with range or relation checks on the ProcNum operand. When a procedure is
added to the dispatch table but the callback's range is not widened to cover it, the
new procedure stays reachable without the intended check. This is the shape of
CVE-2022-30216 (the srvsvc "Server" service): a function added past the callback's
restricted opnum range remained remotely callable.

This plugin takes the ProcNum range and relation guards extracted from the security
callback and the dispatch-table opnum count, folds the guards into the enforced
opnum set, and reports the complement against the dispatch domain: every opnum
covered by no range check, each flagged as a candidate that escapes the restriction.

```json
{
  "opnum_count": 75,
  "callback_guards": [
    {"operand": "ProcNum", "relation": "range", "lo": 64, "hi": 73}
  ]
}
```

With this interface description the enforced set is `64-73` and the uncovered set is
`0-63, 74` - opnum 74 is in the dispatch table but gated by no range check.

Everything runs locally. The plugin makes no network connections and collects no
telemetry.

## How the analysis is driven

The analysis is pure interval arithmetic over supplied facts. The ProcNum guards and
the dispatch-table opnum count are **supplied as structured data**; the plugin never
derives them from raw bytes. In the autonomous research workflow, the guard facts come
from the deep verbs run on the security callback (the predicate and value-set analysis
of the ProcNum operand) and the opnum count from the interface recovery. The core then
computes the enforced set and its complement. The orchestrator wraps the same pure core
as the `rpc_opnum_range_gap(interface)` tool.

## Installation

Install via the Extension Manager (*Plugins > Manage Extensions*), or clone (or copy)
this repository into the Binary Ninja user plugin folder (*Plugins > Open Plugin
Folder...*) and restart Binary Ninja. It needs Binary Ninja build 10601 or newer and
Python 3.10 or newer. There are no third-party dependencies.

## Usage

All commands are under *Plugins > RPC Opnum Range-Gap Finder* and in the command
palette. Each takes an interface description as JSON: an object with an integer
`opnum_count` and a list `callback_guards`, with an optional `combine` field.

| Command | What it does |
| --- | --- |
| `Plugins > RPC Opnum Range-Gap Finder > Analyze Interface from File...` | Loads a JSON interface description and reports the opnums that escape the callback's range restriction. |
| `Plugins > RPC Opnum Range-Gap Finder > Analyze Interface from Text...` | Reads a JSON interface description typed or pasted in and reports the same. |
| `Plugins > RPC Opnum Range-Gap Finder > Analyze File and Export Result...` | Analyzes a JSON interface description and writes the full result (the contract keys, the counts and the interval summaries) to a JSON file. |

The report lists the uncovered opnums (the finding), the enforced opnum ranges, the
counts and any guards that were skipped because they do not constrain the opnum.

### Guards

Each guard is an object `{"operand": "ProcNum", "relation": ..., "lo": int, "hi": int}`.
A missing `operand` is taken as the opnum (the default); a guard on any other operand
does not constrain the dispatch table and is reported and skipped. The relations map to
closed opnum intervals the callback gates:

| Relation | Interval gated | Fields read |
| --- | --- | --- |
| `==` | `[value, value]` | `lo` (or `hi`) |
| `<=` | `[0, bound]` | `hi` (or `lo`) |
| `>=` | `[bound, N-1]` | `lo` (or `hi`) |
| `range` | `[lo, hi]` | `lo` and `hi` |

Several guards are folded together by `union` (the default): each guard gates its own
opnums and the enforced set is their union, which matches a callback that gates opnums
with a chain of equalities or several ranges. `intersection` treats the guards as one
conjunction, which matches a single `lo <= ProcNum <= hi` window expressed as two
bounds. Set the `combine` field in the description, or the default in the settings.

### Result

`Analyze File and Export Result...` writes a JSON object with the three contract keys
plus derived detail:

- `enforced_opnums`, `uncovered_opnums`: the explicit opnum lists.
- `per_opnum_verdict`: `{opnum: "covered" | "uncovered"}` for every opnum of the table.
- `enforced_intervals`, `uncovered_intervals`: the same sets as `[lo, hi]` ranges.
- `enforced_count`, `uncovered_count`, `opnum_count`, `guard_count`, `combine`.
- `fully_covered`: whether every opnum is gated.
- `skipped_guards`, `warnings`: guards that did not constrain the opnum.

## Settings

Under *Settings > RPC Opnum Range-Gap Finder*:

| Key | Title | Default | Meaning |
| --- | --- | --- | --- |
| `rpc_opnum_range_gap.combine` | Combine Guards By | `union` | How to fold several ProcNum guards when the description does not say: `union` or `intersection`. The description's own `combine` field overrides this. |
| `rpc_opnum_range_gap.showReport` | Show Report | `true` | Show a Markdown report after an analysis. Without it, the result only goes to the log. |

## Python API

The analysis is a pure standard-library package (`rpc_opnum_range_gap/core`) with no
Binary Ninja dependency:

- `core.intervals.IntervalSet`: an immutable, canonical set of disjoint closed integer
  intervals, with `union`, `intersection`, `complement(lo, hi)`, `cardinality` and
  bounded `to_list`.
- `core.guards.enforced_set(opnum_count, guards, combine)`: folds the ProcNum guards
  into the enforced opnum set and reports skipped guards.
- `core.gap.analyze_interface(interface)`: returns a `GapReport` (the enforced and
  uncovered sets and the counts).
- `core.report.rpc_opnum_range_gap(interface)`: the result dictionary; `markdown_report`
  and `plaintext_report` render the report.

```python
from rpc_opnum_range_gap.core import rpc_opnum_range_gap

result = rpc_opnum_range_gap({"opnum_count": 75,
                              "callback_guards": [{"relation": "range", "lo": 64, "hi": 73}]})
result["uncovered_opnums"][-1]   # 74
```

Malformed input (a non-integer opnum count, an unknown relation, a reversed range, an
opnum count beyond the dispatch limit) raises `core.ParseError` (a `ValueError`) and
nothing else.

## Limitations

- The plugin computes the range gap from supplied facts; it does not disassemble the
  security callback to extract the ProcNum guards itself. The guards and the opnum count
  come from deeper analysis (the research workflow's deep verbs, or any tool that
  produces them) and are handed in as structured data.
- Only guards on the ProcNum/opnum operand constrain the result. A guard on another
  operand (an authentication level, a protocol sequence, a client SID) is reported and
  skipped; those conditions gate the call for other reasons and are out of scope here.
- The enforced set is the union or intersection of the supplied guard intervals. A
  callback whose logic is not a union or intersection of ProcNum ranges (for example a
  table lookup keyed by opnum) is not modeled by a range/relation guard list.
- The dispatch domain is bounded to 65536 opnums (ProcNum is a 16-bit dispatch index); a
  larger `opnum_count` is rejected as malformed.

## Prior art

Several tools analyze Windows RPC interfaces and their security callbacks; thanks to
their authors and maintainers.

- [Akamai RPC Toolkit](https://github.com/akamai/akamai-security-research/tree/main/rpc_toolkit)
  (Akamai, Apache-2.0) is the closest. Its IDA Hex-Rays SecurityCallbackAnalyzer
  decompiles the registered security callback and extracts the `if` conditions on the
  `RPC_CALL_ATTRIBUTES` struct, including the ProcNum (OpNum) comparisons, as a flat list
  of condition facts. It does not intersect those conditions into intervals, does not read
  the dispatch-table function count, and does not report the complement of opnums that
  escape the range. This plugin takes the derived step: it folds the ProcNum guards into
  the enforced interval set, joins it to the dispatch-table opnum count, and reports the
  uncovered opnum set.
- [symrpc](https://github.com/mounir-khaled/symrpc) (Mounir Elgharabawy, Apache-2.0)
  symbolically executes the security callback to extract the valid clients and extra
  checks (SID, authentication); its focus is client gating, not the opnum complement.
- [Marco](https://github.com/originsec/marco) (Origin Technology, open source) uses
  Binary Ninja as a decompiler backend to walk `MIDL_SERVER_INFO` dispatch tables and
  match client opnums against the server's opnum set; it is an inclusion check for calls,
  not a callback range-complement calculation.
- [NtObjectManager / NtApiDotNet](https://github.com/googleprojectzero/sandbox-attacksurface-analysis-tools)
  (James Forshaw, Google Project Zero, Apache-2.0) parses RPC servers and reports whether
  an interface has a security callback, with full NDR decode; it does not report per-opnum
  callback coverage.
- [RpcView](https://github.com/silverf0x/RpcView) (Jean-Marie Borello et al., GPL-3.0)
  and [RPC Investigator](https://github.com/trailofbits/RpcInvestigator) (Trail of Bits,
  Apache-2.0) explore RPC interfaces, opnums and routines; neither computes which opnums a
  callback's range check misses.

No code from these projects is used; this implementation follows the publicly documented
behavior of the Windows RPC runtime security callback (the `RPC_IF_CALLBACK` and
`RPC_CALL_ATTRIBUTES` documentation) and the public account of CVE-2022-30216. This plugin
is not affiliated with or endorsed by Akamai, Mounir Elgharabawy, Origin Technology, Google
Project Zero, Jean-Marie Borello, Trail of Bits or Vector 35.

## Development

The tests run without Binary Ninja: `tests/fake_binaryninja` stands in for the API calls
the plugin makes, and `tests/conftest.py` puts it on `sys.path`.
`tests/test_api_conformance.py` keeps that stand-in honest: when a Binary Ninja
installation is found (or `BN_PYTHON_API` points at one), it parses the real Python API
with `ast` and checks the signatures, property names, enum values and exports the plugin
relies on; without an installation it is skipped.

| Environment variable | Effect |
| --- | --- |
| `BN_PYTHON_API` | Directory that contains `binaryninja/` for `tests/test_api_conformance.py`. Without it, the test looks in the default install locations and skips when none exists, as on CI. |
| `RPC_OPNUM_RANGE_GAP_PERF` | Run the opt-in wall-clock budget assertions. Off by default (shared CI runners are several times slower than a workstation); the tests still run their work and functional checks. |

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/
python -m coverage report
```

The coverage report covers `rpc_opnum_range_gap/core` and fails below 90%.

## License

Two parts of this repository rely on material that Vector 35 publishes, with thanks;
neither is part of the plugin itself:

- `.github/workflows/release.yml` is the release workflow of
  [Vector35/sample_plugin](https://github.com/Vector35/sample_plugin) (MIT License),
  copied unmodified as its header invites. Its notice is in `.github/PROVENANCE.md`.
- The stand-in in `tests/fake_binaryninja/` was written for these tests and contains no
  code of Binary Ninja, but it repeats the names, signatures and enumeration values of the
  Binary Ninja Python API
  ([Vector35/binaryninja-api](https://github.com/Vector35/binaryninja-api), MIT License,
  Copyright (c) 2015-2026 Vector 35 Inc) so that the tests can run without Binary Ninja.
  Its notice is in `tests/fake_binaryninja/PROVENANCE.md`.

MIT, see [LICENSE](LICENSE).
