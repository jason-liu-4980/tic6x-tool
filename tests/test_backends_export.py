# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Unit tests for recovery-plan export, Ghidra A-tier post-script, headless driver, and CLI."""
from __future__ import annotations

import ast
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch

from tic6x_tool.backends.ghidra_headless import find_analyze_headless, run_ghidra_headless
from tic6x_tool.backends.plan import build_recovery_plan
from tic6x_tool.cli import build_parser, main as cli_main


def _sample_reports() -> tuple[dict, dict]:
    sha = "a" * 64
    candidates = {
        "input_sha256": sha,
        "candidates": [
            {
                "address": 0x800100,
                "call_sites": [
                    {"address": 0x800020, "size": 4, "mnemonic": "CALLP", "link": "B3"},
                    {
                        "address": 0x800040,
                        "size": 4,
                        "mnemonic": "B",
                        "target_register": "A3",
                        "return_address": 0x800050,
                    },
                ],
            }
        ],
        "entry_evidence": [
            {"kind": "elf_entry", "address": 0x800000},
            {"kind": "interrupt_vector", "address": 0x803020},
            {"kind": "cinit_handler", "address": 0x800900},
            {
                "kind": "register_jump",
                "address": 0x88000000,
                "sequence": [{"address": 0x800700}, {"address": 0x800704}],
            },
        ],
        "data_page": {"address": 0x804000, "sequence": [{"address": 0x800008}]},
        "rom_init": {
            "address_references": [{"address": 0x800800, "slot": 0x805010}],
        },
        "switch": {
            "address": 0x802D00,
            "dispatches": [
                {
                    "jump": {"address": 0x800448, "size": 4, "mnemonic": "BNOP"},
                    "table": 0x802D00,
                    "default": 0x800528,
                    "targets": [0x800460, 0x800480, 0x800460],
                }
            ],
        },
    }
    bodies = {
        "input_sha256": sha,
        "functions": [
            {
                "entry": 0x800000,
                "sources": ["elf_entry"],
                "ranges": [[0x800000, 0x800080]],
                "transfers": [
                    {
                        "address": 0x800060,
                        "kind": "context_call",
                        "target": 0x800600,
                        "source": "direct_caller_context",
                    }
                ],
                "issues": [],
            }
        ],
        "constant_calls": [
            {"entry": 0x800000, "address": 0x800070, "target": 0x800640, "return_address": 0x800078}
        ],
        "software_loops": {
            "loops": [
                {
                    "start": {"address": 0x800120, "size": 4, "mnemonic": "SPLOOPD", "ii": 2, "predicate": ""},
                    "termination": "ILC",
                    "load_cycles": 6,
                    "nominal_drain_cycles": 4,
                    "kernel": {
                        "address": 0x800138,
                        "size": 4,
                        "mnemonic": "SPKERNEL",
                        "fetch_delay": 3,
                    },
                    "reload": {"address": 0x800144, "mnemonic": "SPMASKR"},
                    "count": {"iterations": 16},
                    "issues": [],
                }
            ],
            "unassociated": [],
        },
        "rom_dispatches": [
            {
                "entry": 0x800000,
                "status": "proved",
                "invocations": [{"site": 0x800090, "target": 0x800900, "handler_index": 0}],
            },
            {
                "entry": 0x800000,
                "status": "unproven",
                "invocations": [{"site": 0x800098, "target": 0x800999}],
            },
        ],
    }
    return candidates, bodies


class _FakeBlock:
    def __init__(self, initialized: bool = True, execute: bool = True) -> None:
        self._init = initialized
        self._exec = execute

    def isInitialized(self) -> bool:
        return self._init

    def isExecute(self) -> bool:
        return self._exec


class _FakeSpace:
    def getAddress(self, offset: int) -> int:
        return int(offset)


class _FakeAddrFactory:
    def getDefaultAddressSpace(self) -> _FakeSpace:
        return _FakeSpace()


class _FakeMemory:
    def __init__(self, ranges: list[tuple[int, int, bool]]) -> None:
        self._ranges = ranges

    def contains(self, ea: int) -> bool:
        return self.getBlock(ea) is not None

    def getBlock(self, ea: int) -> _FakeBlock | None:
        for lo, hi, is_exec in self._ranges:
            if lo <= ea < hi:
                return _FakeBlock(True, is_exec)
        return None


class _FakeSymbolTable:
    def __init__(self) -> None:
        self.labels: dict[int, str] = {}

    def getPrimarySymbol(self, ea: int):
        return None

    def createLabel(self, ea: int, name: str, source_type) -> None:
        self.labels[ea] = name


class _FakeFuncMgr:
    def __init__(self) -> None:
        self.funcs: set[int] = set()

    def getFunctionAt(self, ea: int):
        return ea if ea in self.funcs else None


class _FakeRefMgr:
    def __init__(self) -> None:
        self.refs: list[tuple[int, int, object]] = []

    def addMemoryReference(self, src: int, dst: int, ref_type, source_type, op_idx: int) -> None:
        self.refs.append((src, dst, ref_type))


class _FakeListing:
    def __init__(self) -> None:
        self.comments: dict[int, str] = {}
        self.decoded: set[int] = set()

    def getComment(self, ctype, ea: int) -> str | None:
        return self.comments.get(ea)

    def setComment(self, ea: int, ctype, text: str) -> None:
        self.comments[ea] = text

    def getInstructionAt(self, ea: int):
        return ("INSN", ea) if ea in self.decoded else None


class _FakeProgram:
    def __init__(self, sha: str, mem: _FakeMemory) -> None:
        self._sha = sha
        self._mem = mem
        self.sym_table = _FakeSymbolTable()
        self.func_mgr = _FakeFuncMgr()
        self.ref_mgr = _FakeRefMgr()
        self.listing = _FakeListing()

    def getMemory(self) -> _FakeMemory:
        return self._mem

    def getAddressFactory(self) -> _FakeAddrFactory:
        return _FakeAddrFactory()

    def getSymbolTable(self) -> _FakeSymbolTable:
        return self.sym_table

    def getFunctionManager(self) -> _FakeFuncMgr:
        return self.func_mgr

    def getReferenceManager(self) -> _FakeRefMgr:
        return self.ref_mgr

    def getListing(self) -> _FakeListing:
        return self.listing

    def getExecutableSHA256(self) -> str:
        return self._sha

    def getLanguageID(self) -> str:
        return "DATA:LE:32:default"


class BackendsExportTest(unittest.TestCase):
    def test_build_recovery_plan(self) -> None:
        cand, bod = _sample_reports()
        plan = build_recovery_plan(cand, bod)
        self.assertEqual(plan["schema"], "tic6x-tool/recovery-plan/v1")
        self.assertEqual(plan["data_page"], 0x804000)

        fn_addrs = {f["address"] for f in plan["functions"]}
        self.assertTrue(
            {0x800000, 0x800100, 0x800600, 0x800640, 0x800700, 0x800800, 0x800900, 0x803020, 0x88000000} <= fn_addrs
        )
        # Unproven rom_dispatch target must NOT be added
        self.assertNotIn(0x800999, fn_addrs)

        self.assertEqual(len(plan["switches"]), 1)
        self.assertEqual(plan["switches"][0]["targets"], [0x800460, 0x800480])
        self.assertEqual(len(plan["loops"]), 1)
        self.assertEqual(plan["loops"][0]["ii"], 2)
        self.assertEqual(plan["loops"][0]["iterations"], 16)
        self.assertEqual(plan["loops"][0]["reload"], 0x800144)

        call_kinds = {(c["from"], c["to"], c["kind"]) for c in plan["calls"]}
        self.assertIn((0x800020, 0x800100, "direct"), call_kinds)
        self.assertIn((0x800040, 0x800100, "resolved_register"), call_kinds)
        self.assertIn((0x800060, 0x800600, "direct_caller_context"), call_kinds)
        self.assertIn((0x800070, 0x800640, "register_constant"), call_kinds)
        self.assertIn((0x800090, 0x800900, "rom_trace"), call_kinds)

        self.assertIn("0x00800120", plan["comments"])
        self.assertIn("SPLOOPD II=2 (16 iters)", plan["comments"]["0x00800120"])

        # Mismatched SHA raises ValueError
        bod_bad = {**bod, "input_sha256": "b" * 64}
        with self.assertRaises(ValueError):
            build_recovery_plan(cand, bod_bad)

    def test_ghidra_script_jython_compatible_syntax(self) -> None:
        script_path = Path(__file__).resolve().parents[1] / "tic6x_tool/backends/ghidra_script.py"
        tree = ast.parse(script_path.read_text(encoding="utf-8"))
        # Jython 2.7 lacks f-strings (JoinedStr) and function annotations
        for node in ast.walk(tree):
            self.assertNotIsInstance(node, ast.JoinedStr, "ghidra_script.py must remain Jython 2.7 compatible")
            if isinstance(node, ast.FunctionDef):
                self.assertIsNone(node.returns)
                for arg in node.args.args:
                    self.assertIsNone(arg.annotation)

    def test_ghidra_script_apply_and_verify_with_mocks(self) -> None:
        cand, bod = _sample_reports()
        plan = build_recovery_plan(cand, bod)

        script_path = Path(__file__).resolve().parents[1] / "tic6x_tool/backends/ghidra_script.py"
        # Map 0x800000..0x806000 (leave 0x88000000 unmapped to test skipped/missing handling)
        mem = _FakeMemory([(0x800000, 0x804000, True), (0x804000, 0x806000, False)])
        prog = _FakeProgram(plan["input_sha256"], mem)

        # Fake ghidra.* imports for _apply_plan
        fake_ghidra = types.ModuleType("ghidra")
        fake_listing_mod = types.ModuleType("ghidra.program.model.listing")
        fake_listing_mod.CodeUnit = types.SimpleNamespace(EOL_COMMENT=0)
        fake_sym_mod = types.ModuleType("ghidra.program.model.symbol")
        fake_sym_mod.RefType = types.SimpleNamespace(COMPUTED_CALL="CALL", COMPUTED_JUMP="JUMP")
        fake_sym_mod.SourceType = types.SimpleNamespace(USER_DEFINED="USER")

        ns: dict = {
            "__name__": "tic6x_ghidra_test",
            "currentProgram": prog,
            "disassemble": lambda ea: prog.listing.decoded.add(ea),
            "createFunction": lambda ea, name: (prog.func_mgr.funcs.add(ea) or True),
        }
        with patch.dict(
            sys.modules,
            {
                "ghidra": fake_ghidra,
                "ghidra.program": types.ModuleType("ghidra.program"),
                "ghidra.program.model": types.ModuleType("ghidra.program.model"),
                "ghidra.program.model.listing": fake_listing_mod,
                "ghidra.program.model.symbol": fake_sym_mod,
            },
        ):
            exec(compile(script_path.read_text(encoding="utf-8"), str(script_path), "exec"), ns)
            apply_stats = ns["_apply_plan"](plan)
            self.assertEqual(apply_stats["mode"], "apply")
            self.assertEqual(apply_stats["functions_created"], 8)
            self.assertEqual(apply_stats["skipped_unmapped"], 1)  # 0x88000000
            self.assertGreaterEqual(apply_stats["labels_created"], 5)
            # 4 non-direct calls + 3 switch targets (2 cases + 1 default)
            self.assertEqual(apply_stats["xrefs_added"], 7)
            self.assertGreaterEqual(apply_stats["comments_set"], 5)

            verify_stats = ns["_verify_plan"](plan)
            self.assertTrue(verify_stats["sha256_match"])
            self.assertEqual(verify_stats["entries_total"], 9)
            self.assertEqual(verify_stats["entries_mapped"], 8)
            self.assertEqual(verify_stats["entries_executable"], 8)
            self.assertEqual(verify_stats["entries_decoded"], 8)
            self.assertEqual(verify_stats["missing_entries"], [0x88000000])
            self.assertEqual(verify_stats["switch_targets_mapped"], 2)

    def test_ghidra_headless_driver_and_cli_export_plan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            ghidra_dir = root / "ghidra"
            headless = ghidra_dir / "support" / "analyzeHeadless"
            headless.parent.mkdir(parents=True)
            headless.write_text("#!/bin/sh\n", encoding="utf-8")
            self.assertEqual(find_analyze_headless(ghidra_dir), headless)

            elf_path = root / "fw.elf"
            elf_path.write_bytes(b"\x7fELF")
            plan_path = root / "plan.json"
            out_path = root / "out.json"
            cand, bod = _sample_reports()
            cand_path = root / "cand.json"
            bod_path = root / "bod.json"
            cand_path.write_text(json.dumps(cand), encoding="utf-8")
            bod_path.write_text(json.dumps(bod), encoding="utf-8")

            # Test CLI export-plan
            rc = cli_main(["export-plan", str(cand_path), "--bodies", str(bod_path), "-o", str(plan_path)])
            self.assertEqual(rc, 0)
            self.assertTrue(plan_path.exists())

            def _fake_run(cmd, capture_output=True, text=True):
                # Write expected JSON to the output argument passed to -postScript
                idx = cmd.index("-postScript")
                Path(cmd[idx + 4]).write_text(json.dumps({"mode": "verify", "sha256_match": True}), encoding="utf-8")
                return types.SimpleNamespace(returncode=0, stdout="", stderr="")

            with patch("subprocess.run", side_effect=_fake_run) as mock_run:
                res = run_ghidra_headless(
                    "verify", elf_path, plan_path, ghidra_dir=ghidra_dir, output_path=out_path
                )
                self.assertTrue(res["sha256_match"])
                called_cmd = mock_run.call_args[0][0]
                self.assertIn("-noanalysis", called_cmd)
                self.assertIn("-deleteProject", called_cmd)

        # Check all expected CLI subcommands exist
        parser = build_parser()
        sub_choices = parser._subparsers._group_actions[0].choices
        for name in (
            "audit", "candidates", "bodies", "benchmark", "export-plan",
            "ida-verify", "ida-apply", "ghidra-apply", "ghidra-verify",
        ):
            self.assertIn(name, sub_choices)


if __name__ == "__main__":
    unittest.main()
