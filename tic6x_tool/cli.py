#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Unified command-line interface for tic6x-tool."""
from __future__ import annotations

import argparse
import csv
import json
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import List, Optional

from elftools.common.exceptions import ELFError

from tic6x_tool.disasm.base import resolve_backend


def _add_backend_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--backend", default="auto", choices=["auto", "dis6x", "c6xdis"],
                   help="disassembler backend (default: auto)")
    p.add_argument("--dis6x", default=None, help="TI dis6x executable")
    p.add_argument("--c6xdis", default=None, help="tic6x-emu c6xdis executable")
    p.add_argument("--isa", default=None, choices=["c66x", "c674x", "c64x+"],
                   help="override target ISA (default: detect from ELF attributes)")


def _cmd_audit(args: argparse.Namespace) -> int:
    from tic6x_tool.backends.ida_verify import configure_idalib
    from tic6x_tool.disasm.audit import audit

    impl = resolve_backend(args.backend, dis6x=args.dis6x, c6xdis=args.c6xdis, isa=args.isa)
    use_ida = args.ida_dir is not None
    if use_ida:
        configure_idalib(args.ida_dir)
    cl6x = str(args.cl6x.resolve()) if args.cl6x else None

    if args.listing_out:
        with args.listing_out.open("w", encoding="utf-8", newline="") as stream:
            report = audit(args.elf.resolve(), impl, csv.writer(stream, delimiter="\t"), cl6x, use_ida=use_ida)
    else:
        report = audit(args.elf.resolve(), impl, cl6x=cl6x, use_ida=use_ida)

    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for sec in report["sections"]:
        print(f"{sec['name']} {sec['address']:#010x}: {sec['elf_bytes']} bytes, "
              f"{sec.get('instruction_rows', 0)} insns, "
              f"{sec.get('header_rows', 0)} headers, {sec.get('data_rows', 0)} data")
    if use_ida:
        print(f"IDA exact: {report['exact']}/{report['instructions']}")
    print(f"Execute-packet bits checked: {sum(report['packet_checks'].values())}/{report['instructions']}")
    issues = Counter(item["kind"] for item in report["issues"])
    for kind, count in sorted(issues.items()):
        print(f"{kind}: {count}")
    structural = {"outside_section", "overlap", "gap", "elf_bytes", "invalid_fetch_header",
                  "packet_instruction_width", "execute_packet_bit", "unterminated_execute_packet",
                  "unused_header_parallel_bit"}
    data_rows = sum(sec.get("data_rows", 0) for sec in report["sections"])
    return int(bool(structural & issues.keys()) or (args.strict and bool(issues or data_rows)))


def _cmd_candidates(args: argparse.Namespace) -> int:
    from tic6x_tool.analysis.candidates import collect_candidates

    impl = resolve_backend(args.backend, dis6x=args.dis6x, c6xdis=args.c6xdis, isa=args.isa)
    report = collect_candidates(args.elf.resolve(), impl)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"{args.output}: {len(report['candidates'])} call targets, "
          f"{report['unresolved_call_sites']} unresolved call sites, "
          f"{len(report['entry_evidence'])} entry evidence records")
    return 0


def _cmd_bodies(args: argparse.Namespace) -> int:
    from tic6x_tool.analysis.bodies import recover

    impl = resolve_backend(args.backend, dis6x=args.dis6x, c6xdis=args.c6xdis, isa=args.isa)
    cand = json.loads(args.candidates.read_text(encoding="utf-8"))
    result = recover(args.elf.resolve(), cand, impl, args.entry)
    args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    bodies = result["functions"]
    loops = result["software_loops"]["loops"]
    print(f"{args.output}: {len(bodies)} functions, "
          f"{sum('kernel' in lp and not lp['issues'] for lp in loops)}/{len(loops)} static SPLOOP schedules")
    return 0


def _cmd_benchmark(args: argparse.Namespace) -> int:
    from tic6x_tool.analysis import benchmark as bench_mod

    argv = [str(args.candidates), str(args.elf), str(args.symbol_elf)]
    if args.bodies:
        argv += ["--bodies", str(args.bodies)]
    if args.link_info:
        argv += ["--link-info", str(args.link_info)]
    if args.output:
        argv += ["-o", str(args.output)]
    old_argv = sys.argv
    try:
        sys.argv = ["tic6x-tool benchmark", *argv]
        return int(bench_mod.main() or 0)
    finally:
        sys.argv = old_argv


def _cmd_export_plan(args: argparse.Namespace) -> int:
    from tic6x_tool.backends.plan import build_recovery_plan

    cand = json.loads(args.candidates.read_text(encoding="utf-8"))
    bodies = json.loads(args.bodies.read_text(encoding="utf-8")) if args.bodies else None
    plan = build_recovery_plan(cand, bodies)
    args.output.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    print(f"{args.output}: {len(plan['functions'])} functions, {len(plan['switches'])} switches, "
          f"{len(plan['calls'])} calls, {len(plan['loops'])} loops, {len(plan['comments'])} comments")
    return 0


def _cmd_ida_verify(args: argparse.Namespace) -> int:
    from tic6x_tool.backends import ida_verify

    argv = [str(args.elf), str(args.candidates), "--ida-dir", str(args.ida_dir)]
    if args.bodies:
        argv += ["--bodies", str(args.bodies)]
    if args.output:
        argv += ["-o", str(args.output)]
    old_argv = sys.argv
    try:
        sys.argv = ["tic6x-tool ida-verify", *argv]
        return int(ida_verify.main() or 0)
    finally:
        sys.argv = old_argv


def _cmd_ida_apply(args: argparse.Namespace) -> int:
    from tic6x_tool.backends.ida_apply import apply_headless

    stats = apply_headless(args.target, args.plan, args.ida_dir, save=not args.no_save)
    print(json.dumps(stats, indent=2))
    return 0


def _cmd_ghidra_apply(args: argparse.Namespace) -> int:
    from tic6x_tool.backends.ghidra_headless import run_ghidra_headless

    result = run_ghidra_headless(
        "apply",
        args.elf,
        args.plan,
        ghidra_dir=args.ghidra_dir,
        project_dir=args.project_dir,
        project_name=args.project_name,
        processor=args.processor,
        no_analysis=not args.analyze,
        output_path=args.output,
    )
    print(json.dumps(result, indent=2))
    return 0


def _cmd_ghidra_verify(args: argparse.Namespace) -> int:
    from tic6x_tool.backends.ghidra_headless import run_ghidra_headless
    from tic6x_tool.backends.plan import build_recovery_plan

    cand = json.loads(args.candidates.read_text(encoding="utf-8"))
    bodies = json.loads(args.bodies.read_text(encoding="utf-8")) if args.bodies else None
    plan = build_recovery_plan(cand, bodies)
    with tempfile.TemporaryDirectory(prefix="tic6x-plan-") as tmpdir:
        plan_path = Path(tmpdir) / "plan.json"
        plan_path.write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
        result = run_ghidra_headless(
            "verify",
            args.elf,
            plan_path,
            ghidra_dir=args.ghidra_dir,
            processor=args.processor,
            no_analysis=not args.analyze,
            output_path=args.output,
        )
    print(json.dumps(result, indent=2))
    return 0 if result.get("sha256_match") and not result.get("missing_entries") else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tic6x-tool",
        description="Static analysis and IDA/Ghidra recovery CLI for TI C6000 ELF32 binaries.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_aud = sub.add_parser("audit", help="audit executable bytes, fetch headers, and execute packets")
    p_aud.add_argument("elf", type=Path)
    _add_backend_args(p_aud)
    p_aud.add_argument("--ida-dir", type=Path, default=None, help="optional IDA directory for IDALib check")
    p_aud.add_argument("--cl6x", type=Path, default=None, help="optional TI cl6x for ALU roundtrip checks")
    p_aud.add_argument("--listing-out", type=Path, default=None, help="write TSV disassembly listing")
    p_aud.add_argument("--strict", action="store_true")
    p_aud.add_argument("-o", "--output", type=Path, required=True)
    p_aud.set_defaults(func=_cmd_audit)

    p_cand = sub.add_parser("candidates", help="recover call targets, trampolines, switches, and .cinit")
    p_cand.add_argument("elf", type=Path)
    _add_backend_args(p_cand)
    p_cand.add_argument("-o", "--output", type=Path, required=True)
    p_cand.set_defaults(func=_cmd_candidates)

    p_bod = sub.add_parser("bodies", help="traverse function bodies, SPLOOP schedules, and indirect flows")
    p_bod.add_argument("elf", type=Path)
    p_bod.add_argument("candidates", type=Path)
    _add_backend_args(p_bod)
    p_bod.add_argument("--entry", type=lambda v: int(v, 0), action="append", default=[])
    p_bod.add_argument("-o", "--output", type=Path, required=True)
    p_bod.set_defaults(func=_cmd_bodies)

    p_ben = sub.add_parser("benchmark", help="score stripped ELF recovery against a symbolized ELF / XML")
    p_ben.add_argument("elf", type=Path)
    p_ben.add_argument("candidates", type=Path)
    p_ben.add_argument("symbol_elf", type=Path)
    p_ben.add_argument("--bodies", type=Path, default=None)
    p_ben.add_argument("--link-info", "--xml", dest="link_info", type=Path, default=None,
                       help="TI linker XML from the reference build")
    p_ben.add_argument("-o", "--output", type=Path, default=None)
    p_ben.set_defaults(func=_cmd_benchmark)

    p_plan = sub.add_parser("export-plan", help="export a backend-neutral JSON recovery plan for IDA/Ghidra")
    p_plan.add_argument("candidates", type=Path)
    p_plan.add_argument("--bodies", type=Path, default=None)
    p_plan.add_argument("-o", "--output", type=Path, required=True)
    p_plan.set_defaults(func=_cmd_export_plan)

    p_iv = sub.add_parser("ida-verify", help="cross-check candidates/bodies using IDALib on a temporary copy")
    p_iv.add_argument("elf", type=Path)
    p_iv.add_argument("candidates", type=Path)
    p_iv.add_argument("--ida-dir", type=Path, required=True)
    p_iv.add_argument("--bodies", type=Path, default=None)
    p_iv.add_argument("-o", "--output", type=Path, default=None)
    p_iv.set_defaults(func=_cmd_ida_verify)

    p_ia = sub.add_parser("ida-apply", help="apply a recovery plan to an ELF or .i64 via IDALib")
    p_ia.add_argument("target", type=Path)
    p_ia.add_argument("plan", type=Path)
    p_ia.add_argument("--ida-dir", type=Path, required=True)
    p_ia.add_argument("--no-save", action="store_true")
    p_ia.set_defaults(func=_cmd_ida_apply)

    p_ga = sub.add_parser("ghidra-apply", help="import recovery plan into a Ghidra project via analyzeHeadless")
    p_ga.add_argument("elf", type=Path)
    p_ga.add_argument("plan", type=Path)
    p_ga.add_argument("--ghidra-dir", type=Path, default=None)
    p_ga.add_argument("--project-dir", type=Path, required=True)
    p_ga.add_argument("--project-name", default="tic6x_project")
    p_ga.add_argument("--processor", default=None, help="optional Ghidra processor/language ID")
    p_ga.add_argument("--analyze", action="store_true", help="run Ghidra auto-analysis before applying")
    p_ga.add_argument("-o", "--output", type=Path, default=None)
    p_ga.set_defaults(func=_cmd_ghidra_apply)

    p_gv = sub.add_parser("ghidra-verify", help="verify ELF and recovered entries via Ghidra analyzeHeadless")
    p_gv.add_argument("elf", type=Path)
    p_gv.add_argument("candidates", type=Path)
    p_gv.add_argument("--bodies", type=Path, default=None)
    p_gv.add_argument("--ghidra-dir", type=Path, default=None)
    p_gv.add_argument("--processor", default=None)
    p_gv.add_argument("--analyze", action="store_true")
    p_gv.add_argument("-o", "--output", type=Path, default=None)
    p_gv.set_defaults(func=_cmd_ghidra_verify)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return int(args.func(args))
    except (ImportError, OSError, ValueError, ELFError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"tic6x-tool: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
