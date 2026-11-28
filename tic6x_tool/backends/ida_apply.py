# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Apply a tic6x-tool recovery plan to an IDA Pro database via IDALib or IDAPython."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Dict

from tic6x_tool.backends.ida_verify import configure_idalib


def apply_plan_in_ida(plan: Dict[str, Any]) -> Dict[str, int]:
    """Apply functions, labels, switch/call xrefs, and comments inside an open IDA session."""
    import ida_bytes
    import ida_funcs
    import ida_nalt
    import ida_name
    import ida_ua
    import ida_xref

    actual_sha = (ida_nalt.retrieve_input_file_sha256() or b"").hex()
    expected_sha = plan.get("input_sha256", "")
    if expected_sha and actual_sha and actual_sha != expected_sha:
        raise ValueError(f"IDA input SHA-256 ({actual_sha}) differs from plan ({expected_sha})")

    stats = {"functions_created": 0, "labels_set": 0, "xrefs_added": 0, "comments_set": 0}

    for fn in plan.get("functions", ()):
        ea = int(fn["address"])
        ida_ua.create_insn(ea)
        if ida_funcs.get_func(ea) is None:
            if ida_funcs.add_func(ea):
                stats["functions_created"] += 1

    for lbl in plan.get("labels", ()):
        ea = int(lbl["address"])
        name = str(lbl["name"])
        if not ida_name.get_name(ea):
            if ida_name.set_name(ea, name, ida_name.SN_NOCHECK | ida_name.SN_NOWARN):
                stats["labels_set"] += 1

    for call in plan.get("calls", ()):
        src, dst = int(call["from"]), int(call["to"])
        if call.get("kind") != "direct":
            ida_xref.add_cref(src, dst, ida_xref.fl_CN | ida_xref.XREF_USER)
            stats["xrefs_added"] += 1

    for sw in plan.get("switches", ()):
        jmp = int(sw["jump"])
        for tgt in sw.get("targets", ()):
            ida_xref.add_cref(jmp, int(tgt), ida_xref.fl_JN | ida_xref.XREF_USER)
            stats["xrefs_added"] += 1
        if sw.get("default") is not None:
            ida_xref.add_cref(jmp, int(sw["default"]), ida_xref.fl_JN | ida_xref.XREF_USER)
            stats["xrefs_added"] += 1

    for addr_hex, text in plan.get("comments", {}).items():
        ea = int(addr_hex, 16)
        existing = ida_bytes.get_cmt(ea, False) or ""
        if text not in existing:
            new_cmt = f"{existing}; {text}" if existing else text
            ida_bytes.set_cmt(ea, new_cmt, False)
            stats["comments_set"] += 1

    return stats


def apply_headless(target_path: Path, plan_path: Path, ida_dir: Path, *, save: bool = True) -> Dict[str, int]:
    """Open an ELF or .i64 database with IDALib, apply the recovery plan, and optionally save."""
    configure_idalib(ida_dir)
    import idapro

    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    rc = idapro.open_database(str(target_path.resolve()), True)
    if rc != 0:
        raise RuntimeError(f"IDALib could not open {target_path} (rc={rc})")
    try:
        return apply_plan_in_ida(plan)
    finally:
        idapro.close_database(save=save)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path, help="ELF or .i64 database path")
    parser.add_argument("plan", type=Path, help="recovery plan JSON from `tic6x-tool export-plan`")
    parser.add_argument("--ida-dir", type=Path, required=True)
    parser.add_argument("--no-save", action="store_true", help="dry-run without saving the IDB")
    args = parser.parse_args()
    stats = apply_headless(args.target, args.plan, args.ida_dir, save=not args.no_save)
    print(json.dumps(stats, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
