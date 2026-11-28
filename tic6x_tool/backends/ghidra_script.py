# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
# Ghidra post-script (compatible with PyGhidra and Jython) for applying or
# cross-checking a tic6x-tool recovery plan inside a Ghidra project.
#
# Usage via analyzeHeadless:
#   analyzeHeadless <proj_dir> <proj_name> -import <elf> \
#       -postScript ghidra_script.py apply <plan.json> [summary.json]
#   analyzeHeadless <proj_dir> <proj_name> -import <elf> \
#       -postScript ghidra_script.py verify <plan.json> <report.json>

import json
import sys


def _addr(space, offset):
    return space.getAddress(offset)


def _apply_plan(plan):
    from ghidra.program.model.listing import CodeUnit
    from ghidra.program.model.symbol import RefType, SourceType

    mem = currentProgram.getMemory()
    space = currentProgram.getAddressFactory().getDefaultAddressSpace()
    sym_table = currentProgram.getSymbolTable()
    func_mgr = currentProgram.getFunctionManager()
    ref_mgr = currentProgram.getReferenceManager()
    listing = currentProgram.getListing()

    expected_sha = plan.get("input_sha256")
    actual_sha = currentProgram.getExecutableSHA256()
    if expected_sha and actual_sha and actual_sha.lower() != expected_sha.lower():
        raise ValueError("Ghidra program SHA-256 (%s) differs from plan (%s)" % (actual_sha, expected_sha))

    stats = {
        "mode": "apply",
        "language": str(currentProgram.getLanguageID()),
        "functions_created": 0,
        "labels_created": 0,
        "xrefs_added": 0,
        "comments_set": 0,
        "skipped_unmapped": 0,
    }

    # 1. Create labels
    for item in plan.get("labels", []):
        ea = _addr(space, int(item["address"]))
        if not mem.contains(ea):
            stats["skipped_unmapped"] += 1
            continue
        name = str(item["name"])
        existing = sym_table.getPrimarySymbol(ea)
        if existing is None or existing.isDynamic():
            sym_table.createLabel(ea, name, SourceType.USER_DEFINED)
            stats["labels_created"] += 1

    # 2. Create functions at recovered entry points
    for fn in plan.get("functions", []):
        ea = _addr(space, int(fn["address"]))
        if not mem.contains(ea):
            stats["skipped_unmapped"] += 1
            continue
        if func_mgr.getFunctionAt(ea) is None:
            try:
                disassemble(ea)
            except Exception:
                pass
            created = createFunction(ea, None)
            if created is not None:
                stats["functions_created"] += 1

    # 3. Add resolved indirect/constant call references
    for call in plan.get("calls", []):
        if call.get("kind") == "direct":
            continue
        src = _addr(space, int(call["from"]))
        dst = _addr(space, int(call["to"]))
        if mem.contains(src) and mem.contains(dst):
            ref_mgr.addMemoryReference(src, dst, RefType.COMPUTED_CALL, SourceType.USER_DEFINED, 0)
            stats["xrefs_added"] += 1

    # 4. Add switch table jump references
    for sw in plan.get("switches", []):
        jmp = _addr(space, int(sw["jump"]))
        if not mem.contains(jmp):
            continue
        targets = list(sw.get("targets", []))
        if sw.get("default") is not None:
            targets.append(sw["default"])
        for t in targets:
            dst = _addr(space, int(t))
            if mem.contains(dst):
                ref_mgr.addMemoryReference(jmp, dst, RefType.COMPUTED_JUMP, SourceType.USER_DEFINED, 0)
                stats["xrefs_added"] += 1

    # 5. Annotate SPLOOP schedules, switch summaries, .cinit pointers, and B14
    for addr_hex, text in plan.get("comments", {}).items():
        ea = _addr(space, int(addr_hex, 16))
        if not mem.contains(ea):
            continue
        existing = listing.getComment(CodeUnit.EOL_COMMENT, ea) or ""
        if text not in existing:
            merged = (existing + "; " + text) if existing else text
            listing.setComment(ea, CodeUnit.EOL_COMMENT, merged)
            stats["comments_set"] += 1

    return stats


def _verify_plan(plan):
    mem = currentProgram.getMemory()
    space = currentProgram.getAddressFactory().getDefaultAddressSpace()
    listing = currentProgram.getListing()

    expected_sha = plan.get("input_sha256")
    actual_sha = currentProgram.getExecutableSHA256()
    sha_ok = (not expected_sha) or (actual_sha is not None and actual_sha.lower() == expected_sha.lower())

    lang_id = str(currentProgram.getLanguageID())
    entries_total = 0
    entries_mapped = 0
    entries_executable = 0
    entries_decoded = 0
    missing_entries = []

    for fn in plan.get("functions", []):
        entries_total += 1
        off = int(fn["address"])
        ea = _addr(space, off)
        blk = mem.getBlock(ea)
        if blk is None or not blk.isInitialized():
            missing_entries.append(off)
            continue
        entries_mapped += 1
        if blk.isExecute():
            entries_executable += 1
        cu = listing.getInstructionAt(ea)
        if cu is None:
            try:
                disassemble(ea)
                cu = listing.getInstructionAt(ea)
            except Exception:
                cu = None
        if cu is not None:
            entries_decoded += 1

    switch_targets_total = 0
    switch_targets_mapped = 0
    for sw in plan.get("switches", []):
        for t in sw.get("targets", []):
            switch_targets_total += 1
            ea = _addr(space, int(t))
            blk = mem.getBlock(ea)
            if blk is not None and blk.isInitialized():
                switch_targets_mapped += 1

    return {
        "mode": "verify",
        "language": lang_id,
        "sha256_match": sha_ok,
        "expected_sha256": expected_sha,
        "actual_sha256": actual_sha,
        "entries_total": entries_total,
        "entries_mapped": entries_mapped,
        "entries_executable": entries_executable,
        "entries_decoded": entries_decoded,
        "missing_entries": missing_entries,
        "switch_targets_total": switch_targets_total,
        "switch_targets_mapped": switch_targets_mapped,
    }


def _main():
    args = list(getScriptArgs())
    if len(args) < 2:
        raise ValueError("usage: ghidra_script.py <apply|verify> <plan.json> [output.json]")
    mode = args[0]
    plan_path = args[1]
    out_path = args[2] if len(args) >= 3 else None

    with open(plan_path, "r") as stream:
        plan = json.load(stream)

    if mode == "apply":
        result = _apply_plan(plan)
    elif mode == "verify":
        result = _verify_plan(plan)
    else:
        raise ValueError("unknown mode %r (expected 'apply' or 'verify')" % mode)

    encoded = json.dumps(result, indent=2)
    if out_path:
        with open(out_path, "w") as out_stream:
            out_stream.write(encoded + "\n")
    print(encoded)


if __name__ == "__main__":
    _main()
