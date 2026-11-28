# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Backend-independent recovery plan built from candidates and function-body reports."""
from __future__ import annotations

from collections import defaultdict
from typing import Any, Dict, List, Optional


def build_recovery_plan(
    candidates: Dict[str, Any],
    bodies: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Normalize static analysis JSON reports into an import/verification plan for IDA and Ghidra."""
    sha = candidates["input_sha256"]
    if bodies is not None and bodies.get("input_sha256") != sha:
        raise ValueError("candidates and bodies reports refer to different ELF SHA-256 digests")

    functions_by_addr: Dict[int, Dict[str, Any]] = {}
    labels: Dict[int, str] = {}
    comments: Dict[int, List[str]] = defaultdict(list)
    calls: List[Dict[str, Any]] = []
    switches: List[Dict[str, Any]] = []
    loops: List[Dict[str, Any]] = []

    def _add_func(addr: int, source: str) -> Dict[str, Any]:
        entry = functions_by_addr.setdefault(addr, {"address": addr, "sources": [], "ranges": []})
        if source not in entry["sources"]:
            entry["sources"].append(source)
        return entry

    # 1. Direct and statically resolved call targets
    for row in candidates.get("candidates", ()):
        target = int(row["address"])
        _add_func(target, "call_target")
        for site in row.get("call_sites", ()):
            if site.get("target_register"):
                kind = "resolved_register"
            else:
                kind = "direct"
            calls.append({
                "from": int(site["address"]),
                "to": target,
                "kind": kind,
                "return_address": site.get("return_address"),
            })
            if kind != "direct":
                comments[int(site["address"])].append(f"resolved call -> 0x{target:08x}")

    # 2. Entry evidence (ELF entry, trampolines, interrupt vectors, cinit handlers, tail wrappers)
    for ev in candidates.get("entry_evidence", ()):
        kind = ev.get("kind", "")
        addr = int(ev["address"])
        if kind == "elf_entry":
            _add_func(addr, "elf_entry")
            labels.setdefault(addr, "c6x_elf_entry")
        elif kind == "interrupt_vector":
            _add_func(addr, "interrupt_vector")
            labels.setdefault(addr, f"c6x_isr_{addr:08x}")
        elif kind == "cinit_handler":
            _add_func(addr, "cinit_handler")
            labels.setdefault(addr, f"c6x_cinit_handler_{addr:08x}")
        elif kind == "register_jump":
            _add_func(addr, "trampoline_target")
            seq = ev.get("sequence", ())
            if seq:
                stub = int(seq[0]["address"])
                _add_func(stub, "linker_trampoline")
                labels.setdefault(stub, f"c6x_tramp_{addr:08x}")
                comments[stub].append(f"trampoline -> 0x{addr:08x}")
        elif kind in ("tail_wrapper", "stack_tail_transfer"):
            _add_func(addr, kind)
        elif kind in ("address_reference", "scheduled_address_reference"):
            _add_func(addr, kind)

    # 3. Switch tables and dispatches
    sw = candidates.get("switch") or {}
    if sw.get("address") is not None:
        sw_base = int(sw["address"])
        labels.setdefault(sw_base, f"c6x_switch_section_{sw_base:08x}")
    for disp in sw.get("dispatches", ()):
        jump_addr = int(disp["jump"]["address"])
        table_addr = int(disp["table"])
        targets = [int(t) for t in disp.get("targets", ())]
        default_addr = int(disp["default"]) if disp.get("default") is not None else None
        labels.setdefault(table_addr, f"c6x_switch_{jump_addr:08x}")
        switches.append({
            "jump": jump_addr,
            "table": table_addr,
            "default": default_addr,
            "targets": sorted(set(targets)),
            "case_count": len(targets),
        })
        comments[jump_addr].append(
            f"switch table 0x{table_addr:08x} ({len(targets)} cases)"
            + (f", default 0x{default_addr:08x}" if default_addr is not None else "")
        )

    # 4. Data page (B14) and ROM .cinit pointer metadata
    dp = candidates.get("data_page")
    if dp and dp.get("address") is not None:
        dp_addr = int(dp["address"])
        labels.setdefault(dp_addr, "__TI_STATIC_BASE")
        seq = dp.get("sequence", ())
        if seq:
            comments[int(seq[0]["address"])].append(f"B14 = 0x{dp_addr:08x} (__TI_STATIC_BASE)")

    rom = candidates.get("rom_init") or {}
    for ptr in rom.get("address_references", ()):
        addr = int(ptr["address"])
        _add_func(addr, "rom_pointer")
        slot = ptr.get("slot")
        if slot is not None:
            comments[addr].append(f"referenced from .cinit slot 0x{int(slot):08x}")

    # 5. Function bodies, SPLOOP schedules, constant/context calls, and ROM dispatches
    if bodies is not None:
        for fn in bodies.get("functions", ()):
            entry = int(fn["entry"])
            rec = _add_func(entry, "body_entry")
            for src in fn.get("sources", ()):
                if src not in rec["sources"]:
                    rec["sources"].append(src)
            rec["ranges"] = [[int(lo), int(hi)] for lo, hi in fn.get("ranges", ())]

            for edge in fn.get("transfers", ()):
                target = edge.get("target")
                if target is None:
                    continue
                ekind = edge.get("kind", "")
                esrc = edge.get("source", "")
                if ekind == "context_call" or (ekind == "call" and esrc in ("register_constant", "rom_trace")):
                    t_addr = int(target)
                    s_addr = int(edge["address"])
                    _add_func(t_addr, esrc or ekind)
                    calls.append({
                        "from": s_addr,
                        "to": t_addr,
                        "kind": esrc or ekind,
                        "return_address": edge.get("return_address"),
                    })
                    comments[s_addr].append(f"resolved call ({esrc or ekind}) -> 0x{t_addr:08x}")

        for site in bodies.get("constant_calls", ()):
            if site.get("target") is not None:
                s_addr = int(site["address"])
                t_addr = int(site["target"])
                _add_func(t_addr, "register_constant")
                calls.append({
                    "from": s_addr,
                    "to": t_addr,
                    "kind": "register_constant",
                    "return_address": site.get("return_address"),
                })
                comments[s_addr].append(f"resolved call (register_constant) -> 0x{t_addr:08x}")

        sw_loops = bodies.get("software_loops") or {}
        loop_rows = sw_loops.get("loops", ()) if isinstance(sw_loops, dict) else sw_loops
        for lp in loop_rows:
            start_info = lp["start"]
            start = int(start_info["address"])
            ii = start_info.get("ii")
            kernel = lp.get("kernel")
            k_addr = int(kernel["address"]) if kernel and kernel.get("address") is not None else None
            reload_info = lp.get("reload")
            reload_addr = int(reload_info["address"]) if reload_info and reload_info.get("address") is not None else None
            count_info = lp.get("count")
            iterations = count_info.get("iterations") if isinstance(count_info, dict) else None
            loop_entry = {
                "start": start,
                "mnemonic": start_info.get("mnemonic", "SPLOOP"),
                "ii": ii,
                "termination": lp.get("termination"),
                "kernel": k_addr,
                "kernel_mnemonic": kernel.get("mnemonic") if kernel else None,
                "fetch_delay": kernel.get("fetch_delay") if kernel else None,
                "load_cycles": lp.get("load_cycles"),
                "nominal_drain_cycles": lp.get("nominal_drain_cycles"),
                "reload": reload_addr,
                "iterations": iterations,
            }
            loops.append(loop_entry)
            desc = f"{loop_entry['mnemonic']} II={ii}"
            if iterations is not None:
                desc += f" ({iterations} iters)"
            if k_addr is not None:
                desc += f" -> {loop_entry['kernel_mnemonic']} @ 0x{k_addr:08x}"
            if reload_addr is not None and reload_addr != k_addr:
                desc += f" (reload @ 0x{reload_addr:08x})"
            comments[start].append(desc)

        for rd in bodies.get("rom_dispatches", ()):
            if rd.get("status") != "proved":
                continue
            for inv in rd.get("invocations", ()):
                if inv.get("target") is not None and inv.get("site") is not None:
                    src_addr = int(inv["site"])
                    dst_addr = int(inv["target"])
                    _add_func(dst_addr, "rom_trace")
                    calls.append({
                        "from": src_addr,
                        "to": dst_addr,
                        "kind": "rom_trace",
                        "return_address": None,
                    })
                    comments[src_addr].append(f".cinit handler dispatch -> 0x{dst_addr:08x}")

    # Deduplicate calls and merge comments deterministically
    seen_calls = set()
    uniq_calls = []
    for c in calls:
        key = (c["from"], c["to"], c["kind"])
        if key not in seen_calls:
            seen_calls.add(key)
            uniq_calls.append(c)

    merged_comments = {
        f"0x{addr:08x}": "; ".join(dict.fromkeys(items))
        for addr, items in sorted(comments.items())
    }

    return {
        "schema": "tic6x-tool/recovery-plan/v1",
        "input_sha256": sha,
        "data_page": int(dp["address"]) if dp and dp.get("address") is not None else None,
        "functions": [functions_by_addr[a] for a in sorted(functions_by_addr)],
        "labels": [{"address": a, "name": name} for a, name in sorted(labels.items())],
        "switches": switches,
        "calls": sorted(uniq_calls, key=lambda c: (c["from"], c["to"], c["kind"])),
        "loops": sorted(loops, key=lambda lp: lp["start"]),
        "comments": merged_comments,
    }
