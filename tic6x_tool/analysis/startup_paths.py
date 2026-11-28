# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Replay a closed startup-valued path through delayed direct branches."""

from tic6x_tool.analysis.candidates import BRANCH_TARGET, FLOW, after, packet_stalls
from tic6x_tool.analysis.pointer_origins import register_call_sites, site
from tic6x_tool.analysis.registry_callbacks import covered_instructions, operands
from tic6x_tool.analysis.startup_guards import REGISTERS, SnapshotRegisters


def terminal_loops(walker, functions, addresses):
    sinks = {}
    for body in functions:
        edges = body["transfers"]
        if body["issues"] or not edges or any(edge["kind"] != "branch" for edge in edges):
            continue
        insns = list(covered_instructions(body, addresses, walker.insns))
        heads = {insn.address for insn in insns}
        if (not all(edge["target"] in heads for edge in edges)
                or not any(edge["target"] <= edge["address"] for edge in edges)
                or any(insn.predicated or insn.mnemonic not in {"B", "BNOP", "NOP"} for insn in insns)):
            continue
        sinks[body["entry"]] = {"entry": body["entry"], "instructions": [site(insn) for insn in insns],
                                "branches": [{**site(walker.insns[edge["address"]]), "target": edge["target"]}
                                             for edge in edges]}
    return sinks


def replay_startup_path(walker, entry, insns, sinks, initial):
    heads = {insn.address for insn in insns}
    registers = {register for insn in insns for register in REGISTERS.findall(insn.operands.upper())}
    registers.update(insn.predicate.lstrip("!") for insn in insns if insn.predicated)
    replay = SnapshotRegisters(initial, registers)
    executed, redirects = [], []
    queue = ()
    pc = entry
    for _ in range(4 * len(insns) + 1):
        if pc in sinks and not queue:
            return {"window": executed, "redirects": redirects, "reads": replay.reads,
                    "comparisons": replay.comparisons, "sink": sinks[pc]}
        if pc not in heads:
            return None
        packet = walker.packets[pc]
        if any(insn.address not in heads for insn in packet):
            return None
        executed.extend({**site(insn), "predicate": insn.predicate} for insn in packet)
        taken = None
        for insn in packet:
            active = replay.condition(insn.predicate)
            if (insn.mnemonic in FLOW - {"B", "BNOP"}
                    or (insn.mnemonic in {"NOP", "ADDKPC"} and insn.predicated)
                    or (active is not False and insn.mnemonic == "MVC" and operands(insn)[-1] == "AMR")):
                return None
            if insn.mnemonic in {"B", "BNOP"} and active is not False:
                target = BRANCH_TARGET.search(insn.operands)
                if active is None or taken or not target:
                    return None
                taken = int(target[1], 16), 6
                redirects.append({**site(insn), "predicate": insn.predicate, "target": taken[0]})
                continue
            if not replay.issue(insn, active):
                return None
        if taken:
            queue += (taken,)
        cycles = 1 + packet_stalls(packet, walker.protected)
        if queue:
            cycles = min(cycles, queue[0][1])
        replay.advance(cycles)
        pc = after(packet[-1], walker.headers)
        queue = tuple((target, left - cycles) for target, left in queue)
        if queue and not queue[0][1]:
            pc = queue[0][0]
            queue = queue[1:]
    return None


def recover_startup_paths(walker, functions, report, initial):
    if not initial:
        return []
    addresses = sorted(walker.insns)
    sinks = terminal_loops(walker, functions, addresses)
    if not sinks:
        return []
    calls = register_call_sites(report, functions)
    results = []
    for body in functions:
        if not any(edge["target"] in sinks for edge in body["transfers"]):
            continue
        unresolved = {edge["address"] for edge in body["transfers"] if edge["kind"] == "call"
                      and edge["target"] is None} & calls.keys()
        if not unresolved or any(issue["kind"] != "unresolved_call_target" for issue in body["issues"]):
            continue
        insns = list(covered_instructions(body, addresses, walker.insns))
        proof = replay_startup_path(walker, body["entry"], insns, sinks, initial)
        if proof and proof["reads"]:
            results.append({"entry": body["entry"], "skipped_calls": sorted(unresolved), **proof})
    return results
