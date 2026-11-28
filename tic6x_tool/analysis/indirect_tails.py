# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Prove indirect tails that restore the caller's link and stack in the delay window."""

import re
from collections import defaultdict

from tic6x_tool.analysis.candidates import BRANCH_REGISTER, STACK_LINK_RESTORE, protected_load
from tic6x_tool.analysis.callback_tables import argument_field
from tic6x_tool.analysis.pointer_origins import site
from tic6x_tool.analysis.registry_callbacks import RegisterFlow, covered_instructions, delay, enabled, register_writer

LINK_SAVE = re.compile(r"B3\s*,\s*\*B15--\[(0x[0-9a-f]+|\d+)\]", re.IGNORECASE)


def link_save(packet):
    for insn in packet:
        match = LINK_SAVE.fullmatch(insn.operands) if insn.mnemonic == "STW" and not insn.predicated else None
        if match and (displacement := int(match[1], 0) * 4):
            return insn, displacement
    return None


def tail_window(flow, branch, terminals, save, displacement):
    """Walk predecessors from the mature redirect, including its last issued packet."""
    if not terminals or any(queued for _, _, _, queued in terminals) or flow.schedule[flow.root]:
        return None
    work = [(state, elapsed, facts, 0, None, False) for state, elapsed, facts, _ in terminals]
    seen = set()
    roots = set()
    issuers = set()
    while work:
        state, elapsed, facts, age, restore, saved = work.pop()
        key = state, elapsed, facts, age, restore, saved
        if key in seen:
            continue
        seen.add(key)
        age = min(7, age + elapsed)
        packet = flow.walker.packets[state.pc]
        if branch in packet and enabled(branch, facts) is True:
            if age != 6 or state.redirects:
                return None
            issuers.add(state)
        for insn in packet:
            active = enabled(insn, facts)
            if active is False:
                continue
            if insn == save:
                if saved or not restore or age <= 6:
                    return None
                saved = True
                continue
            if insn.mnemonic.startswith("ST"):
                return None
            if not any(register_writer(insn, reg) for reg in ("B3", "B15")):
                continue
            match = STACK_LINK_RESTORE.fullmatch(insn.operands) if insn.mnemonic == "LDW" else None
            if (not match or not active or restore or not delay(insn) <= age <= 6
                    or int(match[1], 0) * 4 != displacement or protected_load(insn, flow.walker.protected)):
                return None
            restore = insn, age
        if state == flow.root:
            if not saved:
                return None
            roots.add(restore)
        for parent, cycles, selected, kind, _ in flow.schedule[state]:
            if kind == "call_return":
                return None
            work.append((parent, cycles, selected, age, restore, saved))
    if len(roots) != 1 or not issuers:
        return None
    (restore, cycles), = roots
    return {"restore": {**site(restore), "predicate": restore.predicate, "cycles_to_target": cycles}}, issuers


def recover_indirect_tails(walker, functions, values):
    addresses = sorted(walker.insns)
    results = []
    for body in functions:
        entries = [edge["address"] for edge in body["transfers"] if edge["kind"] == "indirect"]
        if not entries:
            continue
        instructions = list(covered_instructions(body, addresses, walker.insns))
        saves = [found for insn in instructions if (found := link_save((insn,)))]
        if len(saves) != 1:
            continue
        (save, displacement), = saves
        observe = {insn.predicate.lstrip("!") for insn in instructions if insn.predicated}
        exits = defaultdict(set)
        flow = RegisterFlow(walker, body["entry"], values, observe, exits)
        for address in entries:
            branch = walker.insns[address]
            reg = BRANCH_REGISTER.fullmatch(branch.operands) if branch.mnemonic in {"B", "BNOP"} else None
            if not reg or not (trace := tail_window(flow, branch, exits[address], save, displacement)):
                continue
            evidence, issuers = trace
            register = reg[1].upper()
            load = flow.read(address, register, issuers)
            result = {"entry": body["entry"], "branch": {**site(branch), "predicate": branch.predicate},
                      "target_register": register, "save": site(save), "frame_bytes": displacement, **evidence}
            if load and load["kind"] == "load":
                result["target_load"] = load
                if field := argument_field(load):
                    result["target_field"] = field
            results.append(result)
    return results
