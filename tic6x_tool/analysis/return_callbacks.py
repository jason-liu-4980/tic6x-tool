# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Recover callbacks loaded from a direct callee's returned pointer."""

from collections import defaultdict

from tic6x_tool.analysis.candidates import BRANCH_REGISTER, WORD_MASK
from tic6x_tool.analysis.pointer_origins import site
from tic6x_tool.analysis.register_branches import issuing_states
from tic6x_tool.analysis.registry_callbacks import displacement, number, operands
from tic6x_tool.analysis.startup_pointers import startup_word


def returned_addresses(leaves, entry):
    exits = defaultdict(set)
    flow = leaves.flow(leaves.bodies[entry], exits, "B3")
    for address, paths in sorted(exits.items()):
        branch = flow.walker.insns[address]
        match = BRANCH_REGISTER.fullmatch(branch.operands) if branch.mnemonic in {"B", "BNOP"} else None
        if not match or not (states := issuing_states(flow, branch, paths)):
            continue
        register = match[1].upper()
        flow.used_leaves.clear()
        link = flow.read(address, register, states)
        if not link or link["kind"] != "entry_link":
            continue
        terminal = tuple((state, cycles, facts, "exit", address) for state, cycles, facts, _ in paths)
        value = flow.value_from_writers(flow.reaching((), "A4", terminal), "A4")
        if number(value):
            yield {"branch": {**site(branch), "predicate": branch.predicate}, "target_register": register,
                   "value": link, "result": value,
                   "preserved_by_leaves": [flow.used_leaves[key] for key in sorted(flow.used_leaves)]}


def returned_callback(flow, writers, initial, entries):
    if not initial or not writers or len(writers) != 1:
        return None
    (load, origins), = writers.items()
    offset = displacement(operands(load)[0], "A4", 4) if load and load.mnemonic == "LDW" else None
    if offset is None or not origins:
        return None
    incoming = {(kind, source) for state in origins for _, _, _, kind, source in flow.schedule[state]}
    if len(incoming) != 1 or flow.root in origins:
        return None
    (kind, source), = incoming
    caller = flow.walker.insns[source]
    if kind != "call_return" or caller.mnemonic != "CALLP" or source not in flow.leaves.calls:
        return None
    target, link, _, _ = flow.leaves.calls[source]
    if link != "B3" or target not in entries:
        return None
    contexts = []
    for returned in returned_addresses(flow.leaves, target):
        slot = (number(returned["result"]) + offset) & WORD_MASK
        word = startup_word(slot, initial)
        if word and word["word"] in entries:
            contexts.append({"return": returned, "startup": word, "target": word["word"]})
    if contexts:
        return {"caller": site(caller), "callee": target, "load": {**site(load), "predicate": load.predicate},
                "offset": offset, "contexts": contexts}
    return None
