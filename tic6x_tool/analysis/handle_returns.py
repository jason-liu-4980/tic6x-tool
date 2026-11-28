# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Follow a published driver-pointer load through a selected normal return path."""

from collections import defaultdict

from tic6x_tool.analysis.callback_handles import object_slot
from tic6x_tool.analysis.candidates import BRANCH_REGISTER
from tic6x_tool.analysis.list_guards import call_return_dominates
from tic6x_tool.analysis.pointer_origins import SAVED, site
from tic6x_tool.analysis.queue_guards import constrained_flow
from tic6x_tool.analysis.register_branches import issuing_states
from tic6x_tool.analysis.registry_callbacks import covered_instructions, enabled, operands
from tic6x_tool.analysis.startup_guards import REGISTERS


def load_copies(flow, writers, load, register, depth=6):
    if not writers or not depth:
        return None
    paths = []
    for writer, states in sorted(writers.items(), key=lambda item: item[0].address if item[0] else -1):
        if writer == load and operands(load)[1] == register:
            paths.append([])
            continue
        if not writer or writer.mnemonic != "MV":
            return None
        source, dest = operands(writer)
        if dest != register:
            return None
        copies = load_copies(flow, flow.reaching(states, source), load, source, depth - 1)
        if not copies:
            return None
        for chain in copies:
            proof = [*chain, {**site(writer), "source": source, "destination": dest, "predicate": writer.predicate}]
            if proof not in paths:
                paths.append(proof)
    return paths


def return_paths(flow, selected, reached, exits, decisions, load):
    result = []
    for address, options in sorted(exits.items()):
        paths = {path for path in options if path[0] in reached and all(
            test not in flow.walker.packets[path[0].pc] or enabled(test, path[2]) is taken
            for test, taken in decisions.items())}
        if not paths:
            continue
        branch = flow.walker.insns[address]
        operand = BRANCH_REGISTER.fullmatch(branch.operands) if branch.mnemonic in {"B", "BNOP"} else None
        if not operand or not (states := issuing_states(flow, branch, paths)):
            return None
        register = operand[1].upper()
        link = flow.read(address, register, states)
        if not link or link["kind"] != "entry_link":
            return None
        terminal = tuple((state, cycles, facts, "exit", address) for state, cycles, facts, _ in paths)
        copies = load_copies(selected, selected.reaching((), "A4", terminal), load, "A4")
        if not copies:
            return None
        result.append({"branch": {**site(branch), "predicate": branch.predicate}, "target_register": register,
                       "value": link, "copies": copies})
    return result


def pointer_return_after_registration(leaves, entry, slot, registration):
    """Bind a normal return to a later load, optionally under a saved status word of zero."""
    body = leaves.bodies[entry]
    if body["software_loops"]:
        return None
    walker = leaves.walker
    insns = list(covered_instructions(body, leaves.addresses, walker.insns))
    if any(insn.mnemonic == "MVC" and operands(insn)[-1] == "AMR" for insn in insns):
        return None
    exits = defaultdict(set)
    flow = leaves.flow(body, exits, "B3")
    flow.eabi_linear = True
    for load in reversed(insns):
        if load.mnemonic != "LDW" or load.predicated or load.parallel or load.address <= registration.address:
            continue
        if not call_return_dominates(flow, registration, load):
            continue
        source, dest = operands(load)
        memory = flow.memory(load.address, source, 4)
        pointer = {"kind": "load", "site": site(load), "register": dest, **memory} if memory else None
        if not pointer or object_slot(pointer) != slot or len(flow.locations[load.address]) != 1:
            continue
        root, = flow.locations[load.address]
        if root.pc != load.address or root.redirects:
            continue
        suffix, _ = constrained_flow(flow, {}, root)
        if suffix.schedule[root]:
            continue
        registers = {register for insn in insns if suffix.locations[insn.address]
                     for register in (*REGISTERS.findall(insn.operands.upper()), insn.predicate.lstrip("!")) if register}
        if any(flow.recent_write(root, register) for register in registers):
            continue
        suffix.entry_arguments = suffix.entry_arguments | SAVED
        statuses = defaultdict(dict)
        for test in insns:
            if not test.predicated or not suffix.locations[test.address]:
                continue
            value = suffix.read(test.address, test.predicate.lstrip("!"))
            if value and value["kind"] == "argument" and value["register"] in SAVED:
                statuses[value["register"]][test] = value
        for status, conditions in [(None, {}), *sorted(statuses.items())]:
            decisions = {test: test.predicate.startswith("!") for test in conditions}
            selected, reached = constrained_flow(suffix, decisions)
            if (any(selected.locations[issue["address"]] for issue in body["issues"])
                    or any(selected.locations[edge["address"]] for edge in body["transfers"]
                           if edge["kind"] not in {"branch", "call", "return"}
                           or (edge["kind"] == "call" and edge["target"] is None))):
                continue
            flow.used_leaves.clear()
            if returns := return_paths(flow, selected, reached, exits, decisions, load):
                return {"load": pointer, "returns": returns, "status_at_load": {"register": status, "value": 0} if status else None,
                        "tests": [{"site": {**site(test), "predicate": test.predicate}, "value": conditions[test],
                                   "active": decisions[test]} for test in sorted(conditions, key=lambda op: op.address)],
                        "preserved_by_leaves": [*flow.used_leaves.values(), *selected.used_leaves.values()]}
    return None
