# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Prove the zero-wait return path of a queue receiver from packet dependencies."""

from collections import defaultdict
from copy import copy

from tic6x_tool.analysis.candidates import BRANCH_REGISTER, BRANCH_TARGET
from tic6x_tool.analysis.list_guards import callp_target, calls_skipped_by_branch
from tic6x_tool.analysis.pointer_origins import STORE_WIDTHS, register_access, register_call_sites, site
from tic6x_tool.analysis.register_branches import LeafProofs, issuing_states
from tic6x_tool.analysis.registry_callbacks import LOAD_WIDTHS, covered_instructions, displacement, enabled, field_offset, number, operands
from tic6x_tool.analysis.scoped_slots import reaching_stack_store


def conditional_branch(insn):
    if insn.mnemonic in {"B", "BNOP"} and insn.predicated and (target := BRANCH_TARGET.search(insn.operands)):
        return {**site(insn), "predicate": insn.predicate, "target": int(target[1], 16)}
    return None


def single_writer(flow, address, register):
    writers = flow.reaching(flow.locations[address], register)
    if writers and len(writers) == 1:
        (writer, states), = writers.items()
        if writer is not None and not writer.predicated:
            return writer, states
    return None


def call_return_copy(flow, address, register):
    found = single_writer(flow, address, register)
    if not found:
        return None
    move, states = found
    if move.mnemonic != "MV" or operands(move) != ["A4", register] or flow.root in states:
        return None
    incoming = {(kind, source) for state in states for _, _, _, kind, source in flow.schedule[state]}
    if len(incoming) != 1:
        return None
    (kind, source), = incoming
    if kind != "call_return":
        return None
    call = flow.walker.insns[source]
    if (target := callp_target(flow.leaves, call)) is not None:
        return call, target, {**site(move), "source": "A4", "destination": register}
    return None


def call_input(flow, paths, address, register):
    terminal = tuple((state, cycles, facts, "call_input", address) for state, cycles, facts, queued in paths if not queued)
    if terminal and len(terminal) == len(paths):
        return flow.value_from_writers(flow.reaching((), register, terminal), register)
    return None


def queue_slot(value, data_page):
    if (value and value["kind"] == "load" and value["width"] == 4
            and value["base"] == {"kind": "argument", "register": "B14"}
            and (offset := field_offset(value)) is not None):
        return data_page["address"] + offset
    return None


def zero_queue_tests(flow, gates):
    counts, timeouts = [], []
    for gate, branch in gates:
        reg = gate.predicate.lstrip("!")
        value = flow.read(gate.address, reg)
        if (value and value["kind"] == "load" and value["width"] == 4
                and value["base"]["kind"] == "argument" and value["base"]["register"] == "A4"
                and (offset := field_offset(value)) is not None and offset >= 0
                and not flow.walker.insns[value["site"]["address"]].predicated):
            counts.append((gate, {"branch": branch, "value": value, "offset": offset}))
        if value and value["kind"] == "argument" and value["register"] == "A6":
            timeouts.append((gate, {"branch": branch, "value": value}))
            continue
        found = single_writer(flow, gate.address, reg)
        if not found:
            continue
        load, states = found
        if load.mnemonic != "LDW" or (offset := displacement(operands(load)[0], "B15", 4)) is None:
            continue
        if not (spill := reaching_stack_store(flow, states, offset)):
            continue
        store, origins = spill
        src = operands(store)[0]
        value = flow.read(store.address, src, origins)
        if value and value["kind"] == "argument" and value["register"] == "A6":
            timeouts.append((gate, {"branch": branch, "value": value, "source": src, "load": site(load),
                                    "store": site(store), "offset": offset}))
    return counts, timeouts


def constrained_flow(flow, decisions, start=None):
    """Keep states and timed edges reachable under selected branch predicates."""
    outgoing = defaultdict(list)
    for child, predecessors in flow.schedule.items():
        for edge in predecessors:
            parent, _, facts, _, _ = edge
            if all(gate not in flow.walker.packets[parent.pc] or enabled(gate, facts) is taken
                   for gate, taken in decisions.items()):
                outgoing[parent].append((child, edge))
    filtered = copy(flow)
    if start is not None:
        filtered.root = start
    filtered.schedule = defaultdict(set)
    filtered.locations = defaultdict(set)
    filtered.used_leaves = {}
    filtered.successors = None
    work, seen = [filtered.root], set()
    while work:
        state = work.pop()
        if state in seen:
            continue
        seen.add(state)
        for insn in flow.walker.packets[state.pc]:
            filtered.locations[insn.address].add(state)
        for child, edge in outgoing[state]:
            filtered.schedule[child].add(edge)
            work.append(child)
    return filtered, seen


def private_stack_word(flow, address):
    stack = register_access("B15")
    work, seen = list(flow.locations[address]), set()
    while work:
        state = work.pop()
        if state in seen:
            continue
        seen.add(state)
        for insn in flow.walker.packets[state.pc]:
            if not stack.search(insn.operands):
                continue
            args = operands(insn)
            if insn.mnemonic in LOAD_WIDTHS and len(args) == 2 and not stack.search(args[1]):
                continue
            if insn.mnemonic in STORE_WIDTHS and len(args) == 2 and not stack.search(args[0]):
                continue
            if (insn.mnemonic in {"ADD", "SUB", "ADDAW", "SUBAW"} and len(args) == 3
                    and args[-1] == "B15" and args.count("B15") == 2):
                try:
                    int(args[1] if args[0] == "B15" else args[0], 0)
                except ValueError:
                    return False
                continue
            return False
        work.extend(parent for parent, _, _, _, _ in flow.schedule[state])
    return bool(seen)


def reached_returns(flow, reached, exits, decisions, require_result=True):
    for address, paths in sorted(exits.items()):
        branch = flow.walker.insns[address]
        paths = {path for path in paths if path[0] in reached and all(
            gate not in flow.walker.packets[path[0].pc] or enabled(gate, path[2]) is taken
            for gate, taken in decisions.items())}
        if not paths:
            continue
        match = BRANCH_REGISTER.fullmatch(branch.operands) if branch.mnemonic in {"B", "BNOP"} else None
        if not match or not (states := issuing_states(flow, branch, paths)):
            yield None
            continue
        reg = match[1].upper()
        link = flow.read(address, reg, states)
        terminal = tuple((state, cycles, facts, "exit", address) for state, cycles, facts, _ in paths)
        value = flow.value_from_writers(flow.reaching((), "A4", terminal), "A4")
        if not link or link["kind"] != "entry_link" or require_result and value is None:
            yield None
        else:
            yield {"branch": {**site(branch), "predicate": branch.predicate}, "target_register": reg,
                   "link": link, "value": value}


def zero_wait_receiver(leaves, entry):
    body = leaves.bodies.get(entry)
    if not body or body["software_loops"]:
        return []
    exits = defaultdict(set)
    flow = leaves.flow(body, exits, "B3")
    gates = [(insn, branch) for insn in covered_instructions(body, leaves.addresses, flow.walker.insns)
             if (branch := conditional_branch(insn))]
    counts, timeouts = zero_queue_tests(flow, gates)
    results = []
    for count_gate, count in counts:
        for timeout_gate, timeout in timeouts:
            if count_gate == timeout_gate or not flow.dominates(count_gate.address, timeout_gate.address):
                continue
            decisions = {gate: gate.predicate.startswith("!") for gate in (count_gate, timeout_gate)}
            path, reached = constrained_flow(flow, decisions)
            if not all(path.locations[gate.address] for gate in decisions):
                continue
            if "load" in timeout and not private_stack_word(path, timeout["load"]["address"]):
                continue
            returned = list(reached_returns(path, reached, exits, decisions))
            if not returned or any(not row or number(row["value"]) != 0 for row in returned):
                continue
            if (any(path.locations[edge["address"]] for edge in body["transfers"]
                    if edge["kind"] not in {"branch", "call", "return"} or edge["kind"] == "call" and edge["target"] is None)
                    or any(path.locations[issue["address"]] for issue in body["issues"])):
                continue
            results.append({"entry": entry, "count": count, "timeout": timeout, "returns": returned,
                            "preserved_by_leaves": [path.used_leaves[key] for key in sorted(path.used_leaves)]})
    return results


def recover_queue_guards(walker, functions, values, report, software, writable):
    data_page = report.get("data_page")
    if not data_page or data_page["register"] != "B14":
        return []
    leaves = LeafProofs(walker, values, functions, report, software)
    sites = register_call_sites(report, functions)
    receivers = {}
    results = []
    for body in functions:
        calls = {edge["address"] for edge in body["transfers"] if edge["kind"] == "call" and edge["target"] is None} & sites.keys()
        if not calls or body["software_loops"]:
            continue
        exits = defaultdict(set)
        flow = leaves.flow(body, None, None, call_exits=exits)
        flow.entry_arguments = flow.entry_arguments | {"B14"}
        issuers = {address: states for address in calls
                   if (states := issuing_states(flow, walker.insns[address], exits[address]))}
        for gate in covered_instructions(body, leaves.addresses, walker.insns):
            if not (branch := conditional_branch(gate)) or not (
                    returned := call_return_copy(flow, gate.address, gate.predicate.lstrip("!"))):
                continue
            caller, receiver, move = returned
            queue = call_input(flow, exits[caller.address], caller.address, "A4")
            slot = queue_slot(queue, data_page)
            timeout = call_input(flow, exits[caller.address], caller.address, "A6")
            if slot is None or number(timeout) != 0 or not any(start <= slot <= end - 4 for start, end in writable):
                continue
            skipped = calls_skipped_by_branch(flow, gate, issuers, gate.predicate.startswith("!"))
            if not skipped:
                continue
            if receiver not in receivers:
                receivers[receiver] = zero_wait_receiver(leaves, receiver)
            for proof in receivers[receiver]:
                results.append({"entry": body["entry"], "data_page": data_page, "slot": slot,
                                "call": {**site(caller), "target": receiver}, "queue": queue, "timeout": timeout,
                                "move": move, "gate": branch, "skipped_calls": skipped, "receiver": proof})
    return results
