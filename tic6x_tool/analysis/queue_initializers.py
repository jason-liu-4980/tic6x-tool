# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Bind a published queue pointer to the code that clears its message count."""

from collections import defaultdict

from tic6x_tool.analysis.candidates import WORD_MASK
from tic6x_tool.analysis.list_guards import call_return_dominates, callp_target, store_after_call
from tic6x_tool.analysis.pointer_origins import ARGUMENTS, STORE_WIDTHS, site
from tic6x_tool.analysis.queue_guards import (call_input, call_return_copy, conditional_branch, constrained_flow, private_stack_word,
                          queue_slot, reached_returns)
from tic6x_tool.analysis.register_branches import LeafProofs
from tic6x_tool.analysis.registry_callbacks import covered_instructions, displacement, enabled, number, operands, operation_word
from tic6x_tool.analysis.rom_dispatch import MEMORY
from tic6x_tool.analysis.startup_pointers import startup_word


def bound_word(value, bindings):
    if isinstance(value, int):
        return value
    if not value:
        return None
    if value["kind"] == "argument":
        return bindings.get(value["register"])
    if "operation" in value:
        operation = value["operation"]
        words = [bound_word(source, bindings) for source in operation["values"]]
        if None not in words:
            return operation_word(operation["mnemonic"], words, operation.get("result_shift", 0))
    return number(value)


def bound_offset(memory, bindings):
    if "displacement" in memory:
        return memory["displacement"]
    index = bound_word(memory["index"], bindings)
    return index * memory["scale"] if index is not None else None


def argument_tests(flow, insns, bindings, data_page, initial):
    decisions, tests = {}, []
    for insn in insns:
        if not (branch := conditional_branch(insn)):
            continue
        value = flow.read(insn.address, insn.predicate.lstrip("!"))
        word = bound_word(value, bindings)
        snapshot = None
        if word is None and (slot := queue_slot(value, data_page)) is not None:
            snapshot = startup_word(slot, initial)
            word = snapshot["word"] if snapshot else None
        if word is not None:
            taken = bool(word) != insn.predicate.startswith("!")
            decisions[insn] = taken
            tests.append({"branch": branch, "value": value, "word": word, "taken": taken,
                          **({"startup": snapshot} if snapshot else {})})
    return decisions, tests


def normal_paths(leaves, entry, bindings, data_page, initial):
    body = leaves.bodies.get(entry)
    if not body or body["software_loops"]:
        return None
    insns = list(covered_instructions(body, leaves.addresses, leaves.walker.insns))
    if any(insn.mnemonic == "MVC" and operands(insn)[-1] == "AMR" for insn in insns):
        return None
    exits, calls = defaultdict(set), defaultdict(set)
    flow = leaves.flow(body, exits, "B3", calls)
    flow.eabi_linear = True
    flow.entry_arguments = flow.entry_arguments | {"B14"}
    decisions, tests = argument_tests(flow, insns, bindings, data_page, initial)
    path, reached = constrained_flow(flow, decisions)
    if (any(path.locations[issue["address"]] for issue in body["issues"])
            or any(path.locations[edge["address"]] for edge in body["transfers"]
                   if edge["kind"] not in {"branch", "call", "return"} or edge["kind"] == "call" and edge["target"] is None)):
        return None
    returns = list(reached_returns(path, reached, exits, decisions, require_result=False))
    if not returns or not all(returns):
        return None
    terminal = {state.pc for paths in exits.values() for state, _, facts, _ in paths if state in reached
                and all(gate not in flow.walker.packets[state.pc] or enabled(gate, facts) is taken
                        for gate, taken in decisions.items())}
    return path, reached, calls, returns, tests, terminal


def effect_context(leaves, flow, paths, call, bindings):
    target = callp_target(leaves, call)
    if target is None or not paths:
        return None
    inputs = {}
    for register in sorted(ARGUMENTS):
        value = call_input(flow, paths, call.address, register)
        if (word := bound_word(value, bindings)) is not None:
            inputs[register] = {"word": word, "value": value}
    return {"call": {**site(call), "target": target}, "inputs": inputs}


def write_effect(flow, insn, bindings):
    source, dest = operands(insn)
    width = STORE_WIDTHS[insn.mnemonic]
    address = MEMORY.fullmatch(dest)
    if address and address[2] == "B15":
        return {"store": site(insn), "stack": dest, "width": width} if private_stack_word(flow, insn.address) else None
    memory = flow.memory(insn.address, dest, width, flow.active_states(insn))
    if memory is None or (offset := bound_offset(memory, bindings)) is None:
        return None
    base = bound_word(memory["base"], bindings)
    if base is None:
        return None
    return {"store": site(insn), "source": source, "memory": memory, "address": (base + offset) & WORD_MASK,
            "width": width}


def downstream_packets(flow, reached, start, call_start):
    outgoing = defaultdict(set)
    entries = set()
    for child, edges in flow.schedule.items():
        for parent, _, _, kind, source in edges:
            outgoing[parent].add(child)
            if call_start and kind == "call_return" and source == start:
                entries.add(child)
    work = list(entries if call_start else reached if start is None else flow.locations[start])
    seen = set()
    while work:
        state = work.pop()
        if state not in seen:
            seen.add(state)
            work.extend(outgoing[state])
    return {insn for state in seen for insn in flow.walker.packets[state.pc]}


class QueueWordEffects:
    def __init__(self, leaves, data_page, initial, address, obj):
        self.leaves = leaves
        self.data_page = data_page
        self.initial = initial
        self.address = address
        self.obj = obj
        self.cache = {}

    def trace(self, entry, bindings, clear, chain=()):
        if entry in chain or len(chain) >= 5:
            return None
        bindings = {**bindings, "B14": self.data_page["address"]}
        key = entry, tuple(sorted(bindings.items())), clear
        if key not in self.cache:
            self.cache[key] = self.analyze(entry, bindings, clear, (*chain, entry))
        return self.cache[key]

    def analyze(self, entry, bindings, clear, chain):
        setup = normal_paths(self.leaves, entry, bindings, self.data_page, self.initial)
        if not setup:
            return None
        flow, reached, calls, returns, tests, terminal = setup
        normal_exits = [flow.walker.insns[pc] for pc in terminal]
        insns = sorted(downstream_packets(flow, reached, None, False), key=lambda insn: insn.address)
        normal_calls = {}
        for address, paths in calls.items():
            if paths := {path for path in paths if path[0] in reached}:
                normal_calls[address] = paths
        starts = [(None, None)] if not clear else []
        if clear:
            for insn in insns:
                if insn.mnemonic == "STW" and not insn.predicated and all(
                        flow.dominates(insn.address, exit.address) for exit in normal_exits):
                    effect = write_effect(flow, insn, bindings)
                    if effect and effect.get("address") == self.address:
                        value = flow.read(insn.address, effect["source"])
                        if bound_word(value, bindings) == 0:
                            starts.append((insn.address, {"write": {**effect, "value": value}}))
                if insn.address in normal_calls and all(call_return_dominates(flow, insn, exit) for exit in normal_exits):
                    if context := effect_context(self.leaves, flow, normal_calls[insn.address], insn, bindings):
                        next_bindings = {reg: arg["word"] for reg, arg in context["inputs"].items()}
                        if self.obj in next_bindings.values() and (effect := self.trace(
                                context["call"]["target"], next_bindings, True, chain)):
                            starts.append((insn.address, {"call": context, "effect": effect}))
        for start, effect in starts:
            after = downstream_packets(flow, reached, start, effect and "call" in effect)
            evidence = self.preserved(flow, after, start, normal_calls, bindings, chain)
            if evidence is not None:
                return {"entry": entry, "tests": tests, "returns": returns, "clear": effect,
                        "preserved_by_leaves": [flow.used_leaves[key] for key in sorted(flow.used_leaves)], **evidence}
        return None

    def preserved(self, flow, insns, start, calls, bindings, chain):
        writes, preserving_calls = [], []
        for insn in sorted(insns, key=lambda op: op.address):
            if insn.address == start:
                continue
            if insn.mnemonic in STORE_WIDTHS:
                if not flow.active_states(insn):
                    continue
                effect = write_effect(flow, insn, bindings)
                if not effect:
                    return None
                address, width = effect.get("address"), effect["width"]
                if address is not None and (address + width > 1 << 32
                        or address < self.address + 4 and self.address < address + width):
                    return None
                writes.append(effect)
            if insn.address in calls:
                context = effect_context(self.leaves, flow, calls[insn.address], insn, bindings)
                if not context:
                    return None
                next_bindings = {reg: arg["word"] for reg, arg in context["inputs"].items()}
                effect = self.trace(context["call"]["target"], next_bindings, False, chain)
                if not effect:
                    return None
                preserving_calls.append({"call": context, "effect": effect})
        return {"writes": writes, "calls": preserving_calls}


def attach_queue_initializations(walker, functions, values, report, software, writable, initial, guards):
    if not guards:
        return
    leaves = LeafProofs(walker, values, functions, report, software)
    data_page = report["data_page"]
    by_slot = defaultdict(list)
    for guard in guards:
        by_slot[guard["slot"] - data_page["address"]].append(guard)
    for body in functions:
        if body["software_loops"]:
            continue
        for store in covered_instructions(body, leaves.addresses, walker.insns):
            if store.mnemonic != "STW" or store.predicated:
                continue
            source, dest = operands(store)
            offset = displacement(dest, "B14", 4)
            if offset not in by_slot:
                continue
            calls = defaultdict(set)
            flow = leaves.flow(body, None, None, call_exits=calls)
            flow.entry_arguments = flow.entry_arguments | {"B14"}
            memory = flow.memory(store.address, dest, 4)
            if not memory or memory["base"] != {"kind": "argument", "register": "B14"}:
                continue
            if not (result := call_return_copy(flow, store.address, source)):
                continue
            call, creator, move = result
            bindings = {"B14": data_page["address"]}
            context = effect_context(leaves, flow, calls[call.address], call, bindings)
            if (not context or not call_return_dominates(flow, call, store)
                    or not store_after_call(flow, call, store, lambda insn: insn.mnemonic not in STORE_WIDTHS
                                           and insn.mnemonic != "CALLP")):
                continue
            known = {reg: arg["word"] for reg, arg in context["inputs"].items()} | bindings
            setup = normal_paths(leaves, creator, known, data_page, initial)
            if not setup:
                continue
            _, _, _, returns, _, _ = setup
            returned = {bound_word(row["value"], known) for row in returns}
            if (len(returned) != 1 or not (obj := next(iter(returned)))
                    or not all(row["value"] and row["value"]["kind"] == "argument"
                               and row["value"]["register"] in context["inputs"] for row in returns)):
                continue
            for guard in by_slot[offset]:
                field = obj + guard["receiver"]["count"]["offset"]
                if not any(start <= field <= end - 4 for start, end in writable) or abs(guard["slot"] - field) < 4:
                    continue
                if effect := QueueWordEffects(leaves, data_page, initial, field, obj).trace(creator, known, True):
                    guard.setdefault("initializations", []).append({"entry": body["entry"], "object": obj,
                        "field": field, "creator": context, "move": move, "publication": {"store": site(store),
                        "memory": memory, "source": source}, "effect": effect})
