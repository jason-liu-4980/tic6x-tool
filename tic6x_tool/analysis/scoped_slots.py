# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Recover call targets and fixed writable slots from completed call paths."""

from collections import defaultdict
from functools import lru_cache
from typing import NamedTuple

from tic6x_tool.analysis.callback_tables import slot_expression
from tic6x_tool.analysis.candidates import REGISTER_IMMEDIATE, word_at
from tic6x_tool.analysis.cursor_callbacks import cursor_callback
from tic6x_tool.analysis.indexed_guards import indexed_null_guard
from tic6x_tool.analysis.pointer_origins import CallbackFlow, STORE_WIDTHS, register_access, register_call_sites, site
from tic6x_tool.analysis.register_branches import LeafProofs, issuing_states
from tic6x_tool.analysis.registry_callbacks import covered_instructions, displacement, enabled, number, operands, register_writer
from tic6x_tool.analysis.return_callbacks import returned_callback
from tic6x_tool.analysis.startup_guards import startup_guard
from tic6x_tool.analysis.startup_pointers import startup_call_context, startup_word


class RegisterCallEvidence(NamedTuple):
    slot_loads: list
    constants: list
    guards: list
    startup_calls: list
    stack_callbacks: list
    returned_callbacks: list
    cursor_callbacks: list
    indexed_guards: list
    unreachable: list
    loaded_slots: list


def fixed_slot(load):
    if not load or load["kind"] != "load" or load["width"] != 4:
        return None
    terms = slot_expression(load)
    return terms[0] if terms is not None and terms[1] is None else None


def constant_path_cuts(flow, issuers, conflict):
    """Find constant predicate contradictions on every path to a call."""
    work = list(issuers)
    seen = set()
    cuts = {}
    while work:
        state = work.pop()
        if state == flow.root:
            return []
        if state in seen:
            continue
        seen.add(state)
        for parent, _, facts, _, _ in flow.schedule[state]:
            for register, assumed in facts:
                if value := conflict(parent, register, assumed):
                    cuts[parent.pc, register, assumed] = value
                    break
            else:
                work.append(parent)
    return [{"packet": site(flow.walker.insns[pc]), "register": register, "assumed": assumed, "value": value}
            for (pc, register, assumed), value in sorted(cuts.items())]


def reaching_stack_store(flow, starts, offset):
    stores = defaultdict(set)
    work = [(state, 0) for state in starts]
    seen = set()
    stack = register_access("B15")
    while work:
        state, age = work.pop()
        if (state, age) in seen:
            continue
        seen.add((state, age))
        if state == flow.root:
            return None
        for parent, elapsed, facts, kind, source in flow.schedule[state]:
            caller = flow.walker.insns[source]
            if kind == "call_return" and caller.mnemonic == "CALLP" and operands(caller)[1] != "B3":
                return None
            distance = min(5, age + elapsed)
            overlaps = []
            for insn in flow.walker.packets[parent.pc]:
                active = enabled(insn, facts)
                if active is False:
                    continue
                if register_writer(insn, "B15"):
                    return None
                if (width := STORE_WIDTHS.get(insn.mnemonic)) and stack.search(dest := operands(insn)[1]):
                    address = displacement(dest, "B15", width)
                    if address is None:
                        return None
                    if address < offset + 4 and offset < address + width:
                        overlaps.append((insn, active, address, width))
            if not overlaps:
                work.append((parent, distance))
                continue
            store, active, address, width = overlaps[0]
            if (len(overlaps) != 1 or active is not True or (address, width) != (offset, 4)
                    or store.mnemonic != "STW" or distance < 5 or store.address in flow.leaves.buffered):
                return None
            stores[store].add(parent)
    if len(stores) == 1:
        return next(iter(stores.items()))
    return None


def stack_callback(flow, callbacks, entry, writers):
    if not writers or not callbacks.incoming.get(entry):
        return None
    loads = sorted(writers, key=lambda insn: insn.address if insn else -1)
    if any(load is None or load.mnemonic != "LDW" for load in loads):
        return None
    offsets = {displacement(operands(load)[0], "B15", 4) for load in loads}
    if None in offsets or len(offsets) != 1:
        return None
    offset, = offsets
    origins = set().union(*writers.values())
    if any(insn.mnemonic in STORE_WIDTHS or register_writer(insn, "B15")
           for state in origins for insn in flow.walker.packets[state.pc]):
        return None
    frames = flow.reaching(origins, "B15")
    if not frames or len(frames) != 1:
        return None
    frame, = frames
    adjust = REGISTER_IMMEDIATE.fullmatch(frame.operands) if frame and frame.mnemonic == "ADDK" else None
    if (not adjust or frame.predicated or adjust[2].upper() != "B15"
            or not 0 < offset <= -int(adjust[1], 0) - 4 or offset % 4):
        return None
    stored = reaching_stack_store(flow, origins, offset)
    if not stored:
        return None
    store, states = stored
    source = operands(store)[0]
    copies = flow.reaching(states, source)
    if not copies or len(copies) != 1:
        return None
    copy, = copies
    binding = callbacks.argument_copy(entry, copy, source) if copy else None
    if not binding:
        return None
    recipe = {"entry": entry, "register": source, **binding}
    contexts = [{"caller": steps[-1]["caller"], "target": target, "steps": steps}
                for target, steps in callbacks.resolve_recipe(recipe)]
    if contexts:
        return {"offset": offset, "frame": {**site(frame), "size_bytes": -int(adjust[1], 0)},
                "store": {**site(store), "source_register": source, "predicate": store.predicate},
                "loads": [{**site(load), "predicate": load.predicate} for load in loads], "contexts": contexts}
    return None


def trace_register_calls(walker, functions, values, report, software, writable, initial=(), loaded=()):
    unresolved = register_call_sites(report, functions)
    entries = {body["entry"] for body in functions}
    leaves = LeafProofs(walker, values, functions, report, software)
    callbacks = CallbackFlow(walker, functions, values, report)
    slots, constants, guards = [], defaultdict(list), []
    startup_calls, stack_calls, return_calls, cursor_calls = [], [], [], []
    indexed_guards = []
    unreachable = []
    loaded_slots = []
    owners = defaultdict(set)
    for body in functions:
        calls = {edge["address"] for edge in body["transfers"] if edge["kind"] == "call"
                 and edge["target"] is None} & unresolved.keys()
        if not calls:
            continue
        terminals = defaultdict(set)
        flow = leaves.flow(body, None, None, call_exits=terminals)

        @lru_cache(maxsize=None)
        def conflict(state, register, assumed):
            previous, flow.used_leaves = flow.used_leaves, {}
            try:
                value = flow.read(state.pc, register, {state})
                word = number(value)
                return value if not flow.used_leaves and word is not None and bool(word) != assumed else None
            finally:
                flow.used_leaves = previous

        for address in sorted(calls):
            owners[address].add(body["entry"])
            branch = walker.insns[address]
            if not (issuers := issuing_states(flow, branch, terminals[address])):
                continue
            guard = startup_guard(flow, branch, issuers, report.get("data_page"), initial)
            if guard:
                guards.append({"address": address, "entry": body["entry"], **guard})
            flow.used_leaves.clear()
            register = unresolved[address]["target_register"]
            writers = flow.reaching(issuers, register)
            alternatives = flow.writer_values(writers, register)
            value = flow.merge_values(alternatives, register)
            proof = {"address": address, "entry": body["entry"]}
            if flow.used_leaves:
                proof["preserved_by_leaves"] = [flow.used_leaves[key] for key in sorted(flow.used_leaves)]
            if (target := number(value)) in entries:
                constants[address].append({**proof, "value": value, "target": target})
                continue
            # Check a non-code constant or a dispatch through an absent table.
            if target is not None or (value and value["kind"] == "load" and "index_register" in value
                                      and number(value["base"]) == 0):
                if cuts := constant_path_cuts(flow, issuers, conflict):
                    unreachable.append({"address": address, "entry": body["entry"], "cuts": cuts})
                    continue
            if startup := startup_call_context(flow, value, initial, entries):
                row = {**proof, "branch": {**site(branch), "predicate": branch.predicate}, "value": value, **startup}
                if flow.used_leaves:
                    row["preserved_by_leaves"] = [flow.used_leaves[key] for key in sorted(flow.used_leaves)]
                startup_calls.append(row)
            if value is None and (spilled := stack_callback(flow, callbacks, body["entry"], writers)):
                stack_calls.append({**proof, **spilled})
            if value is None and (returned := returned_callback(flow, writers, initial, entries)):
                return_calls.append({**proof, **returned})
            if value is None and (cursor := cursor_callback(flow, callbacks, writers, report, writable, terminals[address])):
                cursor_calls.append({**proof, **cursor})
            if value is None and (indexed := indexed_null_guard(flow, branch, issuers, writers)):
                indexed_guards.append({**proof, **indexed})
            if not alternatives:
                continue
            slot = fixed_slot(alternatives[0])
            if slot is None or any(fixed_slot(load) != slot for load in alternatives[1:]):
                continue
            if slot % 4 == 0 and (word := word_at(loaded, slot)) is not None:
                loaded_slots.append({**proof, "slot": slot, "word": word, "loads": alternatives,
                                     "target": word if word in entries else None})
            if slot % 4 or not any(start <= slot and slot + 4 <= end for start, end in writable):
                continue
            proof["load"] = alternatives[0]
            if len(alternatives) > 1:
                proof["alternate_loads"] = alternatives[1:]
            if "target_load" not in unresolved[address]:
                slots.append({**proof, "slot": slot})
            if not guard and branch.predicate == register:
                word = startup_word(slot, initial)
                if word and word["word"] == 0:
                    guards.append({**proof, "kind": "null_target_guard", "branch": {**site(branch), "predicate": branch.predicate},
                                   "startup": word})
    resolved = [row for address, proofs in constants.items()
                if {row["entry"] for row in proofs} == owners[address] and len({row["target"] for row in proofs}) == 1
                for row in proofs]
    return RegisterCallEvidence(slots, resolved, guards, startup_calls, stack_calls, return_calls, cursor_calls,
                                indexed_guards, unreachable, loaded_slots)


def trace_slot_stores(walker, functions, values, report, software, slots):
    by_address = {row["slot"]: row for row in slots}
    literal_sites = {address for address, definition in values.definitions.items() if definition["address"] in by_address}
    if not literal_sites:
        return
    existing = {(row["slot"], write["address"]) for row in slots for write in row["writes"]}
    leaves = LeafProofs(walker, values, functions, report, software)
    for body in functions:
        if not any(start <= address < end for start, end in body["ranges"] for address in literal_sites):
            continue
        flow = leaves.flow(body, None, None)
        for insn in covered_instructions(body, leaves.addresses, walker.insns):
            if insn.mnemonic != "STW":
                continue
            src, dest = operands(insn)
            states = flow.active_states(insn)
            flow.used_leaves.clear()
            memory = flow.memory(insn.address, dest, 4, states)
            terms = slot_expression(memory) if memory else None
            if not terms or terms[1] is not None:
                continue
            address = terms[0]
            if address not in by_address or (address, insn.address) in existing:
                continue
            value = flow.read(insn.address, src, states)
            word = number(value)
            if word is None:
                continue
            write = {**site(insn), "entry": body["entry"], "address_written": address, "width": 4,
                     "source_register": src, "predicate": insn.predicate, "overlap": [address, address + 4],
                     "path_memory": memory, "path_value": value}
            if word in walker.roots:
                write["code_target"] = word
            if flow.used_leaves:
                write["preserved_by_leaves"] = [flow.used_leaves[key] for key in sorted(flow.used_leaves)]
            by_address[address]["writes"].append(write)
            existing.add((address, insn.address))
    for row in slots:
        row["writes"].sort(key=lambda write: write["address"])
