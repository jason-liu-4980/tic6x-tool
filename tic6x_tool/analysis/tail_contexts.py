# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Associate object-field tail calls with conditional registration and interrupt arguments."""

from collections import defaultdict

from tic6x_tool.analysis.callback_handles import companion_registration, object_slot, registration_fields
from tic6x_tool.analysis.callback_tables import argument_field
from tic6x_tool.analysis.candidates import BRANCH_TARGET, WORD_MASK
from tic6x_tool.analysis.handle_returns import pointer_return_after_registration
from tic6x_tool.analysis.list_guards import callp_target, zero_load_gate
from tic6x_tool.analysis.pointer_origins import ARGUMENTS, site
from tic6x_tool.analysis.queue_guards import call_input, conditional_branch, constrained_flow
from tic6x_tool.analysis.queue_initializers import bound_word
from tic6x_tool.analysis.register_branches import LeafProofs, issuing_states
from tic6x_tool.analysis.registry_callbacks import covered_instructions, number, operands
from tic6x_tool.analysis.startup_pointers import startup_word, untaken_predecessors


def enable_guard(leaves, tail):
    walker = leaves.walker
    body = leaves.bodies[tail["entry"]]
    branch = walker.insns[tail["branch"]["address"]]
    exits = defaultdict(set)
    flow = leaves.flow(body, exits, None)
    if not (issuers := issuing_states(flow, branch, exits[branch.address])):
        return None
    parameter = tail["target_field"]["parameter"]
    for head in covered_instructions(body, leaves.addresses, walker.insns):
        if head.mnemonic != "LDBU" or head.address >= branch.address:
            continue
        src, dest = operands(head)
        memory = flow.memory(head.address, src, 1, flow.active_states(head))
        if not memory or not (field := argument_field(memory)) or field["parameter"] != parameter:
            continue
        if gate := zero_load_gate(flow, head, branch, issuers):
            return {"load": {**site(head), "predicate": head.predicate}, "memory": memory,
                    "register": dest, "field": field, **gate}
    return None


def store_selections(flow, store, states, branches):
    if store.predicated:
        register = store.predicate.lstrip("!")
        condition = flow.read(store.address, register, states)
        if condition and condition["kind"] == "argument":
            yield {"test": {**site(store), "predicate": store.predicate}, "value": condition, "required_taken": True}
    for branch, evidence in branches:
        if branch.address < store.address < evidence["target"]:
            if anchors := untaken_predecessors(flow, states, branch):
                value = flow.read(branch.address, branch.predicate.lstrip("!"), anchors)
                if value and value["kind"] == "argument":
                    yield {"test": evidence, "value": value, "required_taken": False}


def object_fill_call(leaves, binding, publication, flag, caller_flow, initial, writable):
    creator = binding["entry"]
    flow, exits = caller_flow(creator)
    driver = object_slot(binding["handle"]["provenance"])
    index = number(publication["index"])
    seed = startup_word(publication["driver_slot"], initial)
    if not driver or not seed or seed["word"] != 0 or index is None or flag is None:
        return None
    walker, values = leaves.walker, leaves.values
    insns = list(covered_instructions(leaves.bodies[creator], leaves.addresses, walker.insns))
    known = {driver[1]: index}
    for store in insns:
        if store.mnemonic != "STW" or store.predicated or store.address >= binding["caller"]["address"]:
            continue
        source, dest = operands(store)
        if source != "A4":
            continue
        states = flow.active_states(store)
        memory = flow.memory(store.address, dest, 4, states)
        if not memory or object_slot({**memory, "kind": "load"}) != driver:
            continue
        packet = values.packets[values.indices[store.address]]
        calls = [(call, target) for call in packet if (target := callp_target(leaves, call)) is not None
                 and call.size == store.size == 4 and abs(call.address - store.address) == 4]
        if not calls:
            continue
        for gate in reversed(insns):
            branch = conditional_branch(gate)
            if not branch or gate.predicate.startswith("!") or not gate.address < store.address < branch["target"]:
                continue
            if not (anchors := untaken_predecessors(flow, states, gate)):
                continue
            condition = flow.read(gate.address, gate.predicate, anchors)
            if object_slot(condition) != driver:
                continue
            selected, reached = constrained_flow(flow, {gate: False})
            value = selected.read(store.address, source)
            obj = bound_word(value, known)
            if obj is None:
                continue
            for call, target in calls:
                paths = {path for path in exits[call.address] if path[0] in reached}
                arguments = {register: call_input(selected, paths, call.address, register) for register in ("A4", "B4", "A6")}
                size = bound_word(arguments["A6"], known)
                if (bound_word(arguments["A4"], known) != obj or bound_word(arguments["B4"], known) != 0
                        or size is None or not 0 <= flag < size
                        or not any(start <= obj and obj + size <= end for start, end in writable)):
                    continue
                byte = obj + flag
                original = startup_word(byte & ~3, initial)
                if original and not (original["word"] >> (8 * (byte & 3))) & 255:
                    return {"object": obj, "flag_address": byte, "initial_flag": original,
                            "slot_test": {"branch": branch, "value": condition, "startup": seed},
                            "publication": {"store": site(store), "memory": memory, "value": value},
                            "call": {**site(call), "target": target}, "arguments": arguments}
    return None


def handle_publications(leaves, functions, registration, bindings, direct, caller_flow, writable, returned,
                        initial, flag):
    walker = leaves.walker
    slot = registration["handle_slot"]
    for binding in bindings:
        driver = object_slot(binding["handle"]["provenance"])
        if not driver or driver[1] is None:
            continue
        creator = binding["entry"]
        for body in functions:
            if body["software_loops"] or not direct.get(body["entry"]):
                continue
            calls = {edge["address"] for edge in body["transfers"] if edge["kind"] == "call" and edge["target"] == creator}
            if not calls:
                continue
            flow, paths = caller_flow(body["entry"])
            for store in covered_instructions(body, leaves.addresses, walker.insns):
                if store.mnemonic != "STW" or store.predicated or operands(store)[0] != "A4":
                    continue
                states = flow.active_states(store)
                incoming = {(kind, source) for state in states for _, _, _, kind, source in flow.schedule[state]}
                if len(incoming) != 1 or flow.root in states or any(state.pc != store.address for state in states):
                    continue
                (kind, source), = incoming
                if kind != "call_return" or source not in calls:
                    continue
                call = walker.insns[source]
                link = leaves.calls.get(source)
                if not link or link[1] != "B3":
                    continue
                evidence = {**site(call), "target": creator}
                if callp_target(leaves, call) != creator:
                    target = BRANCH_TARGET.search(call.operands) if call.mnemonic in {"B", "BNOP"} else None
                    if not target or int(target[1], 16) != creator or link[2] is None or link[3] not in walker.insns:
                        continue
                    evidence.update(leaves.link_evidence(call.address, link[2], link[3]))
                memory = flow.memory(store.address, operands(store)[1], 4, states)
                field = argument_field(memory) if memory else None
                index = call_input(flow, paths[source], source, driver[1])
                if not field or (word := number(index)) is None:
                    continue
                driver_slot = (driver[0] + 4 * word) & WORD_MASK
                if not any(start <= driver_slot <= end - 4 for start, end in writable):
                    continue
                for parent, entry_call in direct[body["entry"]]:
                    origin, exits = caller_flow(parent)
                    base = call_input(origin, exits[entry_call.address], entry_call.address, field["parameter"])
                    if number(base) is not None and number(base) + field["offset"] == slot:
                        interrupt_caller = binding["caller"]["address"]
                        key = creator, driver, interrupt_caller
                        if key not in returned:
                            returned[key] = pointer_return_after_registration(leaves, creator, driver, walker.insns[interrupt_caller])
                        publication = {"entry": body["entry"], "parent": parent, "entry_call": site(entry_call),
                                       "base": base, "field": field, "call": evidence, "store": site(store), "memory": memory,
                                       "index": index, "driver_slot": driver_slot, "interrupt_caller": interrupt_caller}
                        if returned[key]:
                            publication["return_pointer"] = returned[key]
                            fill = object_fill_call(leaves, binding, publication, flag, caller_flow, initial, writable)
                            if fill:
                                publication["initial_fill_call"] = fill
                        yield publication


def attach_tail_contexts(walker, functions, values, report, software, tails, cursors, writable, initial=()):
    by_field = defaultdict(list)
    for tail in tails:
        if field := tail.get("target_field"):
            by_field[field["offset"]].append(tail)
    if not by_field:
        return
    leaves = LeafProofs(walker, values, functions, report, software)
    for tail in tails:
        if tail.get("target_field") and (guard := enable_guard(leaves, tail)):
            tail["zero_enable_guard"] = guard

    direct = defaultdict(list)
    for body in functions:
        for edge in body["transfers"]:
            if edge["kind"] == "call" and edge["target"] is not None:
                insn = walker.insns[edge["address"]]
                if callp_target(leaves, insn) == edge["target"]:
                    direct[edge["target"]].append((body["entry"], insn))

    origins = {}
    returned = {}

    def caller_flow(entry):
        if entry not in origins:
            calls = defaultdict(set)
            body = leaves.bodies[entry]
            flow = leaves.flow(body, None, None, call_exits=calls)
            flow.eabi_linear = not any(insn.mnemonic == "MVC" and operands(insn)[-1] == "AMR"
                                       for insn in covered_instructions(body, leaves.addresses, walker.insns))
            origins[entry] = flow, calls
        return origins[entry]

    for cursor in (row for row in cursors if row.get("argument_table")):
        registrations = {(reg["entry"], reg["store"]["address"]): reg for reg in
                         (context["registration"] for context in cursor["contexts"])}
        scheduled = {row["store"]["address"]: row for row in report.get("entry_evidence", ())
                     if row["kind"] == "scheduled_address_reference" and row.get("store")}
        for registration in registrations.values():
            if not (paired := companion_registration(walker, values, leaves, cursor, registration)):
                continue
            contract, callback_shape, argument_shape = paired
            for entry, caller in direct.get(contract["entry"], ()):
                for tail in tails:
                    if tail.get("target_field", {}).get("parameter") != "A4":
                        continue
                    flow, _ = caller_flow(entry)
                    fields = registration_fields(caller, tail["entry"], callback_shape, argument_shape,
                                                 values, scheduled, flow, writable)
                    if fields and object_slot(fields[2]["provenance"]):
                        params, callback, handle = fields
                        tail.setdefault("interrupt_bindings", []).append({"entry": entry, "dispatcher": cursor["address"],
                            "registration": contract, "caller": site(caller), "params": params,
                            "callback": callback, "handle": handle})

    for entry, callers in direct.items():
        if entry not in leaves.bodies or leaves.bodies[entry]["software_loops"]:
            continue
        candidates = [(owner, call) for owner, call in callers if any(
            value["value"] in walker.roots for register in ARGUMENTS
            if (value := values.value(call, register, include_packet=True)))]
        if not candidates:
            continue
        body = leaves.bodies[entry]
        insns = list(covered_instructions(body, leaves.addresses, walker.insns))
        if any(insn.mnemonic == "MVC" and operands(insn)[-1] == "AMR" for insn in insns):
            continue
        registrar, _ = caller_flow(entry)
        branches = [(insn, evidence) for insn in insns if (evidence := conditional_branch(insn))]
        for store in (insn for insn in insns if insn.mnemonic == "STW"):
            src, dst = operands(store)
            states = registrar.active_states(store)
            memory = registrar.memory(store.address, dst, 4, states)
            if not memory or not (field := argument_field(memory)) or field["offset"] not in by_field:
                continue
            value = registrar.read(store.address, src, states)
            if not value or value["kind"] != "argument":
                continue
            selections = list(store_selections(registrar, store, states, branches))
            for owner, call in candidates:
                flow, calls = caller_flow(owner)
                inputs = {reg: call_input(flow, calls[call.address], call.address, reg)
                          for reg in {field["parameter"], value["register"], *(row["value"]["register"] for row in selections)}}
                callback = inputs[value["register"]]
                handle = inputs[field["parameter"]]
                handle_slot = object_slot(handle)
                if number(callback) not in walker.roots or not handle_slot or handle_slot[1] is not None:
                    continue
                if not any(start <= handle_slot[0] <= end - 4 for start, end in writable):
                    continue
                decisions = []
                for selection in selections:
                    selector = inputs[selection["value"]["register"]]
                    if (word := number(selector)) is not None:
                        predicate = selection["test"]["predicate"]
                        decisions.append({**selection, "selector": selector,
                                          "taken": bool(word) != predicate.startswith("!")})
                bypassed = any(row["taken"] != row["required_taken"] for row in decisions)
                for tail in by_field[field["offset"]]:
                    receivers = []
                    for caller_entry, consumer in direct.get(tail["entry"], ()):
                        other, paths = caller_flow(caller_entry)
                        receiver = call_input(other, paths[consumer.address], consumer.address, tail["target_field"]["parameter"])
                        if object_slot(receiver) == handle_slot:
                            receivers.append({"entry": caller_entry, "caller": site(consumer), "handle": receiver})
                    if not tail.get("interrupt_bindings") and not receivers:
                        continue
                    row = {"entry": entry, "caller_entry": owner,
                        "caller": site(call), "store": {**site(store), "predicate": store.predicate},
                        "memory": memory, "value": value, "source_register": src, "field": field,
                        "handle": handle, "handle_slot": handle_slot[0], "callback": callback,
                        "decisions": decisions, "bypassed": bypassed, "direct_receivers": receivers}
                    row["handle_publications"] = list(handle_publications(
                        leaves, functions, row, tail.get("interrupt_bindings", ()), direct, caller_flow, writable, returned,
                        initial, tail.get("zero_enable_guard", {}).get("field", {}).get("offset")))
                    tail.setdefault("field_registrations", []).append(row)
