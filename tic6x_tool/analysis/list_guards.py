# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Prove register-call reachability with an initially empty callback list."""

from collections import defaultdict

from tic6x_tool.analysis.callback_handles import companion_registration, registration_fields
from tic6x_tool.analysis.candidates import BRANCH_TARGET, CALLP_TARGET, FLOW, after, packet_stalls
from tic6x_tool.analysis.pointer_origins import ARGUMENTS, STORE_WIDTHS, register_call_sites, site
from tic6x_tool.analysis.register_branches import LeafProofs, issuing_states
from tic6x_tool.analysis.registry_callbacks import (ADDRESS_SCALES, CIRCULAR_BASES, covered_instructions, displacement, enabled,
                                field_offset, number, operands, register_writer, stack_argument)
from tic6x_tool.analysis.startup_guards import REGISTERS, SnapshotRegisters


class HeadSnapshot(SnapshotRegisters):
    def __init__(self, head, registers, pending):
        super().__init__((), registers, entry_pending=pending, partial_or=True)
        self.head = head

    def load(self, insn):
        if insn == self.head:
            return {"word": 0}
        return None


def head_shape(memory):
    if not memory or memory["width"] != 4:
        return None
    base = memory["base"]
    if base["kind"] == "load" and base["width"] == 4 and base["base"]["kind"] == "argument":
        object_offset, head_offset = field_offset(base), field_offset(memory)
        if (object_offset is not None and head_offset is not None
                and not (base["base_register"] in CIRCULAR_BASES and object_offset)
                and not (memory["base_register"] in CIRCULAR_BASES and head_offset)):
            return base["base"]["register"], object_offset, head_offset
    return None


def replay_head_test(flow, head, gate, packets, taken=False):
    registers = {register for packet in packets for insn in packet for register in REGISTERS.findall(insn.operands.upper())}
    registers.update(insn.predicate.lstrip("!") for packet in packets for insn in packet if insn.predicated)
    registers.add(gate.predicate.lstrip("!"))
    pending = {register: wait for register in sorted(registers) if (wait := max(
        (flow.recent_write(state, register, remaining=True) for state in flow.locations[head.address]), default=0))}
    replay = HeadSnapshot(head, registers, pending)
    for packet in packets:
        for insn in packet:
            if insn.mnemonic in FLOW or (insn.predicated and insn.mnemonic in {"NOP", "ADDKPC"}):
                return False
            if not replay.issue(insn, True if insn == head else replay.condition(insn.predicate)):
                return False
        replay.advance(1 + packet_stalls(packet, flow.walker.protected))
    return replay.condition(gate.predicate) is taken


def skipped_issuers(flow, head, gate, packets, issuers, taken=False):
    successors = defaultdict(set)
    for child, predecessors in flow.schedule.items():
        for parent, _, facts, kind, _ in predecessors:
            successors[parent].add((child, facts, kind))
    pcs = [packet[0].address for packet in packets] + [flow.values.packets[flow.values.indices[gate.address]][0].address]
    work, seen, reached = [(flow.root, None)], set(), set()
    while work:
        state, phase = work.pop()
        if (state, phase) in seen:
            continue
        seen.add((state, phase))
        reached.add(state)
        for child, facts, kind in successors[state]:
            following = None
            if phase == len(packets) and enabled(gate, facts) is (not taken):
                continue
            if state.pc == pcs[0] and not state.redirects and enabled(head, facts) is True:
                phase_for_edge = 0
            else:
                phase_for_edge = phase
            if (phase_for_edge is not None and phase_for_edge < len(packets) and kind == "fallthrough"
                    and not child.redirects and child.pc == pcs[phase_for_edge + 1]):
                following = phase_for_edge + 1
            work.append((child, following))
    return [address for address, states in sorted(issuers.items()) if not reached & states]


def zero_load_gate(flow, head, branch, issuers):
    values, walker = flow.values, flow.walker
    start = values.indices[head.address]
    for end in range(start + 1, min(start + 12, values.indices[branch.address])):
        packet = values.packets[end]
        gates = [(insn, target) for insn in packet if insn.predicated and insn.mnemonic in {"B", "BNOP"}
                 and (target := BRANCH_TARGET.search(insn.operands))]
        if not gates:
            if any(insn.mnemonic in FLOW for insn in packet):
                break
            continue
        window = values.packets[start:end]
        if any(after(left[-1], walker.headers) != right[0].address
               for left, right in zip(window, (*window[1:], packet))):
            break
        for gate, target in gates:
            for taken in (True, False):
                if (replay_head_test(flow, head, gate, window, taken)
                        and skipped_issuers(flow, head, gate, window, {branch.address: issuers}, taken)):
                    return {"gate": {**site(gate), "predicate": gate.predicate, "target": int(target[1], 16)},
                            "taken_when_zero": taken,
                            "window": [{**site(op), "predicate": op.predicate, "operands": operands(op)}
                                       for part in window for op in part]}
        break
    return None


def recover_list_guards(walker, functions, values, report, software):
    leaves = LeafProofs(walker, values, functions, report, software)
    sites = register_call_sites(report, functions)
    results = []
    for body in functions:
        calls = {edge["address"] for edge in body["transfers"] if edge["kind"] == "call" and edge["target"] is None} & sites.keys()
        if not calls or any(issue["kind"] == "software_pipeline" for issue in body["issues"]):
            continue
        candidates = []
        for head in covered_instructions(body, leaves.addresses, walker.insns):
            if head.mnemonic != "LDW" or head.predicated:
                continue
            start = values.indices[head.address]
            for end in range(start + 1, min(start + 12, len(values.packets))):
                gates = [insn for insn in values.packets[end] if insn.predicated and insn.mnemonic in {"B", "BNOP"}
                         and BRANCH_TARGET.search(insn.operands)]
                if gates:
                    candidates.extend((head, gate, values.packets[start:end]) for gate in gates)
                    break
                if any(insn.mnemonic in FLOW for insn in values.packets[end]):
                    break
        if not candidates:
            continue
        exits = defaultdict(set)
        flow = leaves.flow(body, None, None, call_exits=exits)
        issuers = {address: states for address in calls
                   if (states := issuing_states(flow, walker.insns[address], exits[address]))}
        for head, gate, packets in candidates:
            if not flow.locations[head.address] or not flow.locations[gate.address]:
                continue
            if any(after(left[-1], walker.headers) != right[0].address
                   for left, right in zip(packets, (*packets[1:], values.packets[values.indices[gate.address]]))):
                continue
            source, register = operands(head)
            memory = flow.memory(head.address, source, 4, flow.locations[head.address])
            if not head_shape(memory) or not replay_head_test(flow, head, gate, packets):
                continue
            if skipped := skipped_issuers(flow, head, gate, packets, issuers):
                results.append({"entry": body["entry"], "head": {**site(head), "register": register, "memory": memory},
                    "gate": {**site(gate), "predicate": gate.predicate,
                             "target": int(BRANCH_TARGET.search(gate.operands)[1], 16)}, "skipped_calls": skipped,
                    "window": [{**site(op), "predicate": op.predicate, "operands": operands(op)}
                               for packet in packets for op in packet]})
    return results


def config_address(value):
    if not value:
        return None
    if (base := number(value)) is not None:
        return base, None, 0
    op = value.get("operation", {})
    if op.get("mnemonic") not in ADDRESS_SCALES:
        return None
    anchor, index = op["values"]
    if number(anchor) is not None and isinstance(index, dict) and index["kind"] == "argument":
        return number(anchor), index["register"], ADDRESS_SCALES[op["mnemonic"]]
    return None


def config_object(value):
    if value and value["kind"] == "load" and value["width"] == 4 and (offset := field_offset(value)) is not None:
        if address := config_address(value["base"]):
            return (*address, offset)
    return None


def store_after_call(flow, caller, store, preserves=None):
    successors = defaultdict(set)
    starts = set()
    for child, predecessors in flow.schedule.items():
        for parent, _, _, kind, source in predecessors:
            successors[parent].add(child)
            if kind == "call_return" and source == caller.address:
                starts.add(child)
    work, seen, reached = list(starts), set(), False
    while work:
        state = work.pop()
        if state in seen:
            continue
        seen.add(state)
        packet = flow.walker.packets[state.pc]
        if preserves and not all(preserves(op) for op in packet if op != store):
            return False
        if store in packet:
            reached = True
            continue
        if any(op.mnemonic in FLOW - {"CALLP"} or op.mnemonic in {"IDLE", "SWE", "SWENR", "ESTOP0", "ESTOP1"}
               for op in packet):
            return False
        if not successors[state] or any(child.pc <= state.pc for child in successors[state]):
            return False
        work.extend(successors[state])
    return reached


def call_return_dominates(flow, caller, store):
    work, seen = list(flow.locations[store.address]), set()
    while work:
        state = work.pop()
        if state == flow.root:
            return False
        if state not in seen:
            seen.add(state)
            work.extend(parent for parent, _, _, kind, source in flow.schedule[state]
                        if kind != "call_return" or source != caller.address)
    return bool(seen)


def data_page_list_shape(value):
    pointer = value.get("base", {})
    if (value["kind"] != "load" or value["width"] != 4 or value.get("copies")
            or pointer.get("kind") != "load" or pointer["width"] != 4 or pointer.get("copies")
            or pointer["base"] != {"kind": "argument", "register": "B14"}):
        return None
    slot, field = field_offset(pointer), field_offset(value)
    if slot is None or field is None or field != 0 and value["base_register"] in CIRCULAR_BASES:
        return None
    return slot, field


def calls_skipped_by_branch(flow, gate, issuers, taken):
    successors = defaultdict(set)
    for child, predecessors in flow.schedule.items():
        for parent, _, facts, _, _ in predecessors:
            if gate not in flow.walker.packets[parent.pc] or enabled(gate, facts) is taken:
                successors[parent].add(child)
    work, reached = [flow.root], set()
    while work:
        state = work.pop()
        if state not in reached:
            reached.add(state)
            work.extend(successors[state])
    return [address for address, states in sorted(issuers.items()) if not reached & states]


def object_leaf_writes(leaves, entry):
    leaf = leaves.footprint(entry)
    if not leaf or leaves.bodies[entry]["software_loops"]:
        return None
    insns, _ = leaf
    if any(insn.mnemonic == "MVC" and operands(insn)[-1] == "AMR" for insn in insns):
        return None
    exits = defaultdict(set)
    flow = leaves.flow(leaves.bodies[entry], exits, "B3")
    returns = {path for paths in exits.values() for path in paths}
    writes = []
    for insn in insns:
        width = STORE_WIDTHS.get(insn.mnemonic)
        if not width:
            continue
        src, dest = operands(insn)
        states = flow.active_states(insn)
        memory = flow.memory(insn.address, dest, width, states)
        if (not memory or memory["base"]["kind"] != "argument" or memory["base"]["register"] != "A4"
                or field_offset(memory) is None):
            return None
        writes.append({"store": site(insn), "source_register": src, "memory": memory})
    return flow, returns, writes


def cleared_leaf_field(footprint, walker, field):
    flow, returns, writes = footprint
    clear = None
    for row in writes:
        memory = row["memory"]
        offset, width = field_offset(memory), memory["width"]
        if offset < field + 4 and field < offset + width:
            insn = walker.insns[row["store"]["address"]]
            if clear is not None or offset != field or width != 4 or insn.predicated:
                return None
            value = flow.read(insn.address, row["source_register"], flow.active_states(insn))
            if number(value) != 0 or not returns or not all(flow.dominates(insn.address, path[0].pc) for path in returns):
                return None
            clear = {**row, "value": value}
    return clear


def empty_list_operand(value):
    operation = (value or {}).get("operation", {})
    if operation.get("mnemonic") == "CMPEQ" and len(operation["values"]) == 2:
        left, right = operation["values"]
        field = right if left == 0 else left if right == 0 else None
        return field if isinstance(field, dict) and data_page_list_shape(field) else None
    return None


def store_ready_on_return(flow, store, returns):
    work = [(state, min(5, cycles)) for state, cycles, _, _ in returns]
    seen = set()
    while work:
        state, cycles = work.pop()
        if (state, cycles) in seen:
            continue
        seen.add((state, cycles))
        if store in flow.walker.packets[state.pc]:
            if cycles < 5:
                return False
        elif state == flow.root:
            return False
        else:
            work.extend((parent, min(5, elapsed + cycles)) for parent, elapsed, _, _, _ in flow.schedule[state])
    return bool(seen)


def callp_target(leaves, insn):
    link = leaves.calls.get(insn.address)
    operand = CALLP_TARGET.search(insn.operands) if insn.mnemonic == "CALLP" else None
    if link and operand and not insn.predicated and operand[2].upper() == link[1] == "B3" and int(operand[1], 16) == link[0]:
        return link[0]
    return None


def coissued_flag_source(leaves, flow, states, call, load, offset, writes_in):
    walker, values = leaves.walker, leaves.values
    if not states or any(state == flow.root or state.redirects or state.pc != call.address for state in states):
        return None
    sources = {(kind, source) for state in states for _, _, _, kind, source in flow.schedule[state]}
    if len(sources) != 1:
        return None
    (kind, source), = sources
    writer = walker.insns[source]
    target = callp_target(leaves, writer)
    if kind != "call_return" or target is None:
        return None
    packet = values.packets[values.indices[writer.address]]
    if (len(packet) != 2 or packet[0] != writer or packet[1].address != writer.end
            or after(packet[-1], walker.headers) != call.address):
        return None
    argument = stack_argument(writer, "A4", values)
    if (not argument or argument["register"] != "A4" or argument.get("copies")
            or argument["address"] not in {insn.address for insn in packet}
            or any(insn.mnemonic in STORE_WIDTHS or register_writer(insn, "B15") for insn in packet)
            or any(flow.recent_write(parent, "B15") or flow.recent_write(parent, "A4")
                   for state in states for parent, _, _, _, _ in flow.schedule[state])):
        return None
    if not (footprint := writes_in(target)):
        return None
    leaf, returns, writes = footprint
    if len(writes) != 1 or any(register_writer(insn, "B15") for insn in leaves.footprint(target)[0]):
        return None
    output, = writes
    store = walker.insns[output["store"]["address"]]
    memory = output["memory"]
    if (store.predicated or memory["width"] != 4 or argument["offset"] + field_offset(memory) != offset
            or not store_ready_on_return(leaf, store, returns)):
        return None
    leaf.entry_arguments = leaf.entry_arguments | {"B14"}
    result = leaf.read(store.address, output["source_register"])
    field = empty_list_operand(result)
    if (not field or walker.insns[result["operation"]["address"]].predicated
            or any(walker.insns[item["site"]["address"]].predicated for item in (field, field["base"]))):
        return None
    return field, {"call": {**site(writer), "target": target}, "stack_argument": argument,
                   "output": {**output, "value": result}, "load": site(load), "offset": offset}


def list_flag_guards(leaves, functions, sites, data_page, writes_in):
    walker = leaves.walker
    register_calls = {body["entry"]: sorted({edge["address"] for edge in body["transfers"]
                      if edge["kind"] == "call" and edge["target"] is None} & sites.keys()) for body in functions}
    dispatchers = {body["entry"]: {edge["address"]: edge["target"] for edge in body["transfers"]
                   if edge["kind"] == "call" and register_calls.get(edge["target"])} for body in functions
                   if not body["software_loops"]}
    results = []
    for task in functions:
        if task["software_loops"]:
            continue
        for edge in task["transfers"]:
            call = walker.insns[edge["address"]]
            consumer = edge["target"]
            if edge["kind"] != "call" or not dispatchers.get(consumer) or callp_target(leaves, call) != consumer:
                continue
            packet = leaves.values.packets[leaves.values.indices[call.address]]
            if len(packet) != 2 or packet[0] != call or packet[1].address != call.end:
                continue
            for load in (insn for insn in packet[1:] if insn.mnemonic == "LDW" and not insn.predicated):
                source, argument = operands(load)
                offset = displacement(source, "B15", 4)
                if offset is None or argument not in ARGUMENTS:
                    continue
                exits = defaultdict(set)
                flow = leaves.flow(task, None, None, call_exits=exits)
                states = issuing_states(flow, call, exits[call.address])
                if any(flow.recent_write(state, argument) or flow.recent_write(state, "B15") for state in states):
                    continue
                bound = coissued_flag_source(leaves, flow, states, call, load, offset, writes_in)
                if not bound:
                    continue
                field, flag = bound
                results.extend(flagged_dispatches(leaves, data_page, field, flag, task["entry"], call, consumer,
                                                  argument, dispatchers[consumer], register_calls))
    return results


def flagged_dispatches(leaves, data_page, field, flag, task, call, consumer, argument, dispatches, register_calls):
    walker = leaves.walker
    body = leaves.bodies[consumer]
    exits = defaultdict(set)
    flow = leaves.flow(body, None, None, call_exits=exits)
    issuers = {address: states for address in dispatches
               if (states := issuing_states(flow, walker.insns[address], exits[address]))}
    for gate in covered_instructions(body, leaves.addresses, walker.insns):
        if gate.mnemonic not in {"B", "BNOP"} or not gate.predicated or not (target := BRANCH_TARGET.search(gate.operands)):
            continue
        flow.used_leaves.clear()
        register = gate.predicate.lstrip("!")
        value = branch_argument(flow, gate, register, argument)
        if not value:
            continue
        for address in calls_skipped_by_branch(flow, gate, issuers, not gate.predicate.startswith("!")):
            dispatch = walker.insns[address]
            target_entry = dispatches[address]
            if callp_target(leaves, dispatch) != target_entry:
                continue
            yield {"entry": target_entry, "data_page": data_page, "slot": data_page["address"] + data_page_list_shape(field)[0],
                   "field": field, "gate": {**site(gate), "predicate": gate.predicate, "target": int(target[1], 16)},
                   "skipped_calls": register_calls[target_entry], "flag": {**flag, "entry": task,
                       "consumer": {**site(call), "target": consumer, "argument": argument},
                       "dispatch": {**site(dispatch), "target": target_entry}, "predicate_value": value,
                       "preserved_by_leaves": [flow.used_leaves[key] for key in sorted(flow.used_leaves)]}}


def branch_argument(flow, gate, register, argument):
    value = flow.read(gate.address, register)
    if value and value["kind"] == "argument" and value["register"] == argument:
        return {"value": value, "register": register}
    writers = flow.reaching(flow.locations[gate.address], register)
    if not writers or len(writers) != 1:
        return None
    (writer, states), = writers.items()
    if not writer or writer.mnemonic != "OR" or writer.predicated:
        return None
    operands_list = operands(writer)
    for source in operands_list[:2]:
        if not REGISTERS.fullmatch(source):
            continue
        value = flow.read(writer.address, source, states)
        if value and value["kind"] == "argument" and value["register"] == argument:
            return {"value": value, "register": source, "or": site(writer), "operands": operands_list}
    return None


def recover_global_list_guards(walker, functions, values, report, software, writable):
    data_page = report.get("data_page")
    if not data_page or data_page["register"] != "B14":
        return []
    leaves = LeafProofs(walker, values, functions, report, software)
    sites = register_call_sites(report, functions)
    results = []
    stores = defaultdict(list)
    footprints = {}

    def writes_in(entry):
        if entry not in footprints:
            footprints[entry] = object_leaf_writes(leaves, entry)
        return footprints[entry]

    for body in functions:
        insns = list(covered_instructions(body, leaves.addresses, walker.insns))
        linear = not body["software_loops"] and not any(
            insn.mnemonic == "MVC" and operands(insn)[-1] == "AMR" for insn in insns)
        for insn in insns:
            if linear and insn.mnemonic == "STW" and not insn.predicated:
                offset = displacement(operands(insn)[-1], "B14", 4)
                if offset is not None:
                    stores[offset].append((body, insn))
        calls = {edge["address"] for edge in body["transfers"] if edge["kind"] == "call" and edge["target"] is None} & sites.keys()
        if not calls or not linear or not any(insn.mnemonic == "LDW" and "B14" in insn.operands for insn in insns):
            continue
        exits = defaultdict(set)
        flow = leaves.flow(body, None, None, call_exits=exits)
        flow.entry_arguments = flow.entry_arguments | {"B14"}
        issuers = {address: states for address in calls
                   if (states := issuing_states(flow, walker.insns[address], exits[address]))}
        for gate in insns:
            if gate.mnemonic not in {"B", "BNOP"} or not gate.predicated or not (target := BRANCH_TARGET.search(gate.operands)):
                continue
            value = flow.read(gate.address, gate.predicate.lstrip("!"))
            if not value or not (shape := data_page_list_shape(value)):
                continue
            if any(walker.insns[item["site"]["address"]].predicated for item in (value, value["base"])):
                continue
            if skipped := calls_skipped_by_branch(flow, gate, issuers, gate.predicate.startswith("!")):
                results.append({"entry": body["entry"], "data_page": data_page, "slot": data_page["address"] + shape[0],
                                "field": value, "gate": {**site(gate), "predicate": gate.predicate,
                                                         "target": int(target[1], 16)}, "skipped_calls": skipped})
    results.extend(list_flag_guards(leaves, functions, sites, data_page, writes_in))
    for row in results:
        slot, field = data_page_list_shape(row["field"])
        if not any(start <= row["slot"] <= end - 4 for start, end in writable):
            continue
        for body, store in stores[slot]:
            flow = leaves.flow(body, None, None)
            flow.entry_arguments = flow.entry_arguments | {"B14"}
            src, dest = operands(store)
            memory = flow.memory(store.address, dest, 4)
            value = flow.read(store.address, src)
            obj = number(value)
            if (not memory or memory["base"] != {"kind": "argument", "register": "B14"} or obj is None
                    or not any(start <= obj + field <= end - 4 for start, end in writable)
                    or abs(row["slot"] - (obj + field)) < 4):
                continue
            for edge in body["transfers"]:
                caller = walker.insns[edge["address"]]
                target = edge["target"]
                if (edge["kind"] != "call" or target is None or callp_target(leaves, caller) != target
                        or not call_return_dominates(flow, caller, store)):
                    continue
                arg = flow.call_argument(caller, "A4")
                footprint = writes_in(target)
                if number(arg) != obj or not footprint or not (clear := cleared_leaf_field(footprint, walker, field)):
                    continue
                intervening = {}

                def preserves(insn):
                    if insn.mnemonic != "CALLP":
                        return (insn.mnemonic not in STORE_WIDTHS
                                and (insn.mnemonic != "MVC" or operands(insn)[-1] != "AMR"))
                    link = leaves.calls.get(insn.address)
                    if not link or link[1] != "B3" or not (other := writes_in(link[0])):
                        return False
                    argument = flow.call_argument(insn, "A4")
                    base = number(argument)
                    if base is None or any(
                            base + field_offset(item["memory"]) < obj + field + 4
                            and obj + field < base + field_offset(item["memory"]) + item["memory"]["width"]
                            for item in other[2]):
                        return False
                    intervening[insn.address] = {"call": site(insn), "target": link[0],
                                                 "argument": argument, "writes": other[2]}
                    return True

                if store_after_call(flow, caller, store, preserves):
                    row.setdefault("initializations", []).append({"entry": body["entry"], "call": site(caller),
                        "target": target, "argument": arg, "clear": clear,
                        "intervening_calls": [intervening[address] for address in sorted(intervening)],
                        "publication": {"store": site(store), "source_register": src, "memory": memory, "value": value}})
    return results


def bind_list_handles(walker, functions, values, report, software, cursors, guards, writable):
    leaves = LeafProofs(walker, values, functions, report, software)
    references = defaultdict(set)
    scheduled = {}
    for item in report.get("entry_evidence", ()):
        if item["kind"] in {"address_reference", "scheduled_address_reference"}:
            references[item["address"]].add(item["sequence"][0]["address"])
        if item["kind"] == "scheduled_address_reference" and item.get("store"):
            scheduled[item["store"]["address"]] = item
    for cursor in (row for row in cursors if row.get("argument_table")):
        registrations = {(reg["entry"], reg["store"]["address"]): reg for reg in
                         (context["registration"] for context in cursor["contexts"])}
        for registration in registrations.values():
            paired = companion_registration(walker, values, leaves, cursor, registration)
            if not paired:
                continue
            contract, callback_shape, argument_shape = paired
            for guard in guards:
                parameter, object_offset, head_offset = head_shape(guard["head"]["memory"])
                if parameter != "A4":
                    continue
                for body in functions:
                    if not any(start <= ref < end for ref in references[guard["entry"]] for start, end in body["ranges"]):
                        continue
                    calls = [walker.insns[edge["address"]] for edge in body["transfers"] if edge["kind"] == "call"
                             and edge["target"] == contract["entry"] and walker.insns[edge["address"]].mnemonic == "CALLP"
                             and operands(walker.insns[edge["address"]])[-1] == "B3"]
                    if not calls:
                        continue
                    insns = list(covered_instructions(body, leaves.addresses, walker.insns))
                    if any(insn.mnemonic == "MVC" and operands(insn)[-1] == "AMR" for insn in insns):
                        continue
                    origin = leaves.flow(body, None, None)
                    origin.eabi_linear = True
                    stores = []
                    for store in (insn for insn in insns if insn.mnemonic == "STW" and not insn.predicated):
                        src, dest = operands(store)
                        states = origin.active_states(store)
                        memory = origin.memory(store.address, dest, 4, states)
                        value = origin.read(store.address, src, states)
                        if memory and value and config_object(memory["base"]):
                            stores.append({"store": site(store), "source_register": src, "memory": memory, "value": value})
                    for caller in calls:
                        fields = registration_fields(caller, guard["entry"], callback_shape, argument_shape,
                                                     values, scheduled, origin, writable)
                        if not fields:
                            continue
                        params, callback, handle = fields
                        load = handle["provenance"]
                        if load["kind"] != "load" or load["width"] != 4 or (handle_offset := field_offset(load)) is None:
                            continue
                        shape = config_object(load["base"])
                        if not shape or shape[-1] != object_offset:
                            continue
                        same = [item for item in stores if config_object(item["memory"]["base"]) == shape]
                        publications = [item for item in same if field_offset(item["memory"]) == handle_offset
                                        and config_address(item["value"]) == shape[:3]
                                        and origin.dominates(item["store"]["address"], load["site"]["address"])]
                        clears = [item for item in same if field_offset(item["memory"]) == head_offset and number(item["value"]) == 0
                                  and store_after_call(origin, caller, walker.insns[item["store"]["address"]])]
                        if len(publications) == len(clears) == 1:
                            guard.setdefault("handle_bindings", []).append({"entry": body["entry"], "dispatcher": cursor["address"],
                                "registration": contract, "caller": site(caller), "params": params,
                                "callback": callback, "handle": handle, "publication": publications[0], "clear": clears[0]})
