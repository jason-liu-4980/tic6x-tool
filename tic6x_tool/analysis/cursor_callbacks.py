# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Associate a callback-table cursor with writes from direct registration calls."""

from collections import defaultdict

from tic6x_tool.analysis.callback_tables import address_terms
from tic6x_tool.analysis.candidates import REGISTER, REGISTER_IMMEDIATE, WORD_MASK
from tic6x_tool.analysis.pointer_origins import site
from tic6x_tool.analysis.registry_callbacks import (SAVED_ADDRESS, RegisterFlow, covered_instructions, displacement, enabled,
                                field_offset, number, operands, register_writer, stack_argument, stack_field)
from tic6x_tool.analysis.rom_dispatch import MEMORY


def cursor_group(value):
    terms = address_terms(value) if value else None
    if not terms or not terms[1]:
        return None
    base, expression = terms
    shift = 0
    while expression.get("operation", {}).get("mnemonic") == "SHL":
        expression, bits = expression["operation"]["values"]
        shift += bits
    if expression["kind"] == "argument" and 2 <= shift <= 10:
        return base, expression["register"], 1 << shift
    return None


def increment_amount(insn, register):
    if not insn or insn.mnemonic != "ADD":
        return None
    left, right, dest = operands(insn)
    if left == register:
        left, right = right, left
    if right != register or dest != register:
        return None
    try:
        return int(left, 0)
    except ValueError:
        return None


def reached_loads(flow, register, seed, increment, loads, count):
    successors = defaultdict(set)
    for child, predecessors in flow.schedule.items():
        for parent, _, facts, kind, _ in predecessors:
            successors[parent].add((child, facts, kind))
    work, seen, results = [(flow.root, None)], set(), defaultdict(set)
    while work:
        state, index = work.pop()
        if (state, index) in seen:
            continue
        seen.add((state, index))
        if index is not None:
            for load, states in loads.items():
                if state in states:
                    results[index].add(load)
        for child, facts, kind in successors[state]:
            writes = [op for op in flow.walker.packets[state.pc]
                      if register_writer(op, register) and enabled(op, facts) is not False]
            following = index
            if len(writes) == 1 and enabled(writes[0], facts) is True and writes[0] == seed:
                following = 0
            elif len(writes) == 1 and enabled(writes[0], facts) is True and writes[0] == increment and index is not None:
                following = index + 1 if index + 1 < count else None
            elif writes:
                following = None
            if kind != "call_return" or register in SAVED_ADDRESS:
                work.append((child, following))
    return results


def unchanged_since_load(flow, states, loads, register):
    work, seen, anchored = list(states), set(), False
    while work:
        state = work.pop()
        if state in seen:
            continue
        seen.add(state)
        if state == flow.root:
            return False
        for parent, _, facts, kind, _ in flow.schedule[state]:
            packet = flow.walker.packets[parent.pc]
            if kind == "call_return" or any(register_writer(op, register) and enabled(op, facts) is not False for op in packet):
                return False
            if any(op in loads and enabled(op, facts) is True for op in packet):
                anchored = True
            else:
                work.append(parent)
    return anchored


def paired_cursor_positions(flow, states, register, offset, seed, step, offset_step):
    successors = defaultdict(set)
    for child, predecessors in flow.schedule.items():
        for parent, _, facts, kind, source in predecessors:
            successors[parent].add((child, facts, kind, source))
    work, seen, anchored = [(flow.root, None)], set(), False
    while work:
        state, delta = work.pop()
        if (state, delta) in seen:
            continue
        seen.add((state, delta))
        if state in states:
            if delta != 0:
                return False
            anchored = True
        packet = flow.walker.packets[state.pc]
        for child, facts, kind, source in successors[state]:
            cursor_writes, offset_writes = ([op for op in packet if register_writer(op, reg) and enabled(op, facts) is not False]
                                             for reg in (register, offset))
            following = delta
            caller = flow.walker.insns[source]
            if kind == "call_return" and caller.mnemonic == "CALLP" and operands(caller)[1] != "B3":
                following = None
            elif cursor_writes == [seed] and not offset_writes and enabled(seed, facts) is True:
                following = 0
            elif ((cursor_writes and (cursor_writes != [step] or enabled(step, facts) is not True))
                  or (offset_writes and (offset_writes != [offset_step] or enabled(offset_step, facts) is not True))):
                following = None
            elif delta is not None:
                following = delta + 4 * (bool(cursor_writes) - bool(offset_writes))
                if not -8 <= following <= 8:
                    following = None
            work.append((child, following))
    return anchored


def paired_argument(flow, register, seed, step, loads, terminal):
    if not terminal or any(queued for _, _, _, queued in terminal):
        return None
    exits = tuple((state, cycles, facts, "exit", state.pc) for state, cycles, facts, _ in terminal)
    definitions = flow.reaching((), "A4", exits)
    if not definitions or len(definitions) != 1:
        return None
    (load, origins), = definitions.items()
    if not load or load.mnemonic != "LDW" or not (address := MEMORY.fullmatch(operands(load)[0])):
        return None
    base_register = address[2]
    if displacement(operands(load)[0], base_register, 4) != 0:
        return None
    addresses = flow.reaching(origins, base_register)
    if not addresses or len(addresses) != 1:
        return None
    (calc, states), = addresses.items()
    if not calc or calc.mnemonic != "ADD" or seed.mnemonic != "ADD":
        return None
    common = set(operands(calc)[:2]) & set(operands(seed)[:2]) & SAVED_ADDRESS
    if len(common) != 1:
        return None
    offset, = common
    other = next((source for source in operands(calc)[:2] if source != offset), "")
    if offset == register or not REGISTER.fullmatch(other):
        return None
    base = flow.read(calc.address, other, states)
    if number(base) is None or not unchanged_since_load(flow, states, loads, register):
        return None
    steps = [op for op in covered_instructions(flow.body, flow.leaves.addresses, flow.walker.insns)
             if increment_amount(op, offset) == 4]
    if len(steps) != 1 or any(register_writer(op, offset) for op in flow.buffered):
        return None
    offset_step, = steps
    if not paired_cursor_positions(flow, states, register, offset, seed, step, offset_step):
        return None
    return {"base": number(base), "base_value": base, "base_register": other, "offset_register": offset,
            "offset_step": {**site(offset_step), "predicate": offset_step.predicate},
            "address": {**site(calc), "predicate": calc.predicate, "register": base_register},
            "load": {**site(load), "predicate": load.predicate},
            "callback_loads": [{**site(op), "predicate": op.predicate} for op in sorted(loads, key=lambda op: op.address)]}


def registration_shape(memory, value, base):
    if not memory or not value or value["kind"] != "load" or value["base"]["kind"] != "argument":
        return None
    op = memory["base"].get("operation", {})
    if op.get("mnemonic") != "ADDAW" or (delta := field_offset(memory)) is None:
        return None
    anchor, selector = op["values"]
    if (number(anchor) is None or (number(anchor) + delta) & WORD_MASK != base
            or not isinstance(selector, dict) or selector["kind"] != "load" or selector["base"]["kind"] != "argument"
            or selector["base"]["register"] != value["base"]["register"] or selector["width"] != 4 or value["width"] != 4):
        return None
    selector_offset, callback_offset = field_offset(selector), field_offset(value)
    if selector_offset is not None and callback_offset is not None and selector_offset != callback_offset:
        return value["base"]["register"], selector_offset, callback_offset
    return None


def registrations(callbacks, flow, report, base, allowed, writable):
    refs = {row["store"]["address"]: row for row in report.get("entry_evidence", ())
            if row["kind"] == "scheduled_address_reference" and row.get("store")}
    for entry in sorted(callbacks.incoming.keys() & callbacks.bodies.keys()):
        insns = list(covered_instructions(callbacks.bodies[entry], flow.leaves.addresses, flow.walker.insns))
        writes = []
        hints = set()
        for insn in insns:
            if insn.mnemonic == "STW":
                _, dest = operands(insn)
                if (address := MEMORY.fullmatch(dest)) and (delta := displacement(dest, address[2], 4)) is not None:
                    writes.append(insn)
                    hints.add((base - delta) & 0xffff)
        if not any(insn.mnemonic in {"MVK", "MVKL"} and (imm := REGISTER_IMMEDIATE.fullmatch(insn.operands))
                   and int(imm[1], 0) & 0xffff in hints for insn in insns):
            continue
        if any(op.mnemonic == "MVC" and operands(op)[-1] == "AMR" for op in insns):
            continue
        registrar = RegisterFlow(flow.walker, entry, flow.values, {op.predicate.lstrip("!") for op in insns if op.predicated})
        registrar.eabi_linear = True
        for store in writes:
            source, dest = operands(store)
            active = registrar.active_states(store)
            memory = registrar.memory(store.address, dest, 4, active)
            value = registrar.read(store.address, source, active)
            shape = registration_shape(memory, value, base)
            if not shape:
                continue
            param, index_offset, target_offset = shape
            for call in callbacks.incoming[entry]:
                caller = flow.walker.insns[call["address"]]
                if call["link"] != "B3" or len(owners := callbacks.owners[caller.address]) != 1:
                    continue
                params = stack_argument(caller, param, flow.values)
                if not params:
                    continue
                origin = RegisterFlow(flow.walker, next(iter(owners)), flow.values)
                index = stack_field(caller, params["offset"] + index_offset, 4, flow.values, refs, origin, writable)
                target = stack_field(caller, params["offset"] + target_offset, 4, flow.values, refs, origin, writable)
                if index and index["word"] in allowed and target and target["word"] in flow.walker.roots:
                    yield {"entry": entry, "store": {**site(store), "predicate": store.predicate},
                           "source_register": source, "memory": memory, "value": value, "params": params,
                           "caller": {**site(caller), "link": call["link"]}, "index": index, "target": target,
                           "slot": base + index["word"] * 4}


def cursor_callback(flow, callbacks, writers, report, writable, terminal=()):
    if not writers or len(writers) < 2:
        return None
    registers, origins = set(), set()
    for load, states in writers.items():
        if not load or load.mnemonic != "LDW" or not (operand := MEMORY.fullmatch(operands(load)[0])):
            return None
        register = operand[2]
        if displacement(operands(load)[0], register, 4) != 0:
            return None
        registers.add(register)
        origins.update(states)
    if len(registers) != 1:
        return None
    register, = registers
    if register not in SAVED_ADDRESS or any(register_writer(insn, register) for insn in flow.buffered):
        return None
    definitions = flow.reaching(origins, register)
    if not definitions or len(definitions) != 2:
        return None
    steps = [writer for writer in definitions if increment_amount(writer, register) == 4]
    if len(steps) != 1:
        return None
    increment, = steps
    seed, = definitions.keys() - {increment}
    prior = flow.reaching(definitions[increment], register)
    if not prior or not prior.keys() <= definitions.keys():
        return None
    seed_value = flow.resolve(seed, definitions[seed], register, 12)
    if not (group := cursor_group(seed_value)):
        return None
    base, parameter, span = group
    local = reached_loads(flow, register, seed, increment, writers, span // 4)
    reader = defaultdict(list)
    for call in callbacks.incoming.get(flow.root.pc, ()):
        if call["link"] != "B3" or len(owners := callbacks.owners[call["address"]]) != 1:
            continue
        caller = flow.walker.insns[call["address"]]
        origin = RegisterFlow(flow.walker, next(iter(owners)), flow.values)
        selector = origin.call_argument(caller, parameter)
        n = number(selector)
        if n is None or not any(lo <= base + n * span < base + (n + 1) * span <= hi for lo, hi in writable):
            continue
        for index, loads in local.items():
            reader[n * (span // 4) + index].append({"caller": {**site(caller), "link": call["link"]},
                                                     "selector": selector, "index": index,
                                                     "loads": [{**site(load), "predicate": load.predicate}
                                                               for load in sorted(loads, key=lambda op: op.address)]})
    contexts = [{"registration": row, "dispatches": reader[row["index"]["word"]]}
                for row in registrations(callbacks, flow, report, base, reader, writable)]
    if contexts:
        result = {"base": base, "span": span, "register": register, "parameter": parameter, "seed": seed_value,
                  "increment": {**site(increment), "predicate": increment.predicate}, "contexts": contexts}
        if argument := paired_argument(flow, register, seed, increment, writers, terminal):
            result["argument_table"] = argument
        return result
    return None
