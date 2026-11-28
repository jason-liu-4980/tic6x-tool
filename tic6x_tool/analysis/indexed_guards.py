# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Prove the index range and same-slot null test of a register call."""

from collections import defaultdict

from tic6x_tool.analysis.candidates import REGISTER
from tic6x_tool.analysis.cursor_callbacks import increment_amount
from tic6x_tool.analysis.pointer_origins import site
from tic6x_tool.analysis.register_branches import LeafProofs
from tic6x_tool.analysis.registry_callbacks import (ADDRESS_SCALES, CIRCULAR_BASES, SAVED_ADDRESS, covered_instructions, displacement, enabled,
                                field_offset, number, operands, register_writer)
from tic6x_tool.analysis.rom_dispatch import MEMORY
from tic6x_tool.analysis.startup_guards import guard_anchor
from tic6x_tool.analysis.startup_pointers import startup_word


def single_writer(flow, states, register):
    writers = flow.reaching(states, register)
    if writers and len(writers) == 1:
        return next(iter(writers.items()))
    return None, set()


def indexed_load(flow, writers):
    if not writers or len(writers) != 1:
        return None
    load, states = next(iter(writers.items()))
    if not load or load.mnemonic != "LDW" or not (address := MEMORY.fullmatch(operands(load)[0])):
        return None
    base = address[2]
    offset = displacement(operands(load)[0], base, 4)
    if offset is None or (base in CIRCULAR_BASES and offset):
        return None
    add, origins = single_writer(flow, states, base)
    if not add or add.mnemonic not in ADDRESS_SCALES:
        return None
    table, index, _ = operands(add)
    if not REGISTER.fullmatch(index) or table in CIRCULAR_BASES:
        return None
    field = flow.read(add.address, table, origins)
    if (not field or field["kind"] != "load" or field["width"] != 4 or field["base"]["kind"] != "argument"
            or field_offset(field) is None or (field["base_register"] in CIRCULAR_BASES and field_offset(field))):
        return None
    return ({"load": {**site(load), "predicate": load.predicate}, "base_register": base, "offset": offset,
             "address": {**site(add), "predicate": add.predicate}, "table_register": table, "index_register": index,
             "table_field": field}, add, origins)


def unchanged_between(flow, first, states, registers):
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
            if kind == "call_return" or any(enabled(insn, facts) is not False and any(
                    register_writer(insn, reg) for reg in registers) for insn in packet):
                return False
            if first in packet and enabled(first, facts) is True:
                anchored = True
            else:
                work.append(parent)
    return anchored


def bounds_at_branch(flow, branch, index):
    states = flow.locations[branch.address]
    predicate = branch.predicate.lstrip("!")
    writer, origins = single_writer(flow, states, predicate)
    if not writer:
        return
    if writer.mnemonic == "OR":
        merge = {**site(writer), "operands": operands(writer), "predicate": writer.predicate}
        candidates = [(src, *single_writer(flow, origins, src)) for src in operands(writer)[:2] if REGISTER.fullmatch(src)]
    else:
        merge = None
        candidates = [(predicate, writer, origins)]
    for register, compare, inputs in candidates:
        if not compare or compare.mnemonic not in {"CMPGTU", "CMPLTU"}:
            continue
        args = operands(compare)
        left, right = args[:2] if compare.mnemonic == "CMPGTU" else args[1::-1]
        if left != index:
            continue
        literal = flow.read(compare.address, right, inputs) if REGISTER.fullmatch(right) else int(right, 0)
        limit = literal if isinstance(literal, int) else number(literal)
        if limit is None or not 0 <= limit < 256:
            continue
        start, end = flow.values.indices[compare.address], flow.values.indices[branch.address]
        packets = flow.values.packets[start:end + 1]
        if (not 0 < end - start <= 3 or not guard_anchor(flow, states, packets[0][0].address, packets[-1][0].address, linear=True)
                or any(register_writer(insn, index) for packet in packets for insn in packet)):
            continue
        yield {"branch": {**site(branch), "predicate": branch.predicate},
               "compare": {**site(compare), "operands": args, "predicate": compare.predicate},
               "comparison_register": register, "merge": merge, "limit": limit, "limit_value": literal}


def bounded_indices(flow, load_states, index, seed, increment, bound):
    successors = defaultdict(set)
    for child, predecessors in flow.schedule.items():
        for parent, _, facts, kind, _ in predecessors:
            successors[parent].add((child, facts, kind))
    work, seen, indices = [(flow.root, None)], set(), set()
    limit, branch = bound["limit"], flow.walker.insns[bound["branch"]["address"]]
    while work:
        state, value = work.pop()
        if (state, value) in seen:
            continue
        seen.add((state, value))
        if state in load_states:
            if value is None or value > limit:
                return None
            indices.add(value)
        packet = flow.walker.packets[state.pc]
        for child, facts, kind in successors[state]:
            if branch in packet and value is not None and value > limit and dict(facts).get(branch.predicate.lstrip("!")) is False:
                continue
            writes = [insn for insn in packet if register_writer(insn, index) and enabled(insn, facts) is not False]
            following = value
            if kind == "call_return" and index not in SAVED_ADDRESS:
                following = None
            elif len(writes) == 1 and enabled(writes[0], facts) is True and writes[0] == seed:
                following = 0
            elif len(writes) == 1 and enabled(writes[0], facts) is True and writes[0] == increment and value is not None:
                if value == limit + 1:
                    work.append((child, 0))
                following = min(value + 1, limit + 1)
            elif writes:
                following = None
            work.append((child, following))
    return sorted(indices)


def indexed_null_guard(flow, branch, issuers, writers):
    predicate = branch.predicate
    if not predicate or predicate.startswith("!") or any(issue["kind"] == "software_pipeline" for issue in flow.body["issues"]):
        return None
    target = indexed_load(flow, writers)
    test = indexed_load(flow, flow.reaching(issuers, predicate)) if target else None
    if not test:
        return None
    tested, test_add, test_states = test
    called, call_add, call_states = target
    keys = ("table_field", "table_register", "index_register", "offset")
    index = tested["index_register"]
    test_load = flow.walker.insns[tested["load"]["address"]]
    registers = tested["table_register"], index
    if (test_add.address >= call_add.address or test_add.mnemonic != call_add.mnemonic
            or any(tested[key] != called[key] for key in keys)
            or not unchanged_between(flow, test_add, call_states, registers)
            or not unchanged_between(flow, test_load, call_states, registers)):
        return None
    definitions = flow.reaching(test_states, index)
    if not definitions or len(definitions) != 2:
        return None
    steps = [writer for writer in definitions if increment_amount(writer, index) == 1]
    if len(steps) != 1:
        return None
    increment, = steps
    seed, = definitions.keys() - {increment}
    seed_value = flow.resolve(seed, definitions[seed], index, 12)
    if number(seed_value) != 0:
        return None
    for address in sorted(flow.locations):
        redirect = flow.walker.insns[address]
        if not redirect.predicated or redirect.mnemonic not in {"B", "BNOP"}:
            continue
        for bound in bounds_at_branch(flow, redirect, index):
            if indices := bounded_indices(flow, test_states | call_states, index, seed, increment, bound):
                return {"branch": {**site(branch), "predicate": predicate}, "test": tested, "target": called,
                        "stride": ADDRESS_SCALES[test_add.mnemonic], "indices": indices, "bound": bound,
                        "seed": seed_value, "increment": {**site(increment), "predicate": increment.predicate}}
    return None


def zero_table(row, base, initial):
    slots = [base + row["stride"] * index + row["test"]["offset"] for index in row["indices"]]
    words = [startup_word(slot, initial) for slot in slots]
    if not words or any(not word or word["word"] != 0 for word in words):
        return None
    records = {word["record"] for word in words}
    if len(records) == 1:
        return {"base": base, "record": next(iter(records)), "words": len(words)}
    return None


def attach_published_tables(walker, functions, values, report, software, guards, initial):
    if not guards or not initial:
        return
    leaves = LeafProofs(walker, values, functions, report, software)
    refs = defaultdict(set)
    for row in report.get("entry_evidence", ()):
        if row["kind"] in {"address_reference", "scheduled_address_reference"}:
            refs[row["address"]].add(row["sequence"][0]["address"])
    for body in functions:
        matched = []
        for row in guards:
            reference = next((address for address in sorted(refs[row["entry"]])
                              if any(start <= address < end for start, end in body["ranges"])), None)
            if reference is not None:
                matched.append((row, reference))
        if not matched:
            continue
        insns = list(covered_instructions(body, leaves.addresses, walker.insns))
        if any(op.mnemonic == "MVC" and operands(op)[-1] == "AMR" for op in insns):
            continue
        flow = leaves.flow(body, None, None)
        for store in (op for op in insns if op.mnemonic == "STW"):
            src, dest = operands(store)
            states = flow.active_states(store)
            value = flow.read(store.address, src, states)
            base = number(value)
            if base is None or not any(start <= base < start + len(data) for start, data, _ in initial):
                continue
            memory = flow.memory(store.address, dest, 4, states)
            offset = field_offset(memory) if memory else None
            if offset is None:
                continue
            for row, reference in matched:
                if offset == field_offset(row["test"]["table_field"]) and (table := zero_table(row, base, initial)):
                    row.setdefault("published_zero_tables", []).append({**table, "entry": body["entry"], "reference": reference,
                        "store": {**site(store), "predicate": store.predicate}, "memory": memory,
                        "source_register": src, "value": value})
