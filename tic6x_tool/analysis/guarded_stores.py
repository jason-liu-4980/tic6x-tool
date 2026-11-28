# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Recover caller parameters that bypass indexed object-field writes."""

from collections import defaultdict

from tic6x_tool.analysis.candidates import BRANCH_TARGET
from tic6x_tool.analysis.pointer_origins import CallbackFlow, site
from tic6x_tool.analysis.register_branches import LeafProofs
from tic6x_tool.analysis.registry_callbacks import (ADDRESS_SCALES, RegisterFlow, covered_instructions, field_offset, number, operands,
                                operation_word, stack_argument, stack_field)
from tic6x_tool.analysis.rom_dispatch import MEMORY
from tic6x_tool.analysis.startup_pointers import untaken_predecessors


def predicate_field(value):
    if not value or number(value) is not None:
        return None
    if value["kind"] == "load" and value["base"]["kind"] == "argument":
        offset = field_offset(value)
        if offset is not None:
            return value["base"]["register"], offset, value["width"]
    operation = value.get("operation", {})
    if operation.get("mnemonic") not in {"AND", "OR", "XOR", "CMPEQ"}:
        return None
    fields = {predicate_field(arg) for arg in operation["values"] if isinstance(arg, dict) and number(arg) is None}
    if len(fields) == 1:
        return next(iter(fields))
    return None


def predicate_word(value, word):
    if isinstance(value, int):
        return value
    if (constant := number(value)) is not None:
        return constant
    if value["kind"] == "load":
        bits = value["width"] * 8
        sign = 1 << (bits - 1)
        return (word ^ sign) - sign if value["site"]["mnemonic"] in {"LDB", "LDH"} else word
    op = value["operation"]
    return operation_word(op["mnemonic"], [predicate_word(arg, word) for arg in op["values"]])


def indexed_object_store(memory, value):
    if not memory or not value or value["kind"] != "load" or value["width"] != 4 or value["base"]["kind"] != "argument":
        return False
    op = memory["base"].get("operation", {})
    if op.get("mnemonic") not in ADDRESS_SCALES or field_offset(memory) is None:
        return False
    base, index = op["values"]
    return (isinstance(base, dict) and base["kind"] == "load" and base["base"]["kind"] == "argument"
            and isinstance(index, dict) and index["kind"] == "argument")


def guarded_parameter_stores(walker, functions, values, report, software, writable):
    callers = CallbackFlow(walker, functions, values, report)
    leaves = LeafProofs(walker, values, functions, report, software)
    stubs = {row["sequence"][0]["address"]: row["address"] for row in report.get("entry_evidence", ())
             if row["kind"] == "register_jump" and row["register"] != "B3"}
    incoming = defaultdict(list)
    for target, sites in callers.incoming.items():
        for call in sites:
            if call["link"] == "B3":
                incoming[stubs.get(target, target)].append((target, call))
    refs = {row["store"]["address"]: row for row in report.get("entry_evidence", ())
            if row["kind"] == "scheduled_address_reference" and row.get("store")}
    result = []
    for entry in sorted(incoming.keys() & callers.bodies.keys()):
        body = callers.bodies[entry]
        insns = list(covered_instructions(body, leaves.addresses, walker.insns))
        if not any(insn.mnemonic in {"LDBU", "LDHU"} for insn in insns):
            continue
        guards = [(insn, int(target[1], 16)) for insn in insns if insn.predicated and insn.mnemonic in {"B", "BNOP"}
                  and (target := BRANCH_TARGET.search(insn.operands)) and int(target[1], 16) > insn.address]
        if not guards:
            continue
        stores = []
        for insn in insns:
            if insn.mnemonic != "STW" or not (memory := MEMORY.fullmatch(operands(insn)[1])):
                continue
            index = values.indices[insn.address]
            if any(op.mnemonic in ADDRESS_SCALES and operands(op)[-1] == memory[2]
                   for packet in values.packets[max(0, index - 8):index] for op in packet):
                stores.append(insn)
        if not stores:
            continue
        flow = leaves.flow(body, None, None)
        found = {}
        for store in stores:
            source, dest = operands(store)
            states = flow.active_states(store)
            memory = flow.memory(store.address, dest, 4, states)
            value = flow.read(store.address, source, states)
            if not indexed_object_store(memory, value):
                continue
            for branch, target in reversed(guards):
                if not branch.address < store.address < target or not (anchors := untaken_predecessors(flow, states, branch)):
                    continue
                condition = flow.read(branch.address, branch.predicate.lstrip("!"), anchors)
                field = predicate_field(condition)
                if not field or field[0] != value["base"]["register"]:
                    continue
                key = branch.address, field
                if key not in found:
                    contexts = []
                    param, offset, width = field
                    for destination, call in incoming[entry]:
                        caller = walker.insns[call["address"]]
                        if len(owners := callers.owners[caller.address]) != 1:
                            continue
                        params = stack_argument(caller, param, values)
                        if not params:
                            continue
                        origin = RegisterFlow(walker, next(iter(owners)), values)
                        word = stack_field(caller, params["offset"] + offset, width, values, refs, origin, writable)
                        if word and bool(predicate_word(condition, word["word"])) != branch.predicate.startswith("!"):
                            contexts.append({"caller": site(caller), "destination": destination, "params": params, "word": word})
                    found[key] = {"entry": entry, "branch": {**site(branch), "predicate": branch.predicate, "target": target},
                                  "condition": condition, "known_callers": len(incoming[entry]), "contexts": contexts, "stores": []}
                row = found[key]
                if row["condition"] == condition and row["contexts"]:
                    row["stores"].append({**site(store), "predicate": store.predicate, "source_register": source,
                                          "memory": memory, "value": value})
                    break
        result.extend(row for row in found.values() if row["stores"])
    return result
