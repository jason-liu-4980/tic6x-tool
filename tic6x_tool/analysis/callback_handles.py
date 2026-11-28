# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Connect callback-table arguments to a matching initialized handle slot."""

from tic6x_tool.analysis.candidates import WORD_MASK, after
from tic6x_tool.analysis.cursor_callbacks import registration_shape
from tic6x_tool.analysis.pointer_origins import site
from tic6x_tool.analysis.register_branches import LeafProofs
from tic6x_tool.analysis.registry_callbacks import RegisterFlow, covered_instructions, field_offset, number, operands, stack_argument, stack_field


def object_slot(value):
    """Normalize loads of the same pointer slot even when issued at different sites."""
    if not value or value["kind"] != "load" or value["width"] != 4 or (offset := field_offset(value)) is None:
        return None
    base = value["base"]
    if (word := number(base)) is not None:
        return (word + offset) & WORD_MASK, None
    operation = base.get("operation", {})
    if operation.get("mnemonic") != "ADDAW":
        return None
    anchor, index = operation["values"]
    if number(anchor) is not None and isinstance(index, dict) and index["kind"] == "argument":
        return (number(anchor) + offset) & WORD_MASK, index["register"]
    return None


def companion_registration(walker, values, leaves, cursor, registration):
    entry = registration["entry"]
    published = walker.insns[registration["store"]["address"]]
    store = walker.insns.get(after(published, walker.headers))
    if (not store or store.mnemonic != "STW" or store.predicated or published.predicated
            or not any(lo <= store.address < hi for lo, hi in leaves.bodies[entry]["ranges"])):
        return None
    body = leaves.bodies[entry]
    insns = list(covered_instructions(body, leaves.addresses, walker.insns))
    if any(insn.mnemonic == "MVC" and operands(insn)[-1] == "AMR" for insn in insns):
        return None
    flow = RegisterFlow(walker, entry, values, {insn.predicate.lstrip("!") for insn in insns if insn.predicated})
    flow.eabi_linear = True
    src, dst = operands(store)
    states = flow.active_states(store)
    memory = flow.memory(store.address, dst, 4, states)
    value = flow.read(store.address, src, states)
    callback_shape = registration_shape(registration["memory"], registration["value"], cursor["base"])
    argument_shape = registration_shape(memory, value, cursor["argument_table"]["base"])
    if (not callback_shape or not argument_shape or callback_shape[:2] != argument_shape[:2]
            or callback_shape[2] == argument_shape[2] or memory["base"] != registration["memory"]["base"]
            or not flow.dominates(published.address, store.address)):
        return None
    return {"entry": entry, "callback_store": published.address, "argument_store": site(store),
            "source_register": src, "memory": memory, "value": value}, callback_shape, argument_shape


def registration_fields(caller, target, callback_shape, argument_shape, values, refs, origin, writable):
    params = stack_argument(caller, callback_shape[0], values)
    if not params:
        return None
    callback = stack_field(caller, params["offset"] + callback_shape[2], 4, values, refs, origin,
                           writable, lookback=32)
    if not callback or callback.get("word") != target:
        return None
    handle = stack_field(caller, params["offset"] + argument_shape[2], 4, values, refs, origin,
                         writable, lookback=32, load_provenance=True)
    if handle and handle.get("provenance"):
        return params, callback, handle
    return None


def attach_callback_handles(walker, functions, values, report, software, cursor_calls, guards, writable):
    routes = [cursor for cursor in cursor_calls if cursor.get("argument_table")]
    if not routes or not any(row.get("published_zero_tables") for row in guards):
        return
    leaves = LeafProofs(walker, values, functions, report, software)
    refs = {row["store"]["address"]: row for row in report.get("entry_evidence", ())
            if row["kind"] == "scheduled_address_reference" and row.get("store")}
    for cursor in routes:
        contracts = {(reg["entry"], reg["store"]["address"]): reg for reg in
                     (context["registration"] for context in cursor["contexts"])}
        for registration in contracts.values():
            if not (paired := companion_registration(walker, values, leaves, cursor, registration)):
                continue
            contract, callback_shape, argument_shape = paired
            for guard in guards:
                if guard["test"]["table_field"]["base"]["register"] != "A4":
                    continue
                for table in guard.get("published_zero_tables", ()):
                    if not (slot := object_slot(table["memory"]["base"])):
                        continue
                    body = leaves.bodies[table["entry"]]
                    callers = [edge["address"] for edge in body["transfers"] if edge["kind"] == "call"
                               and edge["target"] == contract["entry"] and edge["address"] > table["store"]["address"]]
                    if not callers:
                        continue
                    origin = RegisterFlow(walker, table["entry"], values)
                    for address in callers:
                        caller = walker.insns[address]
                        linked = leaves.calls.get(address)
                        if caller.mnemonic != "CALLP" or not linked or linked[:2] != (contract["entry"], "B3"):
                            continue
                        fields = registration_fields(caller, guard["entry"], callback_shape, argument_shape,
                                                     values, refs, origin, writable)
                        if not fields:
                            continue
                        params, callback, handle = fields
                        if object_slot(handle["provenance"]) != slot:
                            continue
                        guard.setdefault("handle_bindings", []).append({"dispatcher": cursor["address"],
                            "registration": contract, "publication": table["store"]["address"], "caller": site(caller),
                            "params": params, "callback": callback, "handle": handle})
