# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Evaluate bounded pointer chains against the executed ROM initialization records."""

from tic6x_tool.analysis.candidates import BRANCH_TARGET, WORD_MASK
from tic6x_tool.analysis.pointer_origins import site
from tic6x_tool.analysis.registry_callbacks import COMPARISONS, enabled, number, operation_word, signed_word
from tic6x_tool.analysis.rom_init import BOUND_NAMES, recover


def startup_memory(layout, report, traces, heads):
    metadata = report.get("rom_init") or {}
    if layout is None or "bounds" not in metadata:
        return ()
    calls = {(call["record"], call["run"], call["handler_index"]) for trace in traces if trace["status"] == "proved"
             for call in trace["invocations"]}
    if not calls:
        return ()
    bounds = tuple(metadata["bounds"][name] for name in BOUND_NAMES)
    decoded, memory = recover((*layout[:3], bounds), heads, ())
    initialized = {row["run"]: row["load"] for row in decoded.get("records", ()) if row["codec"]
                   and (row["load"], row["run"], row["handler_index"]) in calls}
    return [(start, data, initialized[start]) for start, data in memory if start in initialized]


def literal(value):
    return value if isinstance(value, int) else number(value)


def intersect_bounds(left, right):
    if left and right and (left["parameter"], left["signed"]) == (right["parameter"], right["signed"]):
        return {**left, "lower": max(left["lower"], right["lower"]), "upper": min(left["upper"], right["upper"])}
    return None


def bounded_parameter(value, positive):
    """Intersect integer comparisons with the same signedness and entry argument."""
    operation = value.get("operation", {})
    mnemonic = operation.get("mnemonic")
    if mnemonic == "AND" and positive:
        left, right = (bounded_parameter(part, True) if isinstance(part, dict) else None
                       for part in operation["values"])
        return intersect_bounds(left, right)
    if mnemonic == "XOR":
        left, right = operation["values"]
        if literal(left) == 1 and isinstance(right, dict):
            return bounded_parameter(right, not positive)
        if literal(right) == 1 and isinstance(left, dict):
            return bounded_parameter(left, not positive)
        return None
    if mnemonic not in COMPARISONS:
        return None
    left, right = operation["values"]
    less = mnemonic.startswith("CMPLT")
    if literal(left) is not None:
        left, right = right, left
        less = not less
    limit = literal(right)
    if not isinstance(left, dict) or left["kind"] != "argument" or limit is None:
        return None
    signed = not mnemonic.endswith("U")
    lower, upper = (-0x80000000, 0x7fffffff) if signed else (0, WORD_MASK)
    limit = signed_word(limit) if signed else limit & WORD_MASK
    if less == positive:
        upper = limit - int(positive)
    else:
        lower = limit + int(positive)
    return {"parameter": left["register"], "signed": signed, "lower": lower, "upper": upper}


def first_pointer_load(value):
    while value["base"]["kind"] == "load":
        value = value["base"]
    return value


def untaken_predecessors(flow, states, redirect):
    """Find a branch that every path to the load reached without taking it."""
    work, seen, anchors = list(states), set(), set()
    while work:
        state = work.pop()
        if state in seen:
            continue
        seen.add(state)
        if state == flow.root:
            return set()
        for parent, _, facts, _, _ in flow.schedule[state]:
            if redirect not in flow.walker.packets[parent.pc]:
                work.append(parent)
            elif enabled(redirect, facts) is not False:
                return set()
            else:
                anchors.add(parent)
    return anchors


def branch_guard_bounds(guard):
    bounds = bounded_parameter(guard["value"], guard["redirect"]["predicate"].startswith("!"))
    predicate = guard["value_predicate"]
    if not predicate:
        return bounds
    return intersect_bounds(bounds, bounded_parameter(guard["selector"], not predicate.startswith("!")))


def startup_call_context(flow, value, memory, entries):
    if not memory or not value or value["kind"] != "load" or value["base"]["kind"] != "load":
        return None
    load = flow.walker.insns[first_pointer_load(value)["site"]["address"]]
    states = flow.active_states(load)
    for address in sorted((address for address in flow.locations if address < load.address), reverse=True):
        redirect = flow.walker.insns[address]
        if not redirect.predicated or redirect.mnemonic not in {"B", "BNOP"}:
            continue
        target = BRANCH_TARGET.search(redirect.operands)
        if not target or not (anchors := untaken_predecessors(flow, states, redirect)):
            continue
        register = redirect.predicate.lstrip("!")
        writers = flow.reaching(anchors, register)
        if not writers or len(writers) != 1:
            continue
        (writer, origins), = writers.items()
        if writer is None or writer.address >= redirect.address or writer.mnemonic not in COMPARISONS:
            continue
        primary = flow.value_from_writers(writers, register)
        if not primary:
            continue
        guard = {"redirect": {**site(redirect), "predicate": redirect.predicate, "target": int(target[1], 16)},
                 "value": primary, "value_predicate": writer.predicate}
        if writer.predicated:
            selector = flow.read(writer.address, writer.predicate.lstrip("!"), origins)
            if not selector:
                continue
            guard["selector"] = selector
        bounds = branch_guard_bounds(guard)
        if bounds and (contexts := startup_targets(value, bounds, memory, entries)):
            return {"guard": {**guard, **bounds}, "contexts": contexts}
    return None


def startup_word(slot, memory):
    if slot % 4:
        return None
    for start, data, record in memory:
        if start <= slot and slot + 4 <= start + len(data):
            return {"slot": slot, "word": int.from_bytes(data[slot - start:slot - start + 4], "little"),
                    "record": record}
    return None


def startup_value(value, parameter, index, memory, reads):
    word = literal(value)
    if word is not None:
        return word
    if value["kind"] == "argument":
        return index & WORD_MASK if value["register"] == parameter else None
    if value["kind"] == "computed":
        op = value["operation"]
        words = [startup_value(arg, parameter, index, memory, reads) for arg in op["values"]]
        return None if None in words else operation_word(op["mnemonic"], words)
    if value["kind"] != "load" or value["site"]["mnemonic"] != "LDW" or value["width"] != 4:
        return None
    base = startup_value(value["base"], parameter, index, memory, reads)
    if base is None or (not base and value["base"]["kind"] == "load"):
        return None
    if "index_register" in value:
        offset = startup_value(value["index"], parameter, index, memory, reads) if value["index"] else None
        if offset is None:
            return None
        offset *= value["scale"]
    else:
        offset = value["displacement"]
    slot = (base + offset) & WORD_MASK
    if word := startup_word(slot, memory):
        reads.append({**word, "load": value["site"]["address"]})
        return word["word"]
    return None


def startup_targets(value, bounds, memory, entries):
    start, end = bounds["lower"], bounds["upper"]
    if not 0 <= end - start < 256:
        return []
    result = []
    for index in range(start, end + 1):
        reads = []
        target = startup_value(value, bounds["parameter"], index, memory, reads)
        if target in entries and len(reads) >= 2:
            result.append({"index": index, "reads": reads, "target": target})
    return result
