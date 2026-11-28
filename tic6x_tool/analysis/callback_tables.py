# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Associate fixed and indexed callback slots with direct registration calls."""

from collections import defaultdict

from tic6x_tool.analysis.candidates import REGISTER_IMMEDIATE, WORD_MASK
from tic6x_tool.analysis.pointer_origins import register_call_sites, site
from tic6x_tool.analysis.registry_callbacks import ADDRESS_SCALES, RegisterFlow, covered_instructions, field_offset, number, operands


def address_terms(value):
    word = number(value)
    if word is not None:
        return word, None
    op = value.get("operation", {})
    if op.get("mnemonic") in ADDRESS_SCALES:
        source, delta = op["values"]
        offset = delta if isinstance(delta, int) else number(delta)
        terms = address_terms(source)
        if terms is None or offset is None:
            return None
        base, index = terms
        return (base + ADDRESS_SCALES[op["mnemonic"]] * offset) & WORD_MASK, index
    if op.get("mnemonic") != "ADD":
        return 0, value
    terms = [(arg, None) if isinstance(arg, int) else address_terms(arg) for arg in op["values"]]
    if any(term is None for term in terms):
        return None
    (left, first), (right, second) = terms
    return None if first and second else ((left + right) & WORD_MASK, first or second)


def slot_expression(memory):
    """Return a fixed byte base and an optional scaled index expression."""
    terms = address_terms(memory["base"])
    if terms is None:
        return None
    base, index = terms
    offset = field_offset(memory)
    if offset is not None:
        return (base + offset) & WORD_MASK, index, 1
    if not index and memory.get("index"):
        return base, memory["index"], memory["scale"]
    return None


def argument_field(memory):
    terms = slot_expression(memory)
    if terms and (index := terms[1]) and index["kind"] == "argument" and terms[2] == 1:
        return {"parameter": index["register"], "offset": terms[0]}
    return None


def dispatch_extent(memory):
    terms = slot_expression(memory)
    if terms is None:
        return None
    base, index, scale = terms
    if not index:
        return base, 1, 0
    op = index.get("operation", {})
    mnemonic = op.get("mnemonic")
    left = right = 0
    if mnemonic in {"SHL", "EXTU"}:
        index, left, *tail = op["values"]
        right = tail[0] if tail else 0
        if left < right:
            return None
        op = index.get("operation", {})
    if op.get("mnemonic") == "SHRU":
        bits = 32 - op["values"][1]
        stride = scale << (left - right)
        if bits + left <= 32 and stride == 4:
            return base, 1 << bits, stride
    return None


def registration_selector(memory, base, stride):
    terms = slot_expression(memory)
    if terms is None or terms[0] != base:
        return None
    _, index, scale = terms
    if not index:
        return {} if stride == 0 else None
    op = index.get("operation", {})
    if op.get("mnemonic") == "SHL":
        index, shift = op["values"]
        scale <<= shift
    if index["kind"] == "argument" and scale == stride:
        return {"selector_register": index["register"]}
    return None


def read_hints(value):
    if value.get("definition") and len(value["definition"]["definition"]) == 2:
        yield value["value"] & 0xffff
    for child in (*value.get("alternatives", ()), *value.get("operation", {}).get("values", ())):
        if isinstance(child, dict):
            yield from read_hints(child)


def callback_tables(walker, functions, values, report, writable):
    addresses = sorted(walker.insns)
    by_entry = {row["entry"]: row for row in functions}
    unresolved = register_call_sites(report, functions)
    direct_calls = defaultdict(list)
    owners = defaultdict(set)
    flows = {}

    def flow(entry, observe=()):
        key = entry, observe
        if key not in flows:
            flows[key] = RegisterFlow(walker, entry, values, observe)
        return flows[key]

    for candidate in report["candidates"]:
        for call in candidate["call_sites"]:
            if call["mnemonic"] == "CALLP":
                direct_calls[candidate["address"]].append(call)
    for body in functions:
        for edge in body["transfers"]:
            if edge["kind"] == "call":
                owners[edge["address"]].add(body["entry"])

    stores = defaultdict(list)
    for entry in direct_calls.keys() & by_entry.keys():
        insns = list(covered_instructions(by_entry[entry], addresses, walker.insns))
        writes = [insn for insn in insns if insn.mnemonic == "STW"]
        if not writes:
            continue
        hints = {int(match[1], 0) & 0xffff for insn in insns if insn.mnemonic in {"MVK", "MVKL"}
                 if (match := REGISTER_IMMEDIATE.fullmatch(insn.operands))}
        for hint in hints:
            stores[hint].append((entry, writes))

    results = []
    for address, call in sorted(unresolved.items()):
        branch = walker.insns[address]
        for entry in sorted(owners[address]):
            reader = flow(entry)
            load = reader.read(address, call["target_register"], reader.active_states(branch))
            if not load or load["kind"] != "load" or load["width"] != 4:
                continue
            extent = dispatch_extent(load)
            if not extent:
                continue
            base, count, stride = extent
            if base % 4 or not any(start <= base and base + count * 4 <= end for start, end in writable):
                continue
            registrations = []
            hints = {base & 0xffff, *read_hints(load["base"])}
            candidates = {writer: writes for hint in hints for writer, writes in stores[hint]}
            for writer, writes in sorted(candidates.items()):
                for store in writes:
                    observe = (store.predicate.lstrip("!"),) if store.predicated else ()
                    registrar = flow(writer, observe)
                    active = registrar.active_states(store)
                    src, dest = operands(store)
                    memory = registrar.memory(store.address, dest, 4, active)
                    selector = registration_selector(memory, base, stride) if memory else None
                    if selector is None:
                        continue
                    value = registrar.read(store.address, src, active)
                    if not value or value["kind"] != "argument":
                        continue
                    contexts = []
                    for call in direct_calls[writer]:
                        entries = owners[call["address"]]
                        if len(entries) != 1:
                            continue
                        caller = walker.insns[call["address"]]
                        origin = flow(next(iter(entries)))
                        target = origin.call_argument(caller, value["register"])
                        if number(target) not in walker.insns:
                            continue
                        index = (origin.call_argument(caller, selector["selector_register"])
                                 if selector else None)
                        client = number(index) if selector else 0
                        if client is None or not 0 <= client < count:
                            continue
                        contexts.append({"caller": {**site(caller), "link": call["link"]}, "target": target,
                                         "slot": base + stride * client, **({"selector": index} if selector else {})})
                    if contexts:
                        registrations.append({"entry": writer, "store": site(store), "predicate": store.predicate,
                                              "memory": memory, "source_register": src, "value": value,
                                              **selector, "contexts": contexts})
            if registrations:
                results.append({"address": address, "entry": entry, "base": base, "count": count,
                                "stride": stride, "load": load, "registrations": registrations})
    return results
