# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Evidence for writes to callback slots and callbacks passed by direct callers."""

import re
from collections import defaultdict

from tic6x_tool.analysis.candidates import (FLOW, REGISTER_COPY, REGISTER_IMMEDIATE, WORD_MASK, address_references, local_writer,
                            pending_switch_writes, scheduled_register_write)

FIXED_ADDRESS = re.compile(r"\*([+-]?)([AB]\d+)(?:\[(0x[0-9a-f]+|\d+)\]|\((0x[0-9a-f]+|\d+)\))?",
                           re.IGNORECASE)
STORE_WIDTHS = {"STB": 1, "STH": 2, "STW": 4, "STNW": 4, "STDW": 8, "STNDW": 8}
SAVED = {f"{side}{index}" for side in "AB" for index in range(10, 14)} | {"A14", "A15"}
ARGUMENTS = {f"{side}{index}" for side in "AB" for index in range(4, 14, 2)}


def site(insn):
    return {"address": insn.address, "size": insn.size, "mnemonic": insn.mnemonic}


def register_call_sites(report, functions):
    sites = {row["address"]: row for body in functions for row in body["path_calls"] if row["target"] is None}
    sites.update((row["address"], row) for row in report.get("unresolved_register_calls", ()))
    return sites


def register_access(register):
    return re.compile(rf"\b{register}\b", re.IGNORECASE)


class LocalValues:
    def __init__(self, packets, headers, entries):
        self.packets = packets
        self.headers = headers
        self.entries = entries
        self.indices = {insn.address: index for index, packet in enumerate(packets) for insn in packet}
        self.definitions = {row["sequence"][1]["address"]: row for row in
                            address_references(packets, headers, range(1 << 32), (), entries)}

    def writer(self, consumer, register, *, include_packet=False):
        index = self.indices[consumer.address]
        access = register_access(register)
        coissued = ([insn for insn in self.packets[index] if scheduled_register_write(insn, register, access)]
                    if include_packet else [])
        if coissued:
            if len(coissued) != 1 or any(insn.address in self.entries for insn in self.packets[index][1:]):
                return None
            writer = coissued[0]
        else:
            result = local_writer(consumer, register, self.packets, index, self.headers, self.entries,
                                  allow_writer_entry=True, lookback=16, trace_call=True)
            if not result:
                return None
            writer, _ = result
        if writer.predicated:
            return None
        definition = self.definitions.get(writer.address)
        first = definition["sequence"][0]["address"] if definition else writer.address
        if pending_switch_writes(self.packets, self.indices[first], self.headers, frozenset(), access):
            return None
        return writer

    def value(self, consumer, register, *, include_packet=False, copies_left=3):
        writer = self.writer(consumer, register, include_packet=include_packet)
        if not writer:
            return None
        definition = self.definitions.get(writer.address)
        if definition and definition["register"] == register and not definition.get("predicate"):
            return {"register": register, "value": definition["address"], "definition": definition["sequence"]}
        if writer.mnemonic in {"MVK", "MVKL"}:
            immediate = REGISTER_IMMEDIATE.fullmatch(writer.operands)
            if immediate and immediate[2].upper() == register:
                return {"register": register, "value": int(immediate[1], 0) & WORD_MASK,
                        "definition": [site(writer)]}
        if writer.mnemonic == "MV" and copies_left:
            operand = REGISTER_COPY.fullmatch(writer.operands)
            if operand and operand[2].upper() == register:
                source = operand[1].upper()
                value = self.value(writer, source, copies_left=copies_left - 1)
                if value:
                    return {**value, "copies": [*value.get("copies", ()),
                                                {**site(writer), "source": source, "destination": register}]}
        return None

    def data_page(self, consumer, binding):
        if not binding:
            return None
        index = self.indices[consumer.address]
        access = register_access("B14")
        if any(scheduled_register_write(insn, "B14", access)
               for packet in self.packets[max(0, index - 20):index] for insn in packet):
            return None
        return {"register": "B14", "value": binding["address"], "definition": binding["sequence"],
                "source": "startup_dp"}


def slot_writes(packets, values, report, writable_ranges, heads, path_loads=()):
    slots = {}
    for call in report.get("unresolved_register_calls", ()):
        load = call.get("target_load")
        if not load:
            continue
        address = load["slot"]
        if not any(start <= address and address + 4 <= end for start, end in writable_ranges):
            continue
        row = slots.setdefault(address, {"slot": address, "call_sites": [], "writes": []})
        row["call_sites"].append(call["address"])
        if "initial_value" in call:
            row["initial_value"] = call["initial_value"]
    for proof in path_loads:
        address = proof["slot"]
        row = slots.setdefault(address, {"slot": address, "call_sites": [], "writes": []})
        row["call_sites"].append(proof["address"])
        row.setdefault("path_loads", []).append(proof)
    if not slots:
        return []
    for row in slots.values():
        row["call_sites"] = sorted(set(row["call_sites"]))
    for packet in packets:
        for insn in packet:
            width = STORE_WIDTHS.get(insn.mnemonic)
            if not width:
                continue
            src, _, operand = insn.operands.upper().replace(" ", "").partition(",")
            memory = FIXED_ADDRESS.fullmatch(operand)
            if not memory:
                continue
            sign, base, scaled, offset = memory.groups()
            displacement = (int(scaled, 0) * width if scaled else int(offset or "0", 0)) * (-1 if sign == "-" else 1)
            binding = values.value(insn, base)
            if binding is None and base == "B14":
                binding = values.data_page(insn, report.get("data_page"))
            if not binding:
                continue
            address = (binding["value"] + displacement) & WORD_MASK
            for slot, row in slots.items():
                start, end = max(address, slot), min(address + width, slot + 4)
                if start >= end:
                    continue
                write = {**site(insn), "address_written": address, "width": width, "displacement": displacement,
                         "base_register": base, "base": binding, "source_register": src, "predicate": insn.predicate,
                         "overlap": [start, end]}
                if width == 4:
                    value = values.value(insn, src)
                    if value:
                        write["value"] = value
                        if address == slot and value["value"] in heads:
                            write["code_target"] = value["value"]
                row["writes"].append(write)
    return [slots[address] for address in sorted(slots)]


def ancestors(starts, parents, excluded=frozenset()):
    visited = set()
    work = list(starts)
    while work:
        state = work.pop()
        if state not in visited and state not in excluded:
            visited.add(state)
            work.extend(parents[state])
    return visited


def writes(insn, register):
    return (insn.mnemonic not in {"B", "BNOP", "BPOS"}
            and scheduled_register_write(insn, register, register_access(register)))


class PacketGraph:
    """Index the existing body walk's packet transitions for reaching-writer queries."""

    def __init__(self, walker, entry):
        self.walker = walker
        graph = {}
        walker.walk(entry, graph)
        self.root = next(iter(graph))
        self.parents = defaultdict(set)
        self.locations = defaultdict(set)
        for state, following in graph.items():
            for child in following:
                self.parents[child].add(state)
            for insn in walker.packets[state.pc]:
                self.locations[insn.address].add(state)

    def before(self, address):
        previous = {parent for state in self.locations[address] for parent in self.parents[state]}
        return {insn for state in ancestors(previous, self.parents) for insn in self.walker.packets[state.pc]}

    def dominates(self, writer, reader):
        return (self.locations[reader] and self.locations[writer]
                and self.root not in ancestors(self.locations[reader], self.parents, self.locations[writer]))


class CallbackFlow:
    def __init__(self, walker, functions, values, report, path_flow=None):
        self.walker = walker
        self.values = values
        self.bodies = {body["entry"]: body for body in functions}
        self.calls = {entry: {edge["address"]: edge["target"] for edge in body["transfers"]
                              if edge["kind"] == "call"} for entry, body in self.bodies.items()}
        self.incoming = {row["address"]: [call for call in row["call_sites"] if call["mnemonic"] == "CALLP"]
                         for row in report["candidates"]}
        self.owners = defaultdict(set)
        for entry, calls in self.calls.items():
            for address in calls:
                self.owners[address].add(entry)
        self.graphs = {}
        self.recipes = {}
        self.path_flow = path_flow

    def graph(self, entry):
        if entry not in self.graphs:
            self.graphs[entry] = PacketGraph(self.walker, entry)
        return self.graphs[entry]

    def argument_copy(self, entry, copy, register):
        operand = REGISTER_COPY.fullmatch(copy.operands) if copy.mnemonic == "MV" and not copy.predicated else None
        if not operand or operand[2].upper() != register:
            return None
        argument = operand[1].upper()
        if argument not in ARGUMENTS:
            return None
        prior = self.graph(entry).before(copy.address)
        if any(writes(insn, argument) for insn in prior):
            return None
        helpers = []
        for insn in sorted(prior, key=lambda op: op.address):
            if insn.address not in self.calls[entry] or argument in SAVED:
                continue
            target = self.calls[entry][insn.address]
            helper = self.bodies.get(target)
            if (not helper or target not in self.walker.alternate_returns or helper["issues"]
                    or any(edge["kind"] != "return" for edge in helper["transfers"])
                    or any(writes(op, argument) for start, end in helper["ranges"]
                           for addr, op in self.walker.insns.items() if start <= addr < end)):
                return None
            helpers.append({**site(insn), "target": target,
                            "return": site(self.walker.insns[self.walker.alternate_returns[target]])})
        return {"parameter": argument, "copy": site(copy), "preserving_helpers": helpers}

    def default_recipe(self, entry, reader, register, copy, competing):
        if len(competing) != 2:
            return None
        low, high = sorted(competing, key=lambda insn: insn.address)
        pair = self.values.definitions.get(high.address)
        copy_index, low_index, high_index = (self.values.indices[insn.address] for insn in (copy, low, high))
        if (not pair or pair["register"] != register or pair["address"] not in self.walker.insns
                or pair["sequence"][0]["address"] != low.address or not low.predicate
                or low.predicate != high.predicate or not copy_index < low_index < high_index):
            return None
        graph = self.graph(entry)
        if (not graph.dominates(copy.address, low.address) or not graph.dominates(low.address, high.address)
                or not graph.dominates(high.address, reader)):
            return None
        predicate = low.predicate.lstrip("!")
        selectors = {insn for insn in graph.before(low.address) if writes(insn, predicate)}
        if len(selectors) != 1:
            return None
        selector, = selectors
        selector_index = self.values.indices[selector.address]
        if (selector_index >= low_index or not graph.dominates(selector.address, low.address)
                or not graph.dominates(selector.address, high.address)):
            return None
        # Keep the predicated split constant and selector in one straight-line
        # setup so that the two halves cannot sample different loop iterations.
        first = min(copy_index, selector_index)
        if any(insn.mnemonic in FLOW for packet in self.values.packets[first:high_index + 1] for insn in packet):
            return None
        if pending_switch_writes(self.values.packets, selector_index,
                                 self.values.headers, frozenset(), register_access(predicate)):
            return None
        binding = self.argument_copy(entry, selector, predicate)
        if not binding:
            return None
        return {"predicate": low.predicate, "register": predicate, **binding,
                "constant": {"register": register, "value": pair["address"], "definition": pair["sequence"]}}

    def recipe(self, entry, reader, register):
        key = entry, reader, register
        if key not in self.recipes:
            self.recipes[key] = self.find_recipe(entry, reader, register)
        return self.recipes[key]

    def find_recipe(self, entry, reader, register):
        graph = self.graph(entry)
        writers = {insn for insn in graph.before(reader) if writes(insn, register)}
        unconditional = {insn for insn in writers if not insn.predicated}
        if len(unconditional) != 1:
            return None
        copy, = unconditional
        if self.values.indices[copy.address] == self.values.indices[reader] or not graph.dominates(copy.address, reader):
            return None
        binding = self.argument_copy(entry, copy, register)
        if not binding:
            return None
        competing = writers - {copy}
        if competing:
            default = self.default_recipe(entry, reader, register, copy, competing)
            if not default:
                return None
            binding["default"] = default
        return {"entry": entry, "register": register, **binding}

    def caller_argument(self, caller, parameter, active):
        insn = self.walker.insns[caller]
        literal = self.values.value(insn, parameter, include_packet=True)
        if literal and literal["value"] in self.walker.insns:
            yield literal["value"], [], {"argument": literal}
            return
        owners = self.owners[caller]
        if self.path_flow and len(owners) == 1:
            owner, = owners
            path = self.path_flow(owner)
            path.used_leaves.clear()
            value = path.call_argument(insn, parameter)
            if (not path.used_leaves and value and value["kind"] == "constant" and value["value"] in self.walker.roots
                    and (definition := value.get("definition")) and len(definition["definition"]) == 2):
                yield value["value"], [], {"argument": {**definition, "copies": value.get("copies", [])}}
                return
        writer = self.values.writer(insn, parameter, include_packet=True)
        operand = REGISTER_COPY.fullmatch(writer.operands) if writer and writer.mnemonic == "MV" else None
        if not operand or operand[2].upper() != parameter or len(owners) != 1:
            return
        register = operand[1].upper()
        if register not in SAVED:
            return
        owner, = owners
        for target, steps in self.resolve(owner, writer.address, register, active):
            yield target, steps, {"forward": {**site(writer), "source": register, "destination": parameter}}

    def selections(self, recipe, caller):
        default = recipe.get("default")
        if not default:
            yield False, {}
            return
        guard = self.values.value(self.walker.insns[caller], default["parameter"], include_packet=True)
        zero_selects_default = default["predicate"].startswith("!")
        for use_default in (False, True):
            zero = zero_selects_default == use_default
            if guard is None or (guard["value"] == 0) == zero:
                yield use_default, {"selection": {"default": use_default, "zero": zero,
                                                  **({"guard_value": guard} if guard else {})}}

    def resolve(self, entry, reader, register, active=frozenset()):
        if entry in active or len(active) >= 6:
            return
        recipe = self.recipe(entry, reader, register)
        if not recipe:
            return
        yield from self.resolve_recipe(recipe, active)

    def resolve_recipe(self, recipe, active=frozenset()):
        entry = recipe["entry"]
        for call in self.incoming.get(entry, ()):
            caller = call["address"]
            for use_default, selection in self.selections(recipe, caller):
                step = {**recipe, "caller": caller, **selection}
                if use_default:
                    yield recipe["default"]["constant"]["value"], [step]
                else:
                    for target, previous, binding in self.caller_argument(caller, recipe["parameter"], active | {entry}):
                        yield target, [*previous, {**step, **binding}]


def callback_contexts(walker, functions, values, report, path_flow=None):
    """Prove target values for known direct CALLP chains, including guarded defaults."""
    flow = CallbackFlow(walker, functions, values, report, path_flow)
    unresolved = {address: row["target_register"] for address, row in register_call_sites(report, functions).items()
                  if row["target_register"] in SAVED and not row.get("target_load")}
    results = []
    for entry, calls in flow.calls.items():
        if not flow.incoming.get(entry):
            continue
        for address in sorted(unresolved.keys() & calls.keys()):
            register = unresolved[address]
            contexts = [{"caller": steps[-1]["caller"], "target": target, "steps": steps,
                         **({"argument": steps[0]["argument"]} if len(steps) == 1 and "argument" in steps[0] else {})}
                        for target, steps in flow.resolve(entry, address, register)]
            if contexts:
                recipe = flow.recipe(entry, address, register)
                results.append({"address": address, **recipe, "known_direct_callers": len(flow.incoming[entry]),
                                "contexts": contexts})
    return results
