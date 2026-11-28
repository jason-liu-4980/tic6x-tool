# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Recover conditional callbacks published through indexed object tables."""

from bisect import bisect_left
from collections import defaultdict

from tic6x_tool.analysis.candidates import (FLOW, REGISTER, REGISTER_COPY, REGISTER_IMMEDIATE, WORD_MASK, after,
                            leaf_return_window, scheduled_register_write)
from tic6x_tool.analysis.pointer_origins import ARGUMENTS, SAVED, STORE_WIDTHS, register_access, register_call_sites, site, writes
from tic6x_tool.analysis.rom_dispatch import MEMORY

LOAD_WIDTHS = {"LDW": 4, "LDNW": 4, "LDHU": 2, "LDH": 2, "LDB": 1, "LDBU": 1, "LDDW": 8, "LDNDW": 8}
ADDRESS_SCALES = {"ADDAB": 1, "ADDAH": 2, "ADDAW": 4, "ADDAD": 8}
COMPARISONS = {"CMPGT", "CMPLT", "CMPGTU", "CMPLTU"}
VALUE_OPERATIONS = {"ADD", "SUB", "AND", "OR", "XOR", "SHL", "SHRU", "EXTU", "CMPEQ", "MPYLI"} | COMPARISONS | ADDRESS_SCALES.keys()
ONE_CYCLE = {"MV", "MVK", "MVKL", "MVKH", "MVC", "ADD", "SUB", "SUBAW", "ADDK", "CALLP", "ADDKPC", "BDEC",
             "AND", "ANDN", "OR", "XOR", "EXT", "EXTU", "SET", "CLR", "ZERO",
             "CMPEQ", "SHL", "SHR", "SHRU", "NEG", "SUBC", "LMBD", "NORM", "DADD",
             "CMPEQSP", "CMPGTSP", "CMPLTSP"} | COMPARISONS | ADDRESS_SCALES.keys()
MULTICYCLE = {"CMPEQDP": 2, "CMPGTDP": 2, "CMPLTDP": 2, "FADDSP": 3, "FSUBSP": 3,
              "INTSP": 4, "MPY32": 4, "MPYLI": 4}
SAVED_ADDRESS = SAVED | {"B14", "B15"}
CIRCULAR_BASES = {f"{side}{i}" for side in "AB" for i in range(4, 8)}
UNKNOWN_DELAY = 10


def constant(value):
    return {"kind": "constant", "value": value}


def argument(register):
    return {"kind": "argument", "register": register}


def number(value):
    return value["value"] if value and value["kind"] == "constant" else None


def operands(insn):
    return [part.strip().upper() for part in insn.operands.split(",")]


def register_writer(insn, register):
    if insn.mnemonic in {"MVC", "MPY32"} or insn.mnemonic in VALUE_OPERATIONS:
        return register in operands(insn)[-1].split(":")
    if insn.mnemonic in LOAD_WIDTHS:
        args = operands(insn)
        if len(args) == 2:
            address = MEMORY.fullmatch(args[0])
            if address:
                update = address[1] in {"++", "--"} or address[3] is not None
                return register in args[1].split(":") or (update and register == address[2])
    return writes(insn, register)


def delay(insn, register=None):
    if insn.mnemonic in LOAD_WIDTHS:
        # The load writes its updated address in E1 and the loaded data in E5.
        if register is not None and register not in operands(insn)[-1].split(":"):
            return 1
        return 5
    if insn.mnemonic in MULTICYCLE:
        return MULTICYCLE[insn.mnemonic]
    return 1 if insn.mnemonic in ONE_CYCLE or insn.mnemonic in STORE_WIDTHS else UNKNOWN_DELAY


def enabled(insn, facts):
    if not insn.predicated:
        return True
    value = dict(facts).get(insn.predicate.lstrip("!"))
    return None if value is None else value != insn.predicate.startswith("!")


class RegisterFlow:
    """Resolve an operand on the packet predecessors of a particular use."""

    def __init__(self, walker, entry, values, observe=(), exits=None, entry_link=None, call_exits=None):
        self.walker = walker
        self.values = values
        self.entry_link = entry_link
        self.entry_arguments = ARGUMENTS
        self.eabi_linear = False
        graph = {}
        self.schedule = defaultdict(set)
        self.body = walker.walk(entry, graph, self.schedule, observe, exits, call_exits)
        self.root = next(iter(graph))
        self.locations = defaultdict(set)
        for state in graph:
            for insn in walker.packets[state.pc]:
                self.locations[insn.address].add(state)

    def recent_write(self, state, register, remaining=False):
        work = [(state, 0)]
        seen = set()
        pending = 0
        while work:
            child, age = work.pop()
            if (child, age) in seen:
                continue
            seen.add((child, age))
            for parent, elapsed, facts, kind, _ in self.schedule[child]:
                distance = age + elapsed
                if distance >= UNKNOWN_DELAY or kind == "call_return":
                    continue
                for insn in self.walker.packets[parent.pc]:
                    if register_writer(insn, register) and enabled(insn, facts) is not False and delay(insn, register) > distance:
                        if not remaining:
                            return True
                        pending = max(pending, delay(insn, register) - distance)
                work.append((parent, distance))
        return pending if remaining else False

    def call_preserves(self, source, register):
        return register in SAVED_ADDRESS

    def reaching(self, states, register, terminal=(), blockers=()):
        work = [(None, 0)] if terminal else [(state, 0) for state in states]
        seen = set()
        found = defaultdict(set)
        while work:
            child, age = work.pop()
            if (child, age) in seen:
                continue
            seen.add((child, age))
            if child == self.root:
                found[None].add(child)
            predecessors = terminal if child is None else self.schedule[child]
            for parent, elapsed, facts, kind, source in predecessors:
                if parent in blockers or (kind == "call_return" and not self.call_preserves(source, register)):
                    return None
                distance = min(UNKNOWN_DELAY, age + elapsed)
                writers = [(insn, enabled(insn, facts)) for insn in self.walker.packets[parent.pc]
                           if register_writer(insn, register)]
                possible = [(insn, active) for insn, active in writers if active is not False]
                if not possible:
                    work.append((parent, distance))
                    continue
                writer, active = possible[0]
                if (len(possible) != 1 or not active or distance < delay(writer, register)
                        or self.recent_write(parent, register)):
                    return None
                found[writer].add(parent)
        return found

    def active_states(self, insn):
        return {state for state in self.locations[insn.address] if enabled(insn, state.facts) is not False}

    def read(self, address, register, states=None, depth=12):
        if not depth:
            return None
        states = self.locations[address] if states is None else states
        return self.value_from_writers(self.reaching(states, register), register, depth)

    def value_from_writers(self, definition, register, depth=12):
        return self.merge_values(self.writer_values(definition, register, depth), register)

    def writer_values(self, definition, register, depth=12):
        return [self.resolve(writer, origins, register, depth)
                for writer, origins in sorted((definition or {}).items(), key=lambda row: row[0].address if row[0] else -1)]

    def merge_values(self, alternatives, register):
        if not alternatives:
            return None
        if len(alternatives) == 1:
            return alternatives[0]
        value = number(alternatives[0])
        if value is not None and all(number(other) == value for other in alternatives[1:]):
            return {**constant(value), "register": register, "alternatives": alternatives}
        if self.entry_link and all(item and item["kind"] == "entry_link" for item in alternatives):
            return {"kind": "entry_link", "register": register, "alternatives": alternatives}
        return None

    def call_argument(self, caller, register):
        states = self.active_states(caller)
        if not states:
            return None
        writers = {insn for state in states for insn in self.walker.packets[state.pc]
                   if insn != caller and register_writer(insn, register)}
        if not writers:
            return self.read(caller.address, register, states)
        if len(writers) == 1:
            writer = next(iter(writers))
            if (delay(writer, register) == 1 and all(writer in self.walker.packets[state.pc]
                                           and enabled(writer, state.facts) is True
                                           and not self.recent_write(state, register) for state in states)):
                return self.resolve(writer, states, register, 12)
        return None

    def resolve(self, writer, origins, register, depth):
        if writer is None:
            if register == self.entry_link:
                return {"kind": "entry_link", "register": register}
            return argument(register) if register in self.entry_arguments else None
        upper = REGISTER_IMMEDIATE.fullmatch(writer.operands) if writer.mnemonic == "MVKH" else None
        if upper and upper[2].upper() == register:
            lower = self.read(writer.address, register, origins, depth - 1)
            if number(lower) is not None and not lower.get("copies"):
                alternatives = []
                for option in lower.get("alternatives", (lower,)):
                    definition = option.get("definition", {}).get("definition", ())
                    if option.get("copies") or len(definition) != 1:
                        return None
                    value = (int(upper[1], 0) & 0xffff0000) | (number(option) & 0xffff)
                    alternatives.append({**constant(value), "definition": {"register": register, "value": value,
                        "definition": [*definition, site(writer)]}})
                return self.merge_values(alternatives, register)
        immediate = REGISTER_IMMEDIATE.fullmatch(writer.operands) if writer.mnemonic in {"MVK", "MVKL"} else None
        if immediate and immediate[2].upper() == register:
            value = int(immediate[1], 0) & WORD_MASK
            return {**constant(value), "definition": {"register": register, "value": value, "definition": [site(writer)]}}
        copy = REGISTER_COPY.fullmatch(writer.operands) if writer.mnemonic == "MV" else None
        if copy and copy[2].upper() == register:
            source = copy[1].upper()
            result = self.read(writer.address, source, origins, depth - 1)
            if result:
                return {**result, "copies": [*result.get("copies", ()),
                                             {**site(writer), "source": source, "destination": register}]}
        args = operands(writer)
        output = args[-1].split(":") if writer.mnemonic == "MPYLI" else [args[-1]]
        if writer.mnemonic in VALUE_OPERATIONS and register in output:
            pair = None
            if writer.mnemonic == "MPYLI":
                if len(output) != 2 or not all(REGISTER.fullmatch(part) for part in output):
                    return None
                high, low = output
                if high[0] != low[0] or int(low[1:]) % 2 or int(high[1:]) != int(low[1:]) + 1:
                    return None
                pair = output
            result = self.operation(writer, origins, args[:-1], depth - 1, pair=pair, register=register)
            if result:
                return {**result, "register": register}
        width = LOAD_WIDTHS.get(writer.mnemonic)
        if width in {1, 2, 4} and len(args) == 2 and args[1] == register:
            memory = self.memory(writer.address, args[0], width, origins, depth - 1)
            if memory:
                return {"kind": "load", "site": site(writer), "register": register, **memory}
        return None

    def operation(self, writer, origins, inputs, depth, pair=None, register=None):
        mnemonic = writer.mnemonic
        if len(inputs) != (3 if mnemonic == "EXTU" else 2):
            return None
        circular = mnemonic in ADDRESS_SCALES and inputs[0] in CIRCULAR_BASES
        if circular and not self.eabi_linear:
            return None
        values = []
        for index, arg in enumerate(inputs):
            if REGISTER.fullmatch(arg):
                if mnemonic in {"SHL", "SHRU", "EXTU"} and index:
                    return None
                value = self.read(writer.address, arg, origins, depth)
                if value is None and mnemonic == "SHRU" and index == 0:
                    value = {"kind": "input", "register": arg}
                if value is None:
                    return None
                values.append(value)
            else:
                try:
                    values.append(int(arg, 0))
                except ValueError:
                    return None
        if mnemonic in {"SHL", "SHRU", "EXTU"} and any(not isinstance(value, int) or not 0 <= value < 32
                                                          for value in values[1:]):
            return None
        words = [value if isinstance(value, int) else number(value) for value in values]
        shift = 32 if pair and register == pair[0] else 0
        if None not in words:
            result = constant(operation_word(mnemonic, words, shift))
        else:
            result = {"kind": "computed"}
        operation = {**site(writer), "inputs": inputs, "values": values}
        if pair:
            operation.update(pair=pair, result_shift=shift)
        if circular:
            operation["eabi_linear"] = True
        return {**result, "operation": operation}

    def memory(self, address, operand, width, states=None, depth=12):
        parsed = MEMORY.fullmatch(operand)
        if not parsed:
            return None
        sign, base, update, scaled, byte_offset = parsed.groups()
        if update or sign not in {None, "+"}:
            return None
        expression = self.read(address, base, states, depth)
        if not expression:
            return None
        result = {"base_register": base, "base": expression, "width": width}
        offset = scaled or byte_offset or "0"
        if REGISTER.fullmatch(offset):
            index = self.read(address, offset, states, depth)
            return {**result, "index_register": offset, "index": index, "scale": width if scaled else 1}
        return {**result, "displacement": int(offset, 0) * (width if scaled else 1)}

    def dominates(self, first, second):
        work = list(self.locations[second])
        seen = set()
        while work:
            state = work.pop()
            if state in seen or state in self.locations[first]:
                continue
            if state == self.root:
                return False
            seen.add(state)
            work.extend(parent for parent, _, _, _, _ in self.schedule[state])
        return bool(self.locations[first] and self.locations[second])


def field_offset(memory):
    if "displacement" in memory:
        return memory["displacement"]
    index = number(memory["index"])
    return index * memory["scale"] if index is not None else None


def operation_word(mnemonic, words, result_shift=0):
    left, right = words[:2]
    if mnemonic in ADDRESS_SCALES:
        return (left + ADDRESS_SCALES[mnemonic] * right) & WORD_MASK
    if mnemonic == "ADD":
        return (left + right) & WORD_MASK
    if mnemonic == "SUB":
        return (left - right) & WORD_MASK
    if mnemonic == "MPYLI":
        low_half = ((left & 0xffff) ^ 0x8000) - 0x8000
        return ((low_half * signed_word(right)) >> result_shift) & WORD_MASK
    if mnemonic == "AND":
        return (left & right) & WORD_MASK
    if mnemonic == "OR":
        return (left | right) & WORD_MASK
    if mnemonic == "XOR":
        return (left ^ right) & WORD_MASK
    if mnemonic == "CMPEQ":
        return int((left & WORD_MASK) == (right & WORD_MASK))
    if mnemonic in COMPARISONS:
        left, right = (word & WORD_MASK for word in words)
        if not mnemonic.endswith("U"):
            left, right = (signed_word(word) for word in (left, right))
        return int(left > right if mnemonic.startswith("CMPGT") else left < right)
    if mnemonic == "SHL":
        return (left << right) & WORD_MASK
    if mnemonic == "SHRU":
        return (left & WORD_MASK) >> right
    value, shift_left, shift_right = words
    return ((value << shift_left) & WORD_MASK) >> shift_right


def signed_word(value):
    return ((value & WORD_MASK) ^ 0x80000000) - 0x80000000


def fixed_table(memory):
    if memory.get("index_register") and memory["width"] == memory["scale"] == 4:
        return number(memory["base"])
    return None


def constructor_contract(flow, insns, table, field):
    """Pair a parameter-to-object field store with publication in the same table."""
    fields, publishes = [], []
    for insn in insns:
        if insn.mnemonic != "STW" or insn.predicated:
            continue
        args = operands(insn)
        if len(args) != 2:
            continue
        src, dest = args
        memory = flow.memory(insn.address, dest, 4)
        if not memory:
            continue
        base = memory["base"]
        if fixed_table(memory) == table:
            index = memory["index"]
            if (index and index["kind"] == "load" and index["site"]["mnemonic"] in {"LDBU", "LDHU", "LDW"}
                    and index["base"]["kind"] == "argument"):
                obj = flow.read(insn.address, src)
                if obj and obj["kind"] == "argument":
                    publishes.append({"store": site(insn), "memory": memory, "object": obj, "source_register": src})
        elif base["kind"] == "argument" and field_offset(memory) == field:
            value = flow.read(insn.address, src)
            if value and value["kind"] == "load" and value["base"]["kind"] == "argument":
                fields.append({"store": site(insn), "memory": memory, "value": value, "source_register": src})
    for publish in publishes:
        index = publish["memory"]["index"]
        for row in fields:
            if (row["memory"]["base"]["register"] == publish["object"]["register"]
                    and row["value"]["base"]["register"] == index["base"]["register"]
                    and flow.values.indices[row["store"]["address"]] < flow.values.indices[publish["store"]["address"]]
                    and flow.dominates(row["store"]["address"], publish["store"]["address"])):
                yield row, publish


def stack_argument(caller, register, values):
    writer = values.writer(caller, register, include_packet=True)
    constructed = register
    copies = []
    while writer and writer.mnemonic == "MV" and len(copies) < 3:
        source, dest = operands(writer)
        if dest != constructed or not REGISTER.fullmatch(source):
            return None
        copies.append({**site(writer), "source": source, "destination": dest})
        constructed = source
        writer = values.writer(writer, source)
    args = operands(writer) if writer and writer.mnemonic in {"ADD", "ADDAW"} else ()
    if len(args) != 3 or args[2] != constructed or "B15" not in args[:2]:
        return None
    offset = args[1] if args[0] == "B15" else args[0]
    try:
        displacement = int(offset, 0) * (4 if writer.mnemonic == "ADDAW" else 1)
    except ValueError:
        return None
    start, end = values.indices[writer.address], values.indices[caller.address]
    if any(register_writer(insn, "B15")
           for packet in values.packets[start:end + 1] for insn in packet):
        return None
    return {**site(writer), "register": register, "offset": displacement,
            **({"constructed_register": constructed, "copies": list(reversed(copies))} if copies else {})}


def displacement(operand, base, width):
    memory = MEMORY.fullmatch(operand)
    if not memory or memory[2] != base or memory[1] not in {None, "+"} or memory[3]:
        return None
    try:
        return int(memory[4], 0) * width if memory[4] else int(memory[5] or "0", 0)
    except ValueError:
        return None


def stack_leaf(flow, parent, address):
    """List a direct leaf's writes relative to the caller's unchanged SP."""
    walker, values = flow.walker, flow.values
    target, resume = walker.calls.get(address, (None, None))
    caller = walker.insns[address]
    if target not in values.indices or caller.mnemonic not in {"B", "BNOP"} or resume is None:
        return None
    argument = stack_argument(caller, "A4", values)
    if not argument:
        return None
    binding_site = argument["copies"][-1]["address"] if argument.get("copies") else argument["address"]
    work, seen = [parent], set()
    while work:
        state = work.pop()
        if state in seen:
            continue
        seen.add(state)
        packet = walker.packets[state.pc]
        if any(insn.address != binding_site and any(register_writer(insn, reg) for reg in ("A4", "B15"))
               for insn in packet if insn != caller):
            return None
        if caller not in packet:
            if not any(branch == address for branch, _ in state.redirects):
                return None
            work.extend(edge[0] for edge in flow.schedule[state])
    index = values.indices[target]
    start = next(i for i, insn in enumerate(values.packets[index]) if insn.address == target)
    leaf = leaf_return_window(values.packets, walker.headers, walker.protected, (index, start))
    if not leaf:
        return None
    instructions, ret = leaf
    stores = []
    for insn in instructions:
        if insn == ret or insn.mnemonic == "NOP":
            continue
        if insn.mnemonic in {"MVK", "MVKL"} and not any(register_writer(insn, reg) for reg in ("A4", "B15")):
            continue
        width = STORE_WIDTHS.get(insn.mnemonic)
        if not width:
            return None
        src, dest = operands(insn)
        offset = displacement(dest, "A4", width)
        if offset is None:
            return None
        stores.append({"store": site(insn), "source_register": src, "width": width, "offset": offset,
                       "sp_offset": argument["offset"] + offset})
    return {"call": {**site(caller), "target": target, "resume": resume, "predicate": caller.predicate},
            "argument": argument, "return": site(ret), "stores": stores}


def stored_selector(flow, load, writable):
    if load["site"]["mnemonic"] not in {"LDBU", "LDHU", "LDW"}:
        return None
    base, offset = number(load["base"]), field_offset(load)
    if base is None or offset is None:
        return None
    address, width = (base + offset) & WORD_MASK, load["width"]
    if not any(start <= address and address + width <= end for start, end in writable):
        return None
    work = [(state, None) for state in flow.locations[load["site"]["address"]]]
    seen, evidence = set(), None
    while work:
        state, leaf = work.pop()
        key = state, leaf["call"]["address"] if leaf else None
        if key in seen:
            continue
        seen.add(key)
        if state == flow.root:
            return None
        for parent, _, facts, kind, source in flow.schedule[state]:
            effect = leaf
            if kind == "call_return":
                effect = stack_leaf(flow, parent, source) if not leaf else None
                if not effect:
                    return None
            match = None
            for insn in flow.walker.packets[parent.pc]:
                store_width = STORE_WIDTHS.get(insn.mnemonic)
                active = enabled(insn, facts)
                if not store_width or active is False:
                    continue
                register, dest = operands(insn)
                memory = flow.memory(insn.address, dest, store_width, {parent})
                store_base = number(memory["base"]) if memory else None
                store_offset = field_offset(memory) if memory else None
                if store_base is None or store_offset is None:
                    return None
                start = (store_base + store_offset) & WORD_MASK
                if start + store_width <= address or address + width <= start:
                    continue
                if match or not active or (start, store_width) != (address, width):
                    return None
                value = flow.read(insn.address, register, {parent})
                if number(value) is None:
                    return None
                match = {"load": load, "address": address, "store": site(insn), "memory": memory,
                         "source_register": register, "value": value, "stack_leaf": effect,
                         "word": number(value) & ((1 << (width * 8)) - 1)}
            if match:
                if evidence is not None and evidence != match:
                    return None
                evidence = match
            else:
                work.append((parent, effect))
    return evidence


def stack_field(caller, offset, width, values, scheduled, flow=None, writable=(), *, lookback=16, load_provenance=False):
    index = values.indices[caller.address]
    next_address = None
    for cursor in range(index, max(-1, index - lookback), -1):
        packet = values.packets[cursor]
        if (packet[0].parallel or (next_address is not None and after(packet[-1], values.headers) != next_address)
                or any(insn.mnemonic in FLOW and insn != caller for insn in packet)
                or any(insn.address in values.entries for insn in packet[1:])
                or any(register_writer(insn, "B15") for insn in packet)):
            return None
        next_address = packet[0].address
        overlap = []
        for insn in packet:
            store_width = STORE_WIDTHS.get(insn.mnemonic)
            if not store_width:
                continue
            src, dest = operands(insn)
            start = displacement(dest, "B15", store_width)
            if start is None:
                return None
            if start < offset + width and offset < start + store_width:
                overlap.append((insn, src, start, store_width))
        if overlap:
            insn, src, start, store_width = overlap[0]
            if len(overlap) != 1 or insn.predicated or (start, store_width) != (offset, width):
                return None
            value = values.value(insn, src)
            result = {"store": site(insn), "offset": offset, "width": width, "source_register": src}
            if value:
                return {**result, "word": value["value"] & ((1 << (width * 8)) - 1), "value": value}
            ref = scheduled.get(insn.address)
            if width == 4 and ref and ref["store"]["value_register"] == src:
                return {**result, "word": ref["address"], "scheduled_reference": ref}
            if flow:
                value = flow.read(insn.address, src)
                if number(value) is not None:
                    return {**result, "word": number(value) & ((1 << (width * 8)) - 1), "provenance": value}
                if load_provenance and value and value["kind"] == "load":
                    return {**result, "provenance": value}
                origin = stored_selector(flow, value, writable) if value and value["kind"] == "load" else None
                if origin:
                    return {**result, "word": origin["word"] & ((1 << (width * 8)) - 1), "stored_selector": origin}
            return None
        if packet[0].address in values.entries:
            break
    return None


def registration_contexts(table, field, contract, publish, callers, walker, values, scheduled, writable, caller_flow):
    obj_reg = publish["object"]["register"]
    selector = publish["memory"]["index"]
    parameter = selector["base"]["register"]
    selector_offset, value_offset = field_offset(selector), field_offset(contract["value"])
    if selector_offset is None or value_offset is None:
        return []
    results = []
    for call in callers:
        caller = walker.insns[call["address"]]
        obj = values.value(caller, obj_reg, include_packet=True)
        stack = stack_argument(caller, parameter, values)
        flow = caller_flow(caller.address)
        if not obj and flow and not any(register_writer(insn, obj_reg)
                                        for insn in values.packets[values.indices[caller.address]]):
            computed = flow.read(caller.address, obj_reg)
            if number(computed) is not None:
                obj = {"value": number(computed), "provenance": computed}
        if not obj or not stack:
            continue
        index = stack_field(caller, stack["offset"] + selector_offset, selector["width"], values, scheduled, flow, writable)
        target = stack_field(caller, stack["offset"] + value_offset, 4, values, scheduled, flow)
        if not index or not target or target["word"] not in walker.insns:
            continue
        table_slot = table + index["word"] * 4
        field_slot = obj["value"] + field
        if (not any(start <= table <= table_slot and table_slot + 4 <= end for start, end in writable)
                or not any(start <= obj["value"] <= field_slot and field_slot + 4 <= end for start, end in writable)):
            continue
        results.append({"caller": {**site(caller), "link": call["link"]}, "object": obj, "params": stack, "selector": index,
                        "callback": target, "table_slot": table_slot, "field_slot": field_slot})
    return results


def covered_instructions(body, addresses, insns):
    for start, end in body["ranges"]:
        first, stop = bisect_left(addresses, start), bisect_left(addresses, end)
        yield from (insns[address] for address in addresses[first:stop])


def indexed_memory(insn, load):
    args = operands(insn)
    memory = MEMORY.fullmatch(args[0 if load else 1]) if len(args) == 2 else None
    return bool(memory and memory[4] and REGISTER.fullmatch(memory[4]))


def registry_callbacks(walker, functions, values, report, writable):
    """Match callback reads to object publication in the same registry."""
    addresses = sorted(walker.insns)
    unresolved = {address: row for address, row in register_call_sites(report, functions).items()
                  if not row.get("target_load")}
    flows = {}

    def get_flow(entry):
        if entry not in flows:
            flows[entry] = RegisterFlow(walker, entry, values)
        return flows[entry]

    caller_entries = defaultdict(set)
    for body in functions:
        for edge in body["transfers"]:
            if edge["kind"] == "call":
                caller_entries[edge["address"]].add(body["entry"])

    def caller_flow(address):
        entries = caller_entries[address]
        return get_flow(next(iter(entries))) if len(entries) == 1 else None

    dispatches = []
    for body in functions:
        calls = {edge["address"] for edge in body["transfers"] if edge["kind"] == "call"} & unresolved.keys()
        if not calls or not any(insn.mnemonic == "LDW" and indexed_memory(insn, load=True)
                                for insn in covered_instructions(body, addresses, walker.insns)):
            continue
        flow = get_flow(body["entry"])
        for address in sorted(calls):
            target = flow.read(address, unresolved[address]["target_register"])
            if not target or target["kind"] != "load" or target["width"] != 4:
                continue
            obj = target["base"]
            field = field_offset(target)
            table = fixed_table(obj) if obj["kind"] == "load" else None
            if (table is not None and field is not None
                    and any(start <= table and table + 4 <= end for start, end in writable)):
                dispatches.append({"address": address, "entry": body["entry"], "table": table, "field_offset": field,
                                   "load": target, "registrations": []})

    table_addresses = {row["table"] for row in dispatches}
    incoming = {candidate["address"]: [call for call in candidate["call_sites"] if call["mnemonic"] == "CALLP"]
                for candidate in report["candidates"]}
    scheduled = {row["store"]["address"]: row for row in report.get("entry_evidence", ())
                 if row["kind"] == "scheduled_address_reference"}
    references = defaultdict(set)
    for insn in walker.insns.values():
        immediate = REGISTER_IMMEDIATE.fullmatch(insn.operands) if insn.mnemonic in {"MVK", "MVKL"} else None
        if immediate:
            references[int(immediate[1], 0) & 0xffff].add(insn.address)
    for table in table_addresses:
        wanted = [row for row in dispatches if row["table"] == table]
        for body in functions:
            if not any(start <= ref < end for start, end in body["ranges"] for ref in references[table & 0xffff]):
                continue
            insns = list(covered_instructions(body, addresses, walker.insns))
            if not any(insn.mnemonic == "STW" and indexed_memory(insn, load=False) for insn in insns):
                continue
            flow = get_flow(body["entry"])
            for row in wanted:
                for field, publish in constructor_contract(flow, insns, table, row["field_offset"]):
                    callers = incoming.get(body["entry"], ())
                    contexts = registration_contexts(table, row["field_offset"], field, publish, callers,
                                                     walker, values, scheduled, writable, caller_flow)
                    row["registrations"].append({"entry": body["entry"], "field": field, "publish": publish,
                                                 "known_direct_callers": len(callers), "contexts": contexts})
    return [row for row in dispatches if row["registrations"]]
