# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Recover a callback table after a counted fill and ordered overrides."""

from collections import defaultdict
from dataclasses import dataclass

from tic6x_tool.analysis.callback_tables import slot_expression
from tic6x_tool.analysis.candidates import BRANCH_REGISTER, REGISTER, WORD_MASK, after, packet_stalls
from tic6x_tool.analysis.pointer_origins import STORE_WIDTHS, site
from tic6x_tool.analysis.registry_callbacks import ADDRESS_SCALES, operands, operation_word, signed_word
from tic6x_tool.analysis.rom_dispatch import MEMORY
from tic6x_tool.analysis.software_loops import counted_iterations
from tic6x_tool.analysis.startup_guards import evaluated_word


@dataclass(frozen=True)
class StackOffset:
    value: int


LINK = object()
ARITHMETIC = {"ADD", "SUB"} | ADDRESS_SCALES.keys()


def read(operand, regs):
    if REGISTER.fullmatch(operand):
        return regs.get(operand)
    try:
        return int(operand, 0)
    except ValueError:
        return None


def register_results(insn, args, regs):
    op, dest = insn.mnemonic, args[-1]
    if op in {"MVK", "MVKL", "MVKH", "MV"}:
        if op == "MV":
            return {dest: regs.get(args[0])}
        prior = regs.get(dest)
        return {dest: evaluated_word(insn, regs) if op != "MVKH" or isinstance(prior, int) else None}
    if op in ARITHMETIC:
        left, right = (read(arg, regs) for arg in args[:-1])
        if isinstance(left, StackOffset) and isinstance(right, int) and dest == "B15":
            delta = signed_word(operation_word(op, (0, right)))
            return {dest: StackOffset(left.value + delta)}
        return {dest: operation_word(op, (left, right)) if isinstance(left, int) and isinstance(right, int) else None}
    if op == "DADD":
        sources = [arg.split(":") if ":" in arg else [arg, arg] for arg in args[:-1]]
        results = {}
        for lane, register in enumerate(dest.split(":")):
            left, right = (read(pair[lane], regs) for pair in sources)
            results[register] = (left + right) & WORD_MASK if isinstance(left, int) and isinstance(right, int) else None
        return results
    if op == "MVC" and dest == "ILC":
        return {dest: regs.get(args[0])}
    return {} if op == "NOP" else None


def store_address(operand, width, regs):
    if not (match := MEMORY.fullmatch(operand)):
        return None
    sign, base, post, scaled, byte = match.groups()
    if sign not in {None, "+", "-"} or (post and sign):
        return None
    addr, offset = regs.get(base), read(scaled or byte or "0", regs)
    if not isinstance(offset, int):
        return None
    step = signed_word(offset) * (width if scaled else 1)
    if sign == "-" or post == "--":
        step = -step
    if isinstance(addr, StackOffset) and not post:
        return StackOffset(addr.value + step), None
    if not isinstance(addr, int):
        return None
    if post:
        return addr, (base, step)
    return (addr + step) & WORD_MASK, None


def store_effect(insn, regs, writable, repeats=1, loop=False):
    width = STORE_WIDTHS.get(insn.mnemonic)
    if width not in {4, 8}:
        return None
    source, operand = operands(insn)
    if not (location := store_address(operand, width, regs)):
        return None
    address, update = location
    if isinstance(address, StackOffset):
        sp = regs.get("B15")
        if loop or not isinstance(sp, StackOffset) or not sp.value <= address.value <= -width:
            return None
        return None, {}
    if address % (8 if insn.mnemonic == "STDW" else 4) or not any(
            start <= address and address + width * repeats <= end for start, end in writable):
        return None
    if loop and (not update or update[1] != width or update[0] in source.split(":")):
        return None
    words = [regs.get(register) for register in reversed(source.split(":"))]
    if len(words) * 4 != width or any(not isinstance(word, int) for word in words):
        return None
    changes = {update[0]: (address + update[1] * repeats) & WORD_MASK} if update else {}
    return {"store": site(insn), "address": address, "words": words, "repeat": repeats, "loop": loop}, changes


def replay_initializer(packets, loop, writable):
    """Replay a linear initializer through its return, reading each packet's old registers."""
    regs = {"B3": LINK, "B15": StackOffset(0)}
    start, kernel = loop["start"], loop["kernel"]
    index, cycle, ilc_cycle = 0, 0, None
    delay, writes, returned = None, [], None
    while index < len(packets):
        packet = packets[index]
        if any(insn.predicated for insn in packet):
            return None
        changes, stores = {}, []
        in_loop = packet[0].address == start["address"]
        for insn in packet:
            op, args = insn.mnemonic, operands(insn)
            if in_loop and insn.address == start["address"]:
                if op != start["mnemonic"]:
                    return None
                continue
            if op in {"B", "BNOP"}:
                target = BRANCH_REGISTER.fullmatch(insn.operands)
                if delay is not None or not target or regs.get(target[1].upper()) is not LINK:
                    return None
                delay, returned = 6, site(insn)
                continue
            if op in STORE_WIDTHS:
                if in_loop or stores or (effect := store_effect(insn, regs, writable)) is None:
                    return None
                store, updates = effect
                stores.append(store)
            else:
                updates = register_results(insn, args, regs)
            if updates is None or changes.keys() & updates.keys():
                return None
            changes.update(updates)
        regs.update(changes)
        writes.extend(store for store in stores if store is not None)
        if "ILC" in changes:
            if ilc_cycle is not None:
                return None
            ilc_cycle = cycle
        if in_loop:
            # One stage-zero store, with no other buffered or epilog operations.
            body = packets[index + 1:index + 3]
            if (delay is not None or len(body) != 2 or any(len(part) != 1 for part in body)
                    or body[0][0].predicated or body[1][0].address != kernel["address"]
                    or body[1][0].mnemonic != "SPKERNEL" or body[1][0].predicated
                    or start["ii"] != 1 or kernel["fetch_delay"] != 0
                    or ilc_cycle is None or (start["mnemonic"] == "SPLOOP" and cycle - ilc_cycle < 4)
                    or not isinstance(ilc := regs.pop("ILC", None), int)
                    or ilc != loop["count"]["value"]["value"]):
                return None
            count = counted_iterations(start["mnemonic"], start["ii"], ilc)
            if not count or (effect := store_effect(body[0][0], regs, writable, count, loop=True)) is None:
                return None
            write, changes = effect
            writes.append(write)
            regs.update(changes)
            index += 2
        index += 1
        cycles = 1 + packet_stalls(packet, ())
        cycle += cycles
        if delay is not None:
            delay -= cycles
            if delay <= 0:
                if regs["B15"] == StackOffset(0) and any(row["loop"] for row in writes):
                    return {"return": returned, "writes": writes, "packet_count": index}
                return None
    return None


def table_targets(writes, base, entries):
    fill = next(write for write in writes if write["loop"])
    if fill["address"] != base:
        return []
    limit = base + 4 * len(fill["words"]) * fill["repeat"]
    slots = {}
    for write in writes:
        first, words = write["address"], write["words"]
        last = first + 4 * len(words) * write["repeat"]
        for addr in range(max(base, first), min(limit, last), 4):
            slots[addr] = {"index": (addr - base) // 4, "slot": addr,
                           "target": words[(addr - first) // 4 % len(words)], "store": write["store"]["address"]}
    return [slots[addr] for addr in sorted(slots) if slots[addr]["target"] in entries]


def attach_table_initializers(walker, functions, software, writable, branches):
    tables = defaultdict(list)
    for row in branches:
        value = row["value"]
        if row["kind"] == "preserved_link_transfer" and value["kind"] == "load" and value["width"] == 4:
            terms = slot_expression(value)
            if terms and terms[2] == 4 and terms[1] and terms[1]["kind"] == "argument":
                tables[terms[0]].append(row)
    if not tables:
        return
    by_entry = {body["entry"]: body for body in functions}
    callers = defaultdict(list)
    for body in functions:
        for edge in body["transfers"]:
            call = walker.insns[edge["address"]]
            if edge["kind"] == "call" and edge["target"] is not None and call.mnemonic == "CALLP":
                callers[edge["target"]].append({"entry": body["entry"], "call": site(call)})
    for loop in software["loops"]:
        if not (count := loop.get("count")) or not callers[entry := count["entry"]]:
            continue
        packets, pc = [], entry
        ranges = by_entry[entry]["ranges"]
        while (packet := walker.packets.get(pc)) and all(
                any(lo <= insn.address < hi for lo, hi in ranges) and
                (insn.address == entry or insn.address not in walker.ingress) for insn in packet):
            packets.append(packet)
            pc = after(packet[-1], walker.headers)
        if not (result := replay_initializer(packets, loop, writable)):
            continue
        writes = result["writes"]
        base = next(write["address"] for write in writes if write["loop"])
        if base not in tables or not (targets := table_targets(writes, base, by_entry)):
            continue
        used = packets[:result.pop("packet_count")]
        context = {"entry": entry, "loop": loop["start"]["address"], "callers": callers[entry], **result,
                   "packets": [[{**site(insn), "operands": insn.operands} for insn in packet] for packet in used],
                   "targets": targets}
        for row in tables[base]:
            row.setdefault("table_initializers", []).append(context)
