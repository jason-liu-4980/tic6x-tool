# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Prove a call predicate is false when fixed loads see their ROM startup values."""

import re

from tic6x_tool.analysis.candidates import BRANCH_TARGET, FLOW, RETURN_LINK, WORD_MASK, after, packet_stalls
from tic6x_tool.analysis.pointer_origins import FIXED_ADDRESS, site
from tic6x_tool.analysis.registry_callbacks import delay, operands, register_writer
from tic6x_tool.analysis.startup_pointers import startup_word

REGISTERS = re.compile(r"\b[AB]\d+\b", re.IGNORECASE)
NONZERO = object()


def snapshot_load(insn, base_register, base, initial):
    if insn.mnemonic != "LDW":
        return None
    source, destination = operands(insn)
    match = FIXED_ADDRESS.fullmatch(source)
    if not match or match[2] != base_register:
        return None
    sign, _, scaled, byte_offset = match.groups()
    offset = int(scaled, 0) * 4 if scaled else int(byte_offset or "0", 0)
    word = startup_word((base + (-offset if sign == "-" else offset)) & WORD_MASK, initial)
    return {**word, "load": site(insn), "displacement": (-offset if sign == "-" else offset),
            "register": destination} if word else None


def dp_load(insn, base, initial):
    return snapshot_load(insn, "B14", base, initial)


def guard_anchor(flow, issuers, first, last, linear):
    if any(state.pc != last for state in issuers):
        return set()
    work, seen, anchors = list(issuers), set(), set()
    while work:
        state = work.pop()
        if state.pc == first:
            if not linear and state.redirects:
                return set()
            anchors.add(state)
        elif state not in seen:
            seen.add(state)
            if state == flow.root:
                return set()
            for parent, _, _, kind, _ in flow.schedule[state]:
                if not first <= parent.pc < last:
                    return set()
                if (linear and (kind != "fallthrough" or parent.pc >= state.pc
                                or after(flow.walker.packets[parent.pc][-1], flow.walker.headers) != state.pc)):
                    return set()
                work.append(parent)
    return anchors


def evaluated_word(insn, known, partial_or=False):
    args = operands(insn)
    op = insn.mnemonic
    if op == "ADDKPC":
        link = RETURN_LINK.search(insn.operands)
        return int(link[1], 16) if link else None
    if op not in {"MVK", "MVKL", "MVKH", "MV", "AND", "OR", "XOR", "CMPEQ"}:
        return None

    def read(arg):
        if REGISTERS.fullmatch(arg):
            return known.get(arg)
        try:
            return int(arg, 0) & WORD_MASK
        except ValueError:
            return None

    words = [read(arg) for arg in args[:-1]]
    if op == "OR":
        if None not in words and NONZERO not in words:
            return words[0] | words[1]
        if partial_or and any(words):
            return NONZERO
    if NONZERO in words or (op == "MVKH" and known.get(args[-1]) is NONZERO):
        return words[0] if op == "MV" else None
    if op == "MVKH" and (old := known.get(args[-1])) is not None and words[0] is not None:
        return (words[0] & 0xffff0000) | (old & 0xffff)
    if op in {"MVK", "MVKL", "MV"}:
        return words[0]
    if op == "AND" and 0 in words:
        return 0
    if op in {"AND", "XOR"} and None not in words:
        return words[0] & words[1] if op == "AND" else words[0] ^ words[1]
    if op == "CMPEQ" and None not in words:
        return int(words[0] == words[1])
    return None


class SnapshotRegisters:
    """Track execute-packet register results while reading a fixed snapshot."""

    def __init__(self, initial, registers, base=None, entry_pending=None, partial_or=False):
        self.initial = initial
        self.registers = registers
        self.known = {"B14": base} if base is not None else {}
        self.pending = {register: (cycles, None, ()) for register, cycles in (entry_pending or {}).items()}
        self.definitions = {}
        self.reads = []
        self.comparisons = []
        self.dp_only = base is not None
        self.partial_or = partial_or

    def condition(self, predicate):
        value = self.known.get(predicate.lstrip("!")) if predicate else 1
        return None if value is None else bool(value) != predicate.startswith("!")

    def load(self, insn):
        if insn.mnemonic != "LDW":
            return None
        match = FIXED_ADDRESS.fullmatch(operands(insn)[0])
        if not match or match[2] not in self.known or self.known[match[2]] is None:
            return None
        register = match[2]
        base = self.known[register]
        if self.dp_only:
            return dp_load(insn, base, self.initial) if register == "B14" else None
        definitions = self.definitions.get(register)
        word = snapshot_load(insn, register, base, self.initial) if definitions else None
        return {**word, "base": {"register": register, "value": base, "definition": definitions}} if word else None

    def compare(self, insn, word):
        args = operands(insn)
        values = []
        for arg in args[:-1]:
            if not REGISTERS.fullmatch(arg):
                values.append(int(arg, 0))
                continue
            definitions = self.definitions.get(arg)
            if not definitions:
                return
            value = self.known[arg]
            values.append({"kind": "constant", "value": value, "definition": {
                "register": arg, "value": value, "definition": definitions}})
        self.comparisons.append({"kind": "constant", "value": word, "register": args[-1],
                                 "operation": {**site(insn), "predicate": insn.predicate,
                                                "inputs": args[:-1], "values": values}})

    def issue(self, insn, active):
        if active is False:
            return True
        writes = {register for register in self.registers if register_writer(insn, register)}
        if (self.dp_only and "B14" in writes) or writes & self.pending.keys():
            return False
        if not writes:
            return True
        word, definitions = None, ()
        if active is True and len(writes) == 1:
            if snapshot := self.load(insn):
                self.reads.append(snapshot)
                word = snapshot["word"]
            else:
                word = evaluated_word(insn, self.known, self.partial_or)
                if word is not None:
                    witness = {**site(insn), "predicate": insn.predicate}
                    if insn.mnemonic in {"MVK", "MVKL"}:
                        definitions = [witness]
                    elif insn.mnemonic == "MVKH":
                        prior = self.definitions.get(next(iter(writes)), ())
                        if len(prior) == 1:
                            definitions = [*prior, witness]
                    elif insn.mnemonic == "CMPEQ" and not self.dp_only:
                        self.compare(insn, word)
        latency = 1 if insn.mnemonic == "ADDKPC" else delay(insn)
        self.pending.update((register, (latency, word, definitions)) for register in writes)
        return True

    def advance(self, cycles):
        for register, (left, word, definitions) in list(self.pending.items()):
            if left <= cycles:
                self.known[register] = word
                self.definitions[register] = definitions
                del self.pending[register]
            else:
                self.pending[register] = (left - cycles, word, definitions)


def replay_guard(packets, headers, protected, branch, base, initial, registers, entry_pending, follow):
    replay = SnapshotRegisters(initial, registers, base, entry_pending)
    executed = []
    redirects = []
    by_address = {packet[0].address: packet for packet in packets}
    pc = packets[0][0].address
    stop = after(packets[-1][-1], headers)
    redirect = None
    for _ in range(2 * len(packets) + 1):
        if pc == stop:
            if replay.condition(branch.predicate) is False:
                return replay.reads, executed, redirects
            return None
        packet = by_address.get(pc)
        if packet is None:
            return None
        executed.extend(site(insn) for insn in packet)
        for insn in packet:
            if (insn.mnemonic in FLOW - {"B", "BNOP"} or insn.mnemonic == "ADDKPC"
                    or (insn.mnemonic == "NOP" and insn.predicated)):
                return None
            condition = insn.predicate
            active = replay.condition(condition)
            if active is False:
                continue
            if follow and insn.mnemonic in {"B", "BNOP"}:
                target = BRANCH_TARGET.search(insn.operands)
                if active is None or redirect is not None or not target:
                    return None
                address = int(target[1], 16)
                redirect = 6, address
                redirects.append({**site(insn), "predicate": condition, "target": address})
                continue
            if not replay.issue(insn, active):
                return None
        cycles = 1 + packet_stalls(packet, protected)
        pc = after(packet[-1], headers)
        if redirect:
            left, target = redirect
            cycles = min(left, cycles)
            if left == cycles:
                pc, redirect = target, None
            else:
                redirect = left - cycles, target
        replay.advance(cycles)
    return None


def startup_guard(flow, branch, issuers, data_page, initial):
    if not branch.predicated or not data_page or not initial:
        return None
    end = flow.values.indices[branch.address]
    base = data_page["address"]
    last = flow.values.packets[end][0].address
    candidates = [index for index in range(max(0, end - 64), end)
                  if any(not insn.predicated and (word := dp_load(insn, base, initial)) and word["word"] == 0
                         for insn in flow.values.packets[index])]
    for follow in (False, True):
        for index in candidates:
            window = flow.values.packets[index:end]
            anchors = guard_anchor(flow, issuers, window[0][0].address, last, linear=not follow)
            if not anchors:
                continue
            registers = {arg for packet in window for insn in packet for arg in REGISTERS.findall(insn.operands.upper())}
            registers.update(insn.predicate.lstrip("!") for packet in window for insn in packet if insn.predicated)
            registers.add(branch.predicate.lstrip("!"))
            pending = {register: left for register in sorted(registers)
                       if (left := max(flow.recent_write(state, register, remaining=True) for state in anchors))}
            if "B14" in pending:
                continue
            replay = replay_guard(window, flow.walker.headers, flow.walker.protected, branch, base,
                                  initial, registers, pending, follow)
            if replay and replay[0]:
                reads, executed, redirects = replay
                return {"kind": "data_page_guard", "branch": {**site(branch), "predicate": branch.predicate},
                        "data_page": data_page, "entry_pending": pending,
                        "window": executed, "reads": reads, "redirects": redirects}
    return None
