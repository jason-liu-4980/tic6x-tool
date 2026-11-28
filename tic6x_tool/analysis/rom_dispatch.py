# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Prove call targets in a deterministic C6000 ROM initialization routine."""

from __future__ import annotations

import operator
import re
from collections import defaultdict
from typing import NamedTuple

from tic6x_tool.analysis.candidates import (BRANCH_REGISTER, BRANCH_TARGET, CALLP_TARGET, REGISTER, RETURN_LINK, WORD_MASK, Instruction,
                            address_references, after, branch_destinations, nop_cycles, protected_load)

MEMORY = re.compile(r"\*(\+\+|--|\+|-)?([AB]\d+)(\+\+|--)?(?:\[([^]]+)\]|\(([^)]+)\))?")
LOADS = {"LDB": 1, "LDBU": 1, "LDW": 4, "LDDW": 8, "LDNDW": 8}
STORES = {"STW": 4, "STDW": 8}
OPERATORS = {"ADD": operator.add, "SUB": operator.sub, "CMPEQ": operator.eq,
             "CMPLTU": operator.lt, "CMPGTU": operator.gt, "SHRU": operator.rshift, "SHL": operator.lshift}
SAVED = {f"{side}{index}" for side in "AB" for index in range(10, 16)}
RETURN = object()


class UnsupportedTrace(ValueError):
    pass


class Stack(NamedTuple):
    offset: int


class Load(NamedTuple):
    instruction: Instruction
    address: int
    width: int
    index: Value | None = None


class Value(NamedTuple):
    word: object = None
    load: Load | None = None


def site(insn):
    return {"address": insn.address, "size": insn.size, "mnemonic": insn.mnemonic}


def offset_address(base, offset):
    if isinstance(base, Stack):
        return Stack(base.offset + offset)
    if isinstance(base, int):
        return (base + offset) & WORD_MASK
    raise UnsupportedTrace("unknown memory base")


def signed(word):
    return word - (1 << 32) if word & (1 << 31) else word


class InitializationTrace:
    """Execute packets with known predicates, bounded memory and an opaque EABI call model."""

    def __init__(self, packets, headers, protected, rom, initialized, calls, executable_heads):
        self.packets = packets
        self.headers = headers
        self.protected = protected
        self.rom_start, self.rom, _, _ = rom
        self.records = {row["load"]: row for row in initialized["records"]}
        self.handlers = initialized["handlers"]
        self.calls = calls
        self.executable_heads = executable_heads
        self.registers = {"B15": Value(Stack(0)), "B3": Value(RETURN)}
        self.stack = {}
        self.pending = defaultdict(dict)
        self.cycle = 0
        self.branches = []
        self.invocations = []
        self.executed = set()

    def read(self, arg):
        return self.registers.get(arg, Value()) if REGISTER.fullmatch(arg) else Value(int(arg, 0) & WORD_MASK)

    def write(self, register, value, delay=1):
        result = self.pending[self.cycle + delay]
        if not REGISTER.fullmatch(register) or register in result:
            raise UnsupportedTrace("ambiguous execute-packet register result")
        result[register] = value

    def advance(self, end):
        for cycle in range(self.cycle + 1, end + 1):
            self.registers.update(self.pending.pop(cycle, {}))
        self.cycle = end

    def memory_address(self, operand, width):
        match = MEMORY.fullmatch(operand)
        if not match:
            raise UnsupportedTrace("unsupported memory operand")
        before, register, after_update, scaled, byte_offset = match.groups()
        if before and after_update:
            raise UnsupportedTrace("ambiguous memory update")
        update = after_update or before
        default = "1" if update in {"++", "--"} else "0"
        index = self.read(scaled or byte_offset or default)
        if not isinstance(index.word, int):
            raise UnsupportedTrace("unknown memory index")
        base = self.read(register).word
        delta = signed(index.word) * (1 if byte_offset else width)
        new = offset_address(base, -delta if update in {"-", "--"} else delta)
        if update in {"++", "--"}:
            self.write(register, Value(new))
        return (base if after_update else new), index if scaled and REGISTER.fullmatch(scaled) else None

    def load(self, insn, operand, destination, width):
        address, index = self.memory_address(operand, width)
        registers = destination.split(":")[::-1]
        if len(registers) != (2 if width == 8 else 1):
            raise UnsupportedTrace("unsupported load destination")
        if isinstance(address, Stack):
            if width not in {4, 8}:
                raise UnsupportedTrace("unsupported byte load from stack")
            for offset, register in enumerate(registers):
                self.write(register, self.stack.get(address.offset + offset * 4, Value()), 5)
            return
        start = address - self.rom_start
        if not 0 <= start <= len(self.rom) - width:
            raise UnsupportedTrace("read outside ROM initialization section")
        raw = self.rom[start:start + width]
        for offset, register in enumerate(registers):
            word = int.from_bytes(raw[offset * 4:offset * 4 + 4], "little", signed=insn.mnemonic == "LDB")
            self.write(register, Value(word & WORD_MASK, Load(insn, address + offset * 4, min(4, width), index)), 5)

    def store(self, operand, source, width, stores):
        address, _ = self.memory_address(operand, width)
        registers = source.split(":")[::-1]
        if not isinstance(address, Stack) or len(registers) != width // 4:
            raise UnsupportedTrace("store outside the current stack frame")
        for offset, register in enumerate(registers):
            location = address.offset + offset * 4
            if location in stores or not -4096 <= location <= 0 or location % 4:
                raise UnsupportedTrace("invalid or overlapping stack store")
            stores[location] = self.read(register)

    def arithmetic(self, op, args):
        if op in {"MV", "MVK", "MVKL"} and len(args) == 2:
            return self.read(args[0])
        if op == "MVKH" and len(args) == 2:
            low = self.read(args[1]).word
            if isinstance(low, int):
                return Value((self.read(args[0]).word & 0xffff0000) | (low & 0xffff))
            return Value()
        if (op not in OPERATORS and op != "SHR") or len(args) != 3:
            raise UnsupportedTrace(f"unsupported instruction {op}")
        left, right = (self.read(arg).word for arg in args[:2])
        if op == "ADD" and isinstance(right, Stack):
            left, right = right, left
        if isinstance(left, Stack) and isinstance(right, int) and op in {"ADD", "SUB"}:
            return Value(offset_address(left, signed(right) * (1 if op == "ADD" else -1)))
        if not isinstance(left, int) or not isinstance(right, int):
            return Value()
        if op in {"SHR", "SHRU", "SHL"} and right > 31:
            raise UnsupportedTrace("unsupported shift count")
        value = signed(left) >> right if op == "SHR" else OPERATORS[op](left, right)
        return Value(int(value) & WORD_MASK)

    def handler_call(self, insn, target):
        call = self.calls[insn.address]
        origin = call["target_origin"]
        load = target.load
        if not load or load.instruction.address != origin["address"] or load.width != 4 or load.index is None:
            raise UnsupportedTrace("handler target is not from the reported indexed load")
        index = load.index.word
        selector = load.index.load
        if not isinstance(index, int) or not 0 <= index < len(self.handlers) or not selector or selector.width != 1:
            raise UnsupportedTrace("handler index is not a ROM header byte")
        record = self.records.get(selector.address)
        handler = self.handlers[index]
        if (not record or record["handler_index"] != index or handler["address"] != target.word
                or handler["pointer"] != load.address):
            raise UnsupportedTrace("handler does not match the parsed initialization tables")
        if self.read("A4").word != selector.address + 1 or self.read("B4").word != record["run"]:
            raise UnsupportedTrace("handler arguments do not match the ROM record")
        if self.read("B3").word != call["return_address"]:
            raise UnsupportedTrace("handler return link differs from the decoded continuation")
        self.invocations.append({"site": insn.address, "record": selector.address, "handler_index": index,
                                 "run": record["run"], "target": target.word, "slot": load.address,
                                 "selector_load": site(selector.instruction), "target_load": site(load.instruction)})
        return call["return_address"]

    def run(self, start):
        pc = start
        redirect = None
        for _ in range(4096):
            if pc not in self.packets:
                raise UnsupportedTrace("control left the recovered function")
            packet = self.packets[pc]
            next_pc = after(packet[-1], self.headers)
            stores = {}
            elapsed = 1
            for insn in packet:
                op = insn.mnemonic
                if op == "BNOP" or protected_load(insn, self.protected):
                    elapsed = max(elapsed, 1 + max(nop_cycles(insn), 4 if protected_load(insn, self.protected) else 0))
                condition = insn.predicate
                predicate_value = None
                if condition:
                    predicate_value = self.read(condition.lstrip("!")).word
                    if not isinstance(predicate_value, int):
                        raise UnsupportedTrace("unknown predicate")
                    if bool(predicate_value) == condition.startswith("!"):
                        continue
                self.executed.add(insn.address)
                if op in {"B", "BNOP", "CALLP"}:
                    if redirect is not None:
                        raise UnsupportedTrace("overlapping taken branches")
                    direct = (CALLP_TARGET if op == "CALLP" else BRANCH_TARGET).search(insn.operands)
                    register = BRANCH_REGISTER.fullmatch(insn.operands) if not direct else None
                    if not direct and not register:
                        raise UnsupportedTrace("unsupported branch operands")
                    target = Value(int(direct[1], 16)) if direct else self.read(register[1].upper())
                    if op == "CALLP":
                        if not direct or direct[2].upper() != "B3" or target.word not in self.executable_heads:
                            raise UnsupportedTrace("unsupported direct call")
                        self.write("B3", Value(next_pc))
                        elapsed = max(elapsed, 6)
                    if direct and op != "CALLP":
                        self.branches.append({**site(insn), "target": target.word, "predicate": condition,
                                              "predicate_value": predicate_value})
                    redirect = self.cycle + 6, insn, target, bool(direct)
                    continue
                if op in {"NOP", "ADDKPC"}:
                    elapsed = max(elapsed, 1 + nop_cycles(insn))
                    if op == "ADDKPC":
                        link = RETURN_LINK.search(insn.operands)
                        if not link:
                            raise UnsupportedTrace("unsupported return-link operands")
                        self.write("B3", Value(int(link[1], 16)))
                    continue
                args = [arg.strip().upper() for arg in insn.operands.split(",")]
                if op in LOADS and len(args) == 2:
                    self.load(insn, *args, LOADS[op])
                elif op in STORES and len(args) == 2:
                    self.store(args[1], args[0], STORES[op], stores)
                else:
                    self.write(args[-1], self.arithmetic(op, args))
            self.stack.update(stores)
            end = self.cycle + elapsed
            self.advance(min(end, redirect[0]) if redirect else end)
            if redirect and self.cycle == redirect[0]:
                _, branch, target, direct = redirect
                redirect = None
                if branch.mnemonic == "CALLP" or branch.address in self.calls:
                    stack = self.read("B15").word
                    if self.pending or not isinstance(stack, Stack):
                        raise UnsupportedTrace("pending register results across call")
                    next_pc = next_pc if branch.mnemonic == "CALLP" else self.handler_call(branch, target)
                    self.registers = {reg: value for reg, value in self.registers.items() if reg in SAVED}
                    self.stack = {address: value for address, value in self.stack.items() if address > stack.offset}
                elif target.word is RETURN and self.read("B15").word == Stack(0) and not self.pending:
                    return
                elif direct:
                    next_pc = target.word
                else:
                    raise UnsupportedTrace("unknown register transfer")
            pc = next_pc
        raise UnsupportedTrace("initialization did not return within the trace limit")


def prove_rom_dispatches(packets, headers, protected, rom, report, bodies):
    """Try the locally identified initialization routines on the immutable ROM bytes."""
    initialized = report.get("rom_init") or {}
    bounds = initialized.get("bounds")
    if not rom or not bounds or not initialized.get("handlers") or not initialized.get("records"):
        return []
    handler = bounds["__TI_Handler_Table_Base"]
    references = list(address_references(packets, headers, {handler}, (), branch_destinations(packets)))
    indexed = {row["address"]: row for row in report.get("unresolved_register_calls", ())
               if row.get("target_origin", {}).get("index_register") and not row.get("target_copies")}
    at = {insn.address: tuple(packet[offset:]) for packet in packets for offset, insn in enumerate(packet)}
    owners = defaultdict(list)
    for body in bodies:
        if not set(body["sources"]) & {"call_target", "elf_entry", "path_call_target"}:
            continue
        if not any(start <= ref["sequence"][0]["address"] < end
                   for start, end in body["ranges"] for ref in references):
            continue
        for address in indexed:
            if any(start <= address < end for start, end in body["ranges"]):
                owners[address].append(body)
    grouped = defaultdict(dict)
    for address, matches in owners.items():
        if len(matches) == 1:
            body = matches[0]
            grouped[body["entry"]][address] = indexed[address]
    results = []
    for entry, calls in sorted(grouped.items()):
        body = owners[next(iter(calls))][0]
        region = {address: packet for address, packet in at.items()
                  if any(start <= address < end for start, end in body["ranges"])}
        trace = InitializationTrace(region, headers, protected, rom, initialized, calls, at.keys())
        try:
            trace.run(entry)
        except (UnsupportedTrace, ValueError) as error:
            results.append({"entry": entry, "status": "unproven", "reason": str(error), "sites": sorted(calls)})
            continue
        invoked = {invocation["site"] for invocation in trace.invocations}
        # An issued but never completed branch is not a proof of an empty dispatch.
        if (trace.executed & calls.keys()) - invoked:
            results.append({"entry": entry, "status": "unproven",
                            "reason": "dispatch packet was issued without a proved invocation", "sites": sorted(calls)})
            continue
        results.append({"entry": entry, "status": "proved", "sites": sorted(calls),
                        "not_reached": sorted(calls.keys() - invoked), "invocations": trace.invocations,
                        "branches": list({row["address"]: row for row in trace.branches}.values()),
                        "modeled_issue_cycles": trace.cycle})
    return results
