#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Extract call candidates and entry evidence from a little-endian TI C6000 ELF."""

import argparse
import hashlib
import json
import operator
import re
import subprocess
from collections import ChainMap, defaultdict
from functools import lru_cache
from pathlib import Path
from typing import NamedTuple

from elftools.common.exceptions import ELFError
from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile

from tic6x_tool.analysis import rom_init
INSTRUCTION = re.compile(
    r"^\s*([0-9a-f]+)\s+([0-9a-f]{8}|[0-9a-f]{4}|[0-9a-f]{2})\s+"
    r"(\|\|\^?\s*)?(\[[^\]]+\]\s*)?(\.?[a-z][a-z0-9]*)(\.[a-z0-9]+)?"
    r"(?:\s+(.*))?$",
    re.IGNORECASE,
)
CALLP_TARGET = re.compile(r"(0x[0-9a-f]+)\)?\s*,\s*([ab]\d+)\s*$", re.IGNORECASE)
BRANCH_TARGET = re.compile(r"(0x[0-9a-f]+)\)?(?:\s*,\s*([0-5]))?$", re.IGNORECASE)
BRANCH_REGISTER = re.compile(r"([ab]\d+)(?:\s*,\s*([0-5]))?$", re.IGNORECASE)
RETURN_LINK = re.compile(r"(0x[0-9a-f]+)\)?\s*,\s*B3\s*,\s*([0-5])$", re.IGNORECASE)
REGISTER_IMMEDIATE = re.compile(r"(0x[0-9a-f]+|-?\d+)\s*,\s*([ab]\d+)", re.IGNORECASE)
WORD_LOAD = re.compile(
    r"\*\+?([AB]\d+)(?:\[(0x[0-9a-f]+|\d+)\]|\((0x[0-9a-f]+|\d+)\))?\s*,\s*([AB]\d+)",
    re.IGNORECASE,
)
INDEXED_LOAD = re.compile(r"\*\+?([AB]\d+)\[([AB]\d+)\]\s*,\s*([AB]\d+)", re.IGNORECASE)
REGISTER_COPY = re.compile(r"([AB]\d+)\s*,\s*([AB]\d+)", re.IGNORECASE)
STACK_LINK_RESTORE = re.compile(r"\*\+\+B15\[(0x[0-9a-f]+|\d+)\]\s*,\s*B3", re.IGNORECASE)
B3 = re.compile(r"\bB3\b", re.IGNORECASE)
B3_COPY = re.compile(r"B3\s*,\s*([AB]\d+)", re.IGNORECASE)
FLOW = {"B", "BNOP", "CALLP", "BDEC", "BPOS", "SPLOOP", "SPLOOPD", "SPLOOPW",
        "SPKERNEL", "SPKERNELR", "SPMASK", "SPMASKR"}
CODE_ADDRESS_EVIDENCE = {"address_reference", "scheduled_address_reference"}


class Instruction(NamedTuple):
    address: int
    size: int
    mnemonic: str
    operands: str
    parallel: bool
    predicate: str
    unit: str = ""
    masked: bool = False

    @property
    def predicated(self):
        return bool(self.predicate)

    @property
    def end(self):
        return self.address + self.size


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def executable_sections(elf):
    if elf.elfclass != 32 or not elf.little_endian or elf["e_machine"] != "EM_TI_C6000":
        raise ValueError("expected a 32-bit little-endian TI C6000 ELF")
    if elf["e_type"] != "ET_EXEC":
        raise ValueError("expected a linked ELF executable with final addresses")
    sections = {
        (section.name, section["sh_addr"]): section.data()
        for section in elf.iter_sections()
        if section["sh_flags"] & SH_FLAGS.SHF_EXECINSTR and section["sh_type"] == "SHT_PROGBITS"
    }
    if not sections:
        raise ValueError("ELF has no file-backed executable sections")
    return sections


def writable_ranges(elf):
    return [(section["sh_addr"], section["sh_addr"] + section["sh_size"])
            for section in elf.iter_sections()
            if section["sh_flags"] & SH_FLAGS.SHF_ALLOC and section["sh_flags"] & SH_FLAGS.SHF_WRITE
            and not section["sh_flags"] & SH_FLAGS.SHF_EXECINSTR]


def parse_listing(output, ranges):
    packets = []
    headers = set()
    protected = set()
    for line in output.splitlines():
        match = INSTRUCTION.fullmatch(line)
        if match is None:
            continue
        address, encoding, parallel, predicate, mnemonic, unit, operands = match.groups()
        site = int(address, 16)
        size = len(encoding) // 2
        if not any(start <= site and site + size <= end for start, end in ranges):
            continue
        operands = (operands or "").strip()
        if mnemonic.lower() == ".fphead":
            headers.add(site)
            if operands.startswith("p,"):
                protected.add(site & ~31)
            continue
        if mnemonic.startswith(".") or size not in (2, 4):
            continue
        condition = "".join((predicate or "").split()).strip("[]").upper()
        insn = Instruction(site, size, mnemonic.upper(), operands, bool(parallel), condition,
                           (unit or "").lstrip(".").upper(), bool(parallel and "^" in parallel))
        if not parallel or not packets or after(packets[-1][-1], headers) != site:
            packets.append([])
        packets[-1].append(insn)
    return packets, headers, protected


def after(insn, headers):
    return insn.end + (4 if insn.end in headers else 0)


def protected_load(insn, protected):
    return insn.mnemonic.startswith("LD") and (insn.address & ~31) in protected


def ambiguous_b3_access(insn):
    if not B3.search(insn.operands):
        return False
    copy = B3_COPY.fullmatch(insn.operands) if insn.mnemonic == "MV" else None
    return copy is None or copy[1].upper() == "B3"


def may_change_register(insn, access):
    if not access.search(insn.operands):
        return False
    source, separator, rest = insn.operands.partition(",")
    if separator and (insn.mnemonic == "MV" or insn.mnemonic.startswith("ST")):
        # These forms only read the first operand. Treat addressing and
        # destination operands conservatively, including autoincrement.
        return bool(access.search(rest)) or not access.search(source)
    return True


def opposite_branch(insn, condition):
    return (insn.mnemonic in {"B", "BNOP"} and bool(condition)
            and insn.predicate == (condition[1:] if condition.startswith("!") else "!" + condition))


def nop_cycles(insn):
    if insn.mnemonic == "NOP":
        return int(insn.operands or "1", 0) - 1
    if insn.mnemonic in {"BNOP", "ADDKPC"}:
        return int(insn.operands.rsplit(",", 1)[-1], 0)
    return 0


def has_conflicting_predecessor(packets, index, headers, protected, condition, predicate_access,
                                entries=frozenset()):
    """Check whether an earlier branch can still redirect this taken path."""
    remaining = 5
    start = packets[index][0].address
    touched = False
    for packet in reversed(packets[max(0, index - 5):index]):
        if remaining <= 0 or start in entries:
            return False
        if packet[0].parallel or after(packet[-1], headers) != start:
            return True
        start = packet[0].address
        extra = max((nop_cycles(insn) for insn in packet if not insn.predicated
                     or insn.predicate == condition or insn.mnemonic == "BNOP"), default=0)
        if any(protected_load(insn, protected) for insn in packet):
            extra = max(extra, 4)
        touched |= predicate_access is not None and any(predicate_access.search(insn.operands) for insn in packet)
        for insn in packet:
            if insn.mnemonic in FLOW - {"CALLP"} and extra < remaining:
                if touched or not opposite_branch(insn, condition):
                    return True
        if any(insn.mnemonic == "CALLP" for insn in packet):
            return False
        remaining -= 1 + extra
    return False


def delayed_link(branch, nop_count, packets, index, headers, protected):
    """Recognize an explicit B3 return link within a contiguous delay window."""
    packet = packets[index]
    if packet[0].parallel:
        return None
    condition = branch.predicate
    predicate_access = re.compile(rf"\b{condition.lstrip('!')}\b") if condition else None
    if has_conflicting_predecessor(packets, index, headers, protected, condition, predicate_access):
        return None
    for insn in packet:
        if insn == branch:
            continue
        if ((insn.mnemonic in FLOW and not opposite_branch(insn, condition))
                or insn.mnemonic in {"ADDKPC", "NOP"} or nop_cycles(insn)
                or ambiguous_b3_access(insn) or protected_load(insn, protected)
                or (predicate_access and predicate_access.search(insn.operands))):
            return None

    cycles = nop_count
    last = packet[-1]
    link = None
    for following in range(index + 1, min(index + 6, len(packets) - 1)):
        if cycles >= 5:
            break
        packet = packets[following]
        if packet[0].parallel or after(last, headers) != packet[0].address:
            return None
        duration = 1
        for insn in packet:
            if (protected_load(insn, protected)
                    or (predicate_access and predicate_access.search(insn.operands))):
                return None
            if insn.mnemonic in FLOW:
                if not opposite_branch(insn, condition):
                    return None
                duration = max(duration, 1 + nop_cycles(insn))
            elif insn.mnemonic == "ADDKPC":
                operand = RETURN_LINK.search(insn.operands)
                if (insn.predicated and insn.predicate != condition) or operand is None or link is not None:
                    return None
                link = (insn, int(operand[1], 16))
                duration = max(duration, 1 + int(operand[2]))
            elif ambiguous_b3_access(insn):
                return None
            elif insn.mnemonic == "NOP":
                duration = max(duration, int(insn.operands or "1", 0))
        cycles += duration
        last = packet[-1]
        continuation = packets[following + 1][0]
        if (cycles == 5 and link and not continuation.parallel
                and after(last, headers) == continuation.address == link[1]):
            return link
    return None


def split_delayed_link(branch, nop_count, packets, index, headers, protected):
    """Find a B3 low/high pair that completes in the branch delay window."""
    register = BRANCH_REGISTER.fullmatch(branch.operands)
    if register and register[1].upper() == "B3":
        return None
    condition = branch.predicate
    access = re.compile(rf"\b{condition.lstrip('!')}\b") if condition else None
    last = packets[index][-1]
    if packets[index][0].parallel or has_conflicting_predecessor(packets, index, headers, protected, condition, access):
        return None
    if any(insn != branch and (insn.mnemonic in FLOW or ambiguous_b3_access(insn)
                               or nop_cycles(insn) or protected_load(insn, protected)
                               or (access and access.search(insn.operands))) for insn in packets[index]):
        return None
    cycles, writers = nop_count, []
    for following in range(index + 1, min(index + 6, len(packets) - 1)):
        if cycles >= 5:
            break
        packet = packets[following]
        if packet[0].parallel or after(last, headers) != packet[0].address:
            return None
        updates = []
        for insn in packet:
            if (insn.mnemonic in FLOW or protected_load(insn, protected)
                    or (access and access.search(insn.operands))):
                return None
            if not ambiguous_b3_access(insn):
                continue
            operand = REGISTER_IMMEDIATE.fullmatch(insn.operands)
            if (not operand or operand[2].upper() != "B3" or insn.predicate not in {"", condition}
                    or insn.mnemonic not in {"MVK", "MVKL", "MVKH"}):
                return None
            updates.append((insn, int(operand[1], 0)))
        if len(updates) > 1:
            return None
        writers.extend(updates)
        cycles += 1 + packet_stalls(packet, protected)
        last = packet[-1]
        if cycles == 5 and len(writers) == 2:
            (low, lower), (high, upper) = writers
            continuation = packets[following + 1][0]
            resume = (lower & 0xffff) | (upper & 0xffff0000)
            if (low.mnemonic in {"MVK", "MVKL"} and high.mnemonic == "MVKH" and not continuation.parallel
                    and after(last, headers) == continuation.address == resume):
                return low, high, resume
    return None


def register_jumps(packets, headers, heads):
    """Recognize the four-packet absolute jump stubs emitted by TI's linker."""
    for window in zip(packets, packets[1:], packets[2:], packets[3:]):
        if any(len(packet) != 1 or packet[0].parallel or packet[0].predicated for packet in window):
            continue
        low, high, branch, delay = (packet[0] for packet in window)
        if (low.mnemonic not in {"MVK", "MVKL"} or high.mnemonic != "MVKH"
                or branch.mnemonic != "B" or delay.mnemonic != "NOP" or delay.operands != "5"):
            continue
        if (after(low, headers), after(high, headers), after(branch, headers)) != (
                high.address, branch.address, delay.address):
            continue
        low_operand = REGISTER_IMMEDIATE.fullmatch(low.operands)
        high_operand = REGISTER_IMMEDIATE.fullmatch(high.operands)
        if low_operand is None or high_operand is None:
            continue
        register = branch.operands.upper()
        if not register == low_operand[2].upper() == high_operand[2].upper():
            continue
        target = (int(low_operand[1], 0) & 0xffff) | (int(high_operand[1], 0) & 0xffff0000)
        if target in heads:
            yield {
                "kind": "register_jump",
                "address": target,
                "register": register,
                "sequence": [{"address": insn.address, "size": insn.size}
                             for insn in (low, high, branch, delay)],
            }


def interrupt_vector_stub(address, instructions, heads):
    """Read the SDK's single-fetch-packet stub that leaves a selector below SP."""
    stub = [instructions.get(address + offset) for offset in range(0, 32, 4)]
    if any(not insn or insn.size != 4 or insn.predicated or insn.parallel for insn in stub):
        return None
    push, select, store, low, high, branch, restore, delay = stub
    if ([insn.mnemonic for insn in stub] != ["STW", "MVK", "STW", "MVK", "MVKH", "B", "LDW", "NOP"]
            or delay.operands != "4"):
        return None
    saved = re.fullmatch(r"([AB]\d+),\*B15--\[2\]", push.operands, re.IGNORECASE)
    selector, lower, upper = (REGISTER_IMMEDIATE.fullmatch(insn.operands) for insn in (select, low, high))
    if (not saved or not selector or not lower or not upper
            or "B15" in {saved[1].upper(), selector[2].upper(), lower[2].upper()}
            or restore.operands.upper() != f"*++B15[2],{saved[1].upper()}"
            or store.operands.upper() not in {f"{selector[2].upper()},*{sign}B15[1]" for sign in ("", "+")}
            or branch.operands.upper() != lower[2].upper() or lower[2].upper() != upper[2].upper()):
        return None
    target = (int(lower[1], 0) & 0xffff) | (int(upper[1], 0) & 0xffff0000)
    if target in heads:
        return {"address": address, "selector": int(selector[1], 0) & WORD_MASK, "target": target,
                "sequence": [{"address": insn.address, "size": insn.size, "mnemonic": insn.mnemonic,
                              "operands": insn.operands} for insn in stub]}
    return None


def interrupt_vector_tables(packets, headers, sections, definitions, destinations):
    """Identify installed interrupt tables by a statically formed ISTP value."""
    instructions = {insn.address: insn for packet in packets for insn in packet}
    heads = {packet[0].address for packet in packets}
    tables = {}
    for index, packet in enumerate(packets):
        for insn in packet:
            if insn.mnemonic != "MVC" or insn.predicated:
                continue
            source = re.fullmatch(r"([AB]\d+),\s*ISTP", insn.operands, re.IGNORECASE)
            if not source or not (definition := register_definition(insn, source[1].upper(), packets, index,
                                                                    headers, definitions, destinations)):
                continue
            base = definition["address"]
            if base % 1024 or not any(address <= base and base + 512 <= address + len(data)
                                      for (_, address), data in sections.items()):
                continue
            table = tables.setdefault(base, {"base": base, "installations": [], "vectors": []})
            table["installations"].append({"write": {"address": insn.address, "size": insn.size},
                                           "definition": definition})
    for base, table in tables.items():
        for index in (1, *range(4, 16)):
            if stub := interrupt_vector_stub(base + 32 * index, instructions, heads):
                table["vectors"].append({"index": index, **stub})
    return [tables[base] for base in sorted(tables) if tables[base]["vectors"]]


def tail_wrappers(packets, headers, heads, entries):
    """Find entry packets that forward through a branch while preserving B3."""
    for index, packet in enumerate(packets):
        branch = packet[0]
        if (branch.address not in entries or len(packet) != 1 or branch.parallel or branch.predicated
                or branch.mnemonic not in {"B", "BNOP"}):
            continue
        operand = BRANCH_TARGET.search(branch.operands)
        if not operand:
            continue
        target = int(operand[1], 16)
        if target == branch.address or target not in heads:
            continue

        cycles = int(operand[2] or 0)
        last = branch
        delay = []
        for following in packets[index + 1:index + 6]:
            if cycles >= 5:
                break
            if (following[0].parallel or after(last, headers) != following[0].address
                    or any(insn.predicated or ambiguous_b3_access(insn)
                           or insn.mnemonic not in {"NOP", "MV", "MVK", "MVKH"} for insn in following)):
                cycles = -1
                break
            delay.extend(following)
            cycles += 1 + max(nop_cycles(insn) for insn in following)
            last = following[-1]
        if cycles == 5 and target not in {insn.address for insn in delay}:
            yield {
                "kind": "tail_wrapper",
                "address": target,
                "branch": {"address": branch.address, "size": branch.size, "mnemonic": branch.mnemonic},
                "delay_sites": [{"address": insn.address, "size": insn.size, "mnemonic": insn.mnemonic}
                                for insn in delay],
            }


def stack_tail_transfers(packets, headers, protected, heads):
    """Recognize a stack-restoring tail epilogue with all five delay cycles."""
    for window in zip(packets, packets[1:], packets[2:]):
        if any(len(packet) != 1 or packet[0].parallel or packet[0].predicated for packet in window):
            continue
        branch, restore, delay = (packet[0] for packet in window)
        target = BRANCH_TARGET.search(branch.operands) if branch.mnemonic in {"B", "BNOP"} else None
        restore_op = STACK_LINK_RESTORE.fullmatch(restore.operands) if restore.mnemonic == "LDW" else None
        if (not target or target[2] not in {None, "0"} or not restore_op or protected_load(restore, protected)
                or delay.mnemonic != "NOP" or delay.operands != "4"
                or after(branch, headers) != restore.address or after(restore, headers) != delay.address):
            continue
        address = int(target[1], 16)
        displacement = int(restore_op[1], 0) * 4
        if displacement and address in heads and not branch.address <= address < delay.end:
            yield {
                "kind": "tail_stack_restore",
                "address": address,
                "branch": {"address": branch.address, "size": branch.size, "mnemonic": branch.mnemonic},
                "restore": {"address": restore.address, "size": restore.size, "displacement": displacement},
                "delay": {"address": delay.address, "size": delay.size},
            }


def branch_sources(packets):
    sources = defaultdict(set)
    for packet in packets:
        for insn in packet:
            pattern = {"B": BRANCH_TARGET, "BNOP": BRANCH_TARGET, "CALLP": CALLP_TARGET}.get(insn.mnemonic)
            if insn.mnemonic in {"BDEC", "BPOS"}:
                pattern = CALLP_TARGET
            match = pattern.search(insn.operands) if pattern else None
            if match:
                sources[int(match[1], 16)].add(insn.address)
    return sources


def branch_destinations(packets):
    return set(branch_sources(packets))


def address_references(packets, headers, heads, jumps, destinations=None, fallthrough_guard=None):
    """Report locally formed code addresses without inferring how they are used."""
    if destinations is None:
        destinations = branch_destinations(packets)
    stub_starts = {jump["sequence"][0]["address"] for jump in jumps}
    for index, packet in enumerate(packets):
        if packet[0].parallel or any(insn.mnemonic in FLOW and insn != fallthrough_guard for insn in packet):
            continue
        for low in packet:
            if low.mnemonic not in {"MVK", "MVKL"} or low.address in stub_starts:
                continue
            low_operand = REGISTER_IMMEDIATE.fullmatch(low.operands)
            if low_operand is None:
                continue
            register = low_operand[2].upper()
            access = re.compile(rf"\b{register}\b", re.IGNORECASE)
            predicate = re.compile(rf"\b{low.predicate.lstrip('!')}\b") if low.predicated else None
            if any(insn != low and (call_register_write(insn, register, access)
                                   or (predicate and may_change_register(insn, predicate))) for insn in packet):
                continue
            previous = packet[-1]
            for following in packets[index + 1:index + 7]:
                if (following[0].parallel or after(previous, headers) != following[0].address
                        or any(insn.address in destinations for insn in following)):
                    break
                previous = following[-1]
                touching = [insn for insn in following if may_change_register(insn, access)]
                if not touching:
                    if any((insn.mnemonic in FLOW and insn != fallthrough_guard)
                           or (predicate and may_change_register(insn, predicate))
                           for insn in following):
                        break
                    continue
                high = touching[0]
                high_operand = REGISTER_IMMEDIATE.fullmatch(high.operands)
                if (len(touching) == 1 and high.mnemonic == "MVKH"
                        and high.predicate in {"", low.predicate}
                        and all(insn.mnemonic not in FLOW - {"CALLP"} or insn == fallthrough_guard
                                for insn in following)
                        and high_operand and high_operand[2].upper() == register):
                    target = (int(low_operand[1], 0) & 0xffff) | (int(high_operand[1], 0) & 0xffff0000)
                    if target in heads:
                        yield {
                            "kind": "address_reference",
                            "address": target,
                            "register": register,
                            "sequence": [{"address": insn.address, "size": insn.size} for insn in (low, high)],
                            **({"predicate": low.predicate} if low.predicated else {}),
                        }
                break


def local_writer(consumer, register, packets, index, headers, destinations, allow_writer_entry=False,
                 allow_writer_branch=False, skipped_for_path="", lookback=6, trace_call=False):
    """Find the closest local register writer, stopping at ambiguous flow."""
    access = re.compile(rf"\b{register}\b", re.IGNORECASE)
    condition = re.compile(rf"\b{consumer.predicate.lstrip('!')}\b") if consumer.predicated else None
    packet = packets[index]
    if any(insn.address in destinations for insn in packet):
        return None
    start = packet[0].address
    stable = True
    for previous in range(index - 1, max(-1, index - lookback - 1), -1):
        packet = packets[previous]
        entry = packet[0].address in destinations
        condition_write = any(condition and (
            scheduled_register_write(insn, consumer.predicate.lstrip("!"), condition) if trace_call
            else may_change_register(insn, condition)) for insn in packet)
        stable = stable and not condition_write
        skip = skipped_for_path if not trace_call or stable else ""
        flows = [insn for insn in packet if insn.mnemonic in FLOW and not opposite_branch(insn, skip)]
        adjacent_branch = (allow_writer_branch and previous == index - 1
                           and all(insn.mnemonic in {"B", "BNOP"} and insn.predicated for insn in flows))
        if (packet[0].parallel or after(packet[-1], headers) != start
                or any(insn.address in destinations for insn in packet[1:])
                or (flows and not adjacent_branch)
                or (condition_write and not trace_call)):
            return None
        writers = [insn for insn in packet if (scheduled_register_write(insn, register, access) if trace_call
                                               else may_change_register(insn, access))]
        if writers:
            writer = writers[0]
            if (len(writers) != 1 or (entry and not allow_writer_entry)
                    or (trace_call and writer.predicated and (not stable or writer.predicate != consumer.predicate))):
                return None
            return writer, previous
        if entry or flows:
            return None
        start = packet[0].address
    return None


def register_definition(consumer, register, packets, index, headers, definitions, destinations,
                        skipped_for_path="", lookback=6):
    writer = local_writer(consumer, register, packets, index, headers, destinations,
                          skipped_for_path=skipped_for_path, lookback=lookback)
    if writer is None:
        return None
    definition = definitions.get(writer[0].address)
    if (definition and definition["register"] == register
            and definition.get("predicate", "") in {"", consumer.predicate}):
        return definition
    return None


def call_register_write(insn, register, access):
    if insn.mnemonic == "LDW" and (WORD_LOAD.fullmatch(insn.operands) or INDEXED_LOAD.fullmatch(insn.operands)):
        return insn.operands.rsplit(",", 1)[1].strip().upper() == register
    if insn.mnemonic in {"ADD", "ADDK", "SUB", "ADDAB", "ADDAH", "ADDAW", "ADDAD", "SUBAW",
                         "AND", "ANDN", "OR", "SHL", "SHRU", "SHR", "MPY32", "MPYLI", "DADD",
                         "NEG", "SUBC", "LMBD", "NORM", "FADDSP", "FSUBSP", "INTSP",
                         "CMPEQ", "CMPGT", "CMPLT", "CMPGTU", "CMPLTU", "CMPEQSP", "CMPGTSP", "CMPLTSP",
                         "CMPEQDP", "CMPGTDP", "CMPLTDP", "MV", "MVK", "MVKL", "MVKH"}:
        return bool(access.search(insn.operands.rsplit(",", 1)[-1]))
    return may_change_register(insn, access)


def scheduled_register_write(insn, register, access):
    if insn.mnemonic in {"STB", "STH", "STW", "STNW", "STDW", "STNDW"} and "," in insn.operands:
        address = insn.operands.split(",", 1)[1]
        return ("++" in address or "--" in address) and bool(access.search(address))
    return call_register_write(insn, register, access)


def packet_stalls(packet, protected):
    return max((max(nop_cycles(insn), 4 if protected_load(insn, protected) else 0)
                for insn in packet), default=0)


def leaf_return_window(packets, headers, protected, location):
    """Collect the packets issued by a straight-line leaf through its B3 return."""
    start, offset = location
    executed = []
    remaining = None
    previous = None
    for index in range(start, min(start + 12, len(packets))):
        packet = packets[index][offset:] if index == start else packets[index]
        if (previous is not None and (packet[0].parallel or after(previous, headers) != packet[0].address)
                or any(insn.predicated or insn.mnemonic in {"IDLE", "SWE", "SWENR", "ESTOP0", "ESTOP1"}
                       for insn in packet)):
            return None
        controls = [insn for insn in packet if insn.mnemonic in FLOW]
        if controls:
            branch = controls[0]
            operand = BRANCH_REGISTER.fullmatch(branch.operands) if branch.mnemonic in {"B", "BNOP"} else None
            if (len(controls) != 1 or remaining is not None or not operand or operand[1].upper() != "B3"
                    or any(scheduled_register_write(insn, "B3", B3) for insn in executed)):
                return None
            remaining = 6
        executed.extend(packet)
        if remaining is not None:
            remaining -= 1 + packet_stalls(packet, protected)
            if remaining <= 0:
                return executed, branch
        previous = packet[-1]
    return None


def prior_redirect(packets, headers, index):
    """Reject a preceding transfer that might mature inside a new proof window."""
    next_address = packets[index][0].address
    elapsed = 0
    for packet in reversed(packets[max(0, index - 5):index]):
        if packet[0].parallel or after(packet[-1], headers) != next_address:
            break
        branches = [insn for insn in packet if insn.mnemonic in {"B", "BNOP", "BDEC", "BPOS", "CALLP"}]
        elapsed += 1 + max((min(nop_cycles(insn), 5) for insn in packet
                            if insn.mnemonic == "BNOP" or (insn.mnemonic == "NOP" and not insn.predicated)), default=0)
        if elapsed >= 6 or (len(branches) == 1 and branches[0].mnemonic == "CALLP" and not branches[0].predicated):
            break
        if branches:
            return True
        next_address = packet[0].address
    return False


def scheduled_address_references(packets, headers, protected, heads, entries):
    """Find stored code pointers whose address formation crosses scheduled flow."""
    locations = {insn.address: (index, offset) for index, packet in enumerate(packets)
                 for offset, insn in enumerate(packet)}
    leaf_windows = {}

    def site(insn):
        return {"address": insn.address, "size": insn.size, "mnemonic": insn.mnemonic}

    for low_index, packet in enumerate(packets):
        if packet[0].parallel:
            continue
        for low in packet:
            immediate = REGISTER_IMMEDIATE.fullmatch(low.operands) if low.mnemonic in {"MVK", "MVKL"} else None
            if not immediate or low.predicated:
                continue
            reg = immediate[2].upper()
            access = re.compile(rf"\b{reg}\b", re.IGNORECASE)
            if (any(insn != low and scheduled_register_write(insn, reg, access) for insn in packet)
                    or any(insn.address > low.address and insn.address in entries for insn in packet)):
                continue
            event = high = None
            delay = None
            copies = {}
            previous = packet[-1]
            for index in range(low_index, min(low_index + 10, len(packets))):
                block = packets[index]
                if index != low_index and (block[0].parallel or after(previous, headers) != block[0].address
                                           or any(insn.address in entries for insn in block)):
                    break
                previous = block[-1]
                flow = [insn for insn in block if insn.mnemonic in FLOW]
                if flow:
                    control = flow[0]
                    if (len(flow) != 1 or control.predicated or event or high
                            or any(insn.address in entries for insn in block[1:])
                            or prior_redirect(packets, headers, low_index)):
                        break
                    if control.mnemonic == "CALLP":
                        operand = CALLP_TARGET.search(control.operands)
                        if not operand or operand[2].upper() == reg:
                            break
                        target = int(operand[1], 16)
                        if target not in locations:
                            break
                        if target not in leaf_windows:
                            leaf_windows[target] = leaf_return_window(packets, headers, protected, locations[target])
                        window = leaf_windows[target]
                        if (not window or operand[2].upper() != "B3"
                                or any(scheduled_register_write(insn, reg, access) for insn in window[0]
                                       if insn != window[1])):
                            break
                        leaf, ret = window
                        event = {**site(control), "target": target, "link": "B3",
                                 "leaf_return": site(ret), "leaf_sites": [site(insn) for insn in leaf]}
                    elif control.mnemonic in {"B", "BNOP"}:
                        operand = BRANCH_TARGET.search(control.operands)
                        register = BRANCH_REGISTER.fullmatch(control.operands)
                        if not operand and not register:
                            break
                        event = {**site(control), **({"target": int(operand[1], 16)} if operand
                                                    else {"register": register[1].upper()})}
                        delay = 6
                    else:
                        break
                if high is not None:
                    used = None
                    for insn in block:
                        if insn.predicated or insn.mnemonic not in {"STW", "STDW", "STNDW"}:
                            continue
                        source = insn.operands.split(",", 1)[0].strip().upper()
                        used = next((name for name in source.split(":") if name in copies), None)
                        if used:
                            yield {"kind": "scheduled_address_reference", "address": address, "register": reg,
                                   "sequence": [site(low), site(high)], "via": event, "copies": copies[used],
                                   "store": {**site(insn), "source": source, "value_register": used}}
                            break
                    else:
                        next_copies = {name: trace for name, trace in copies.items()
                                       if not any(scheduled_register_write(insn, name, re.compile(rf"\b{name}\b"))
                                                  for insn in block)}
                        for insn in block:
                            copy = REGISTER_COPY.fullmatch(insn.operands) if insn.mnemonic == "MV" else None
                            if copy and not insn.predicated and copy[1].upper() in copies:
                                src, dst = (item.upper() for item in copy.groups())
                                dst_access = re.compile(rf"\b{dst}\b")
                                if not any(other != insn and scheduled_register_write(other, dst, dst_access)
                                           for other in block):
                                    next_copies[dst] = [*copies[src], {**site(insn), "source": src, "destination": dst}]
                        copies = next_copies
                        if not copies:
                            break
                    if used:
                        break
                elif index != low_index:
                    writers = [insn for insn in block if insn not in flow and scheduled_register_write(insn, reg, access)]
                    if writers:
                        candidate = writers[0]
                        upper = REGISTER_IMMEDIATE.fullmatch(candidate.operands) if candidate.mnemonic == "MVKH" else None
                        if not event or len(writers) != 1 or candidate.predicated or not upper or upper[2].upper() != reg:
                            break
                        address = (int(immediate[1], 0) & 0xffff) | (int(upper[1], 0) & 0xffff0000)
                        if address not in heads:
                            break
                        high = candidate
                        copies[reg] = []
                if delay is not None:
                    delay -= 1 + packet_stalls(block, protected)
                    if delay <= 0:
                        break


def load_ready(load, packets, start, end, protected):
    # Count only guaranteed stalls. BNOP inserts its NOPs on either path.
    cycles = 0
    for offset, packet in enumerate(packets[start:end]):
        stalls = max((min(nop_cycles(insn), 5) if insn.mnemonic == "BNOP" else nop_cycles(insn)
                      for insn in packet if not insn.predicated or insn.mnemonic == "BNOP"), default=0)
        if offset == 0 and protected_load(load, protected):
            stalls = max(stalls, 4)
        cycles += 1 + stalls
    return cycles >= 5


def call_load_source(branch, register, packets, index, headers, protected, definitions, entries, data_page=None):
    """Trace a branch register through local copies to a ready word load."""
    copies = []
    consumer, consumer_index = branch, index
    for _ in range(4):
        writer = local_writer(consumer, register, packets, consumer_index, headers, entries,
                              allow_writer_entry=True, skipped_for_path=consumer.predicate,
                              lookback=20, trace_call=True)
        if writer is None:
            break
        insn, writer_index = writer
        copy = REGISTER_COPY.fullmatch(insn.operands) if insn.mnemonic == "MV" else None
        if copy and copy[2].upper() == register:
            copies.append({"address": insn.address, "size": insn.size, "source": copy[1].upper(),
                           "destination": register})
            consumer, consumer_index, register = insn, writer_index, copy[1].upper()
            continue
        if insn.mnemonic != "LDW" or not load_ready(insn, packets, writer_index, consumer_index, protected):
            break
        indexed = INDEXED_LOAD.fullmatch(insn.operands)
        fixed = WORD_LOAD.fullmatch(insn.operands)
        if not (indexed or fixed) or (indexed or fixed).groups()[-1].upper() != register:
            break
        base = (indexed or fixed)[1].upper()
        load = {"address": insn.address, "size": insn.size, "base_register": base, "value_register": register}
        if indexed:
            load["index_register"] = indexed[2].upper()
        else:
            displacement = int(fixed[2], 0) * 4 if fixed[2] else int(fixed[3] or "0", 0)
            load["displacement"] = displacement
            base_writer = local_writer(insn, base, packets, writer_index, headers, entries,
                                       allow_writer_entry=True, lookback=20, trace_call=True)
            definition = definitions.get(base_writer[0].address) if base_writer else None
            if definition and definition.get("predicate"):
                definition = register_definition(insn, base, packets, writer_index, headers, definitions, entries)
            if definition and any(definition["sequence"][0]["address"] < address <= base_writer[0].address
                                  for address in entries):
                definition = None
            if base == "B14" and data_page and base_writer is None:
                b14 = re.compile(r"\bB14\b", re.IGNORECASE)
                previous = packets[max(0, writer_index - 20):writer_index]
                if not any(call_register_write(op, base, b14) for block in previous for op in block):
                    definition = data_page
                    load["base_source"] = "startup_dp"
            if definition and definition["register"] == base:
                slot = definition["address"] + displacement
                if 0 <= slot < 1 << 32 and slot % 4 == 0:
                    load.update(slot=slot, base_definition=definition["sequence"])
        return load, list(reversed(copies))
    return None, list(reversed(copies))


def startup_data_page(entry, packets, headers, definitions, data_ranges):
    """Find an absolute B14 binding in the straight-line ELF entry prologue."""
    cursor = entry
    binding = None
    b14 = re.compile(r"\bB14\b", re.IGNORECASE)
    start = next((i for i, packet in enumerate(packets) if packet[0].address == entry), len(packets))
    for packet in packets[start:start + 16]:
        if packet[0].address != cursor or packet[0].parallel or any(insn.mnemonic in FLOW for insn in packet):
            break
        for insn in packet:
            if call_register_write(insn, "B14", b14):
                binding = definitions.get(insn.address)
        cursor = after(packet[-1], headers)
    if (binding and not binding.get("predicate") and binding["register"] == "B14"
            and any(start <= binding["address"] < end for start, end in data_ranges)
            and all(row["register"] != "B14" or row["address"] == binding["address"]
                    for row in definitions.values())):
        return binding


def word_at(sections, slot):
    for start, data in sections:
        offset = slot - start
        if 0 <= offset and offset + 4 <= len(data):
            return int.from_bytes(data[offset:offset + 4], "little")
    return None


def packet_elapsed(packets, start, end):
    return sum(1 + max((nop_cycles(insn) for insn in packet
                        if not insn.predicated or insn.mnemonic == "BNOP"), default=0)
               for packet in packets[start:end])


def switch_bound(guard, packets, index, headers, destinations):
    writer = local_writer(guard._replace(predicate=""), guard.predicate, packets, index, headers, destinations,
                          allow_writer_entry=True, allow_writer_branch=True, lookback=12)
    if not writer:
        return None
    compare, compare_index = writer
    fields = compare.operands.split(",")
    if compare.predicated or compare.mnemonic not in {"CMPGTU", "CMPLTU"} or len(fields) != 3:
        return None
    left, right, predicate = (part.strip().upper() for part in fields)
    selector, limit = (left, right) if compare.mnemonic == "CMPGTU" else (right, left)
    if predicate != guard.predicate or not re.fullmatch(r"[AB]\d+", selector):
        return None
    predicate_access = re.compile(rf"\b{predicate}\b", re.IGNORECASE)
    if any(insn != compare and may_change_register(insn, predicate_access) for insn in packets[compare_index]):
        return None
    if re.fullmatch(r"[AB]\d+", limit):
        value = local_writer(compare, limit, packets, compare_index, headers, destinations,
                             allow_writer_entry=True, allow_writer_branch=True)
        if not value or value[0].mnemonic not in {"MVK", "MVKL"} or value[0].predicated:
            return None
        immediate = REGISTER_IMMEDIATE.fullmatch(value[0].operands)
        if not immediate or immediate[2].upper() != limit:
            return None
        limit = immediate[1]
    try:
        size = int(limit, 0) + 1
    except ValueError:
        return None
    return (compare, compare_index, size, selector) if 1 < size <= 256 else None


def affine_reader(packets, start, compare_index, condition):
    """Read a register as a constant plus one symbolic value times a scale."""
    mask = 0xffffffff

    def combine(left, right, sign):
        atom_a, scale_a, constant_a = left
        atom_b, scale_b, constant_b = right
        if atom_a and atom_b and atom_a != atom_b:
            return None
        scale = (scale_a + sign * scale_b) & mask
        return ((atom_a or atom_b) if scale else None, scale, (constant_a + sign * constant_b) & mask)

    @lru_cache(maxsize=None)
    def read(value, index):
        if not re.fullmatch(r"[AB]\d+", value):
            try:
                return None, 0, int(value, 0) & mask
            except ValueError:
                return None
        access = re.compile(rf"\b{value}\b", re.IGNORECASE)
        for cursor in range(index - 1, start - 1, -1):
            writers = []
            for insn in packets[cursor]:
                args = [arg.strip().upper() for arg in insn.operands.split(",")]
                if (cursor > compare_index and insn.predicate
                        and insn.predicate == condition[1:]):
                    continue
                if insn.mnemonic in {"MVK", "MVKL", "MVKH", "MV", "ADD", "SUB", "ADDK", "SHL",
                                      "CMPGTU", "CMPLTU", "CMPEQ"}:
                    modifies = args[-1] == value
                else:
                    modifies = may_change_register(insn, access)
                if modifies:
                    writers.append((insn, args))
            if not writers:
                continue
            if len(writers) != 1:
                return None
            insn, args = writers[0]
            opaque = (insn.address, value), 1, 0
            if args[-1] != value or (insn.predicated
                                     and (cursor <= compare_index or insn.predicate != condition)):
                return opaque
            if insn.mnemonic in {"MVK", "MVKL", "MV"} and len(args) == 2:
                return read(args[0], cursor)
            if insn.mnemonic == "MVKH" and len(args) == 2:
                low, high = read(value, cursor), read(args[0], cursor)
                if low and high and low[0] is None and high[0] is None:
                    return None, 0, (low[2] & 0xffff) | (high[2] & 0xffff0000)
            if insn.mnemonic in {"ADD", "SUB", "ADDK"} and len(args) in {2, 3}:
                left, right = read(args[0], cursor), read(args[1], cursor)
                if left and right:
                    return combine(left, right, -1 if insn.mnemonic == "SUB" else 1)
            if insn.mnemonic == "SHL" and len(args) == 3:
                source, count = read(args[0], cursor), read(args[1], cursor)
                if source and count and count[0] is None and count[2] < 32:
                    return source[0], (source[1] << count[2]) & mask, (source[2] << count[2]) & mask
            return opaque
        return (start, value), 1, 0

    return read


def switch_affine_reader(packets, headers, ingress, compare_index, condition):
    start = compare_index
    for previous in range(compare_index - 1, max(-1, compare_index - 9), -1):
        packet = packets[previous]
        if (any(insn.address in ingress for insn in packets[start])
                or packet[0].parallel or after(packet[-1], headers) != packets[start][0].address
                or any(insn.address in ingress for insn in packet[1:])
                or any(insn.mnemonic in FLOW and (insn.mnemonic not in {"B", "BNOP"} or not insn.predicated)
                       for insn in packet)):
            break
        start = previous
    return affine_reader(packets, start, compare_index, condition)


def scaled_index_matches(packets, headers, ingress, compare_index, selector, add_index, offset, condition,
                         base, table_address):
    read = switch_affine_reader(packets, headers, ingress, compare_index, condition)
    if read(base, add_index) != (None, 0, table_address):
        return False
    value, scaled = read(selector, compare_index), read(offset, add_index)
    return bool(value and scaled and scaled == (value[0], (value[1] * 4) & 0xffffffff,
                                                (value[2] * 4) & 0xffffffff))


def scaled_switch_base(load, packets, index, headers, definitions, destinations, start, size):
    load_op = WORD_LOAD.fullmatch(load.operands)
    if not load_op or int(load_op[2] or load_op[3] or "0", 0):
        return None
    pointer, destination = load_op[1].upper(), load_op[4].upper()
    writer = local_writer(load, pointer, packets, index, headers, destinations)
    if not writer:
        return None
    add, add_index = writer
    args = [arg.strip().upper() for arg in add.operands.split(",")]
    if (add.mnemonic != "ADD" or add.predicate not in {"", load.predicate}
            or len(args) != 3 or args[2] != pointer or any(not re.fullmatch(r"[AB]\d+", arg) for arg in args)):
        return None
    choices = []
    for base, offset in (args[:2], args[1::-1]):
        definition = register_definition(add._replace(predicate=load.predicate), base, packets, add_index,
                                         headers, definitions, destinations)
        if definition is None and load.predicated:
            definition = register_definition(add._replace(predicate=""), base, packets, add_index,
                                             headers, definitions, destinations, skipped_for_path=load.predicate)
        if definition and start <= definition["address"] < start + size:
            choices.append((base, destination, definition, (add, add_index, offset, pointer)))
    return choices[0] if len(choices) == 1 else None


def indexed_switch_base(load, base, packets, index, headers, definitions, destinations, addresses,
                        guard, compare_index, condition):
    definition = register_definition(load, base, packets, index, headers, definitions, destinations)
    if not definition and load.predicated:
        definition = register_definition(load._replace(predicate=""), base, packets, index,
                                         headers, definitions, destinations)
    if definition and definition["address"] in addresses:
        return definition
    # A split address may be completed in the default branch's delay slots,
    # or be written only on the in-range path before an unpredicated load.
    window = packets[compare_index:index + 1]
    local = {row["sequence"][1]["address"]: row for row in
             address_references(window, headers, addresses, (), destinations, fallthrough_guard=guard)}
    return register_definition(load._replace(predicate=condition), base, packets, index, headers,
                               ChainMap(local, definitions),
                               destinations, skipped_for_path=condition, lookback=len(window))


def switch_dispatches(packets, headers, protected, heads, definitions, destinations, table, entries):
    """Recover indexed LDW/branch switches with a local unsigned bounds check."""
    start, data = table
    addresses = range((start + 3) & ~3, start + len(data), 4)
    ingress = destinations | entries
    for index, packet in enumerate(packets):
        for load in packet:
            if load.mnemonic != "LDW":
                continue
            indexed = INDEXED_LOAD.fullmatch(load.operands)
            if indexed:
                base, selector, destination = (value.upper() for value in indexed.groups())
                scaled = None
            else:
                addressing = scaled_switch_base(load, packets, index, headers, definitions, destinations,
                                               start, len(data))
                if not addressing:
                    continue
                base, destination, definition, scaled = addressing
                selector = None

            jump = None
            last = packet[-1]
            written = re.compile(rf"\b{destination}\b", re.IGNORECASE)
            for jump_index in range(index + 1, min(index + 7, len(packets))):
                following = packets[jump_index]
                if following[0].parallel or after(last, headers) != following[0].address:
                    break
                last = following[-1]
                branches = [insn for insn in following if insn.mnemonic in FLOW]
                if branches:
                    branch = branches[0]
                    register = BRANCH_REGISTER.fullmatch(branch.operands)
                    if (len(branches) == 1 and branch.mnemonic in {"B", "BNOP"} and register
                            and register[1].upper() == destination):
                        jump = branch
                    break
                if any(may_change_register(insn, written) for insn in following):
                    break
            if jump is None or (not protected_load(load, protected)
                                and packet_elapsed(packets, index, jump_index) < 5):
                continue

            for guard_index in range(index, max(-1, index - 12), -1):
                guards = [insn for insn in packets[guard_index] if insn.mnemonic in FLOW]
                if not guards:
                    continue
                guard = guards[0]
                guard_target = BRANCH_TARGET.search(guard.operands)
                if (len(guards) != 1 or guard.mnemonic not in {"B", "BNOP"} or not guard.predicated
                        or guard.predicate.startswith("!") or not guard_target):
                    break
                default = int(guard_target[1], 16)
                if default not in heads or load.address <= default <= jump.address:
                    break
                opposite = "!" + guard.predicate
                if jump.predicated and destination == guard.predicate:
                    break
                if any(site.predicate != opposite and
                       (site.predicated or packet_elapsed(packets, guard_index, position) < 6)
                       for site, position in ((load, index), (jump, jump_index))):
                    break
                bound = switch_bound(guard, packets, guard_index, headers, destinations)
                if not bound:
                    break
                compare, compare_index, count, bounded = bound
                predicate_access = re.compile(rf"\b{guard.predicate}\b", re.IGNORECASE)
                if has_conflicting_predecessor(packets, guard_index, headers, protected, guard.predicate,
                                               predicate_access, entries):
                    break
                if scaled:
                    table_address = definition["address"]
                    if table_address not in addresses:
                        break
                    if not scaled_index_matches(packets, headers, ingress, compare_index, bounded, scaled[1],
                                                scaled[2], opposite, base, table_address):
                        break
                window = packets[compare_index:jump_index + 1]
                if (any(after(left[-1], headers) != right[0].address for left, right in zip(window, window[1:]))
                        or any(block[0].parallel for block in window)
                        or any(insn.address in destinations or insn.address in entries
                               for block in window[1:] for insn in block)
                        or any(insn not in {guard, load, jump} and
                               (insn.mnemonic in FLOW or may_change_register(insn, predicate_access))
                               for block in window[1:] for insn in block)):
                    break
                if indexed:
                    read = switch_affine_reader(packets, headers, ingress, compare_index, opposite)
                    selector_value = read(bounded, compare_index)
                    if not selector_value or selector_value != read(selector, index):
                        break
                    definition = indexed_switch_base(load, base, packets, index, headers, definitions,
                                                     destinations, addresses, guard, compare_index, opposite)
                    if not definition or definition["address"] not in addresses:
                        break
                    table_address = definition["address"]
                offset = table_address - start
                raw = data[offset:offset + count * 4]
                if len(raw) != count * 4:
                    break
                targets = [int.from_bytes(raw[pos:pos + 4], "little") for pos in range(0, len(raw), 4)]
                if all(target in heads for target in targets):
                    yield {"table": table_address, "default": default, "targets": targets,
                           "base_register": base, "index_register": selector, "target_register": destination,
                           "base_definition": definition["sequence"],
                           **({"address_add": {"address": scaled[0].address, "size": scaled[0].size,
                                               "offset_register": scaled[2], "pointer_register": scaled[3]}}
                              if scaled else {}),
                           "compare": {"address": compare.address, "size": compare.size, "mnemonic": compare.mnemonic},
                           "guard": {"address": guard.address, "size": guard.size, "mnemonic": guard.mnemonic},
                           "load": {"address": load.address, "size": load.size},
                           "jump": {"address": jump.address, "size": jump.size, "mnemonic": jump.mnemonic}}
                break


PATH_ARITHMETIC = {"ADD": operator.add, "ADDK": operator.add, "SUB": operator.sub,
                   "CMPLTU": operator.lt, "CMPGTU": operator.gt, "SHL": operator.lshift}
NARROW_EXTRACT = re.compile(r"([AB]\d+)\s*,\s*(\d+)\s*,\s*(\d+)\s*,\s*([AB]\d+)", re.IGNORECASE)
REGISTER = re.compile(r"[AB]\d+")
WORD_MASK = 0xffffffff


class UnknownSwitchPath(Exception):
    pass


class SwitchExit(NamedTuple):
    branch: Instruction
    address: int
    branches: tuple


class SwitchRead(NamedTuple):
    slot: int
    load: Instruction
    jump: Instruction
    pointer: str
    register: str
    proof: tuple
    branches: tuple


def switch_path_value(insn, args, registers, definitions):
    def read(arg):
        return registers[arg][0] if REGISTER.fullmatch(arg) else int(arg, 0) & WORD_MASK

    op = insn.mnemonic
    proof = None
    if op in {"MV", "MVK", "MVKL"} and len(args) == 2:
        value = read(args[0])
    elif op == "MVKH" and len(args) == 2:
        dest = args[1]
        value = (read(args[0]) & 0xffff0000) | (read(dest) & 0xffff)
        definition = definitions.get(insn.address)
        if definition and registers[dest][1].address != definition["sequence"][0]["address"]:
            raise UnknownSwitchPath
    elif (op in PATH_ARITHMETIC and len(args) == (2 if op == "ADDK" else 3)):
        left, right = (read(arg) for arg in args[:2])
        if op == "SHL" and right > 31:
            raise UnknownSwitchPath
        value = PATH_ARITHMETIC[op](left, right)
        if op == "ADD" and all(arg in registers for arg in args[:2]):
            for base, offset in (args[:2], args[1::-1]):
                base_value, writer, _ = registers[base]
                definition = definitions.get(writer.address)
                if definition and base_value == definition["address"]:
                    if proof:
                        raise UnknownSwitchPath
                    proof = (definition, offset, insn)
    else:
        raise UnknownSwitchPath
    return int(value) & WORD_MASK, insn, proof


def switch_path_transfer(load, next_pc, region, headers, protected, visited):
    """Validate the word load through its unpredicated register branch."""
    cycles = 5 if protected_load(load, protected) else 1
    while next_pc in region:
        packet = region[next_pc]
        if len(packet) != 1 or packet[0].predicated:
            break
        insn = packet[0]
        visited.add(insn.address)
        if insn.mnemonic != "NOP":
            if cycles >= 5 and insn.mnemonic == "BNOP":
                register = BRANCH_REGISTER.fullmatch(insn.operands)
                if register and register[2] == "5":
                    return insn, register[1].upper()
            break
        cycles += 1 + nop_cycles(insn)
        next_pc = after(insn, headers)
    raise UnknownSwitchPath


def follow_switch_path(region, start, seed, extract, selector, headers, protected, definitions, visited):
    registers = {}
    branches = []
    pc, cycle, pending = start, 0, None
    width = 32 - int(extract[2])
    seed_value = selector
    if seed.mnemonic == "EXT" and selector & (1 << (width - 1)):
        seed_value -= 1 << width
    for _ in region:
        packet = region[pc]
        visited.update(insn.address for insn in packet)
        next_pc = after(packet[-1], headers)
        flows = [insn for insn in packet if insn.mnemonic in FLOW]
        if len(flows) > 1:
            raise UnknownSwitchPath
        if flows and not pending:
            branch = flows[0]
            target = BRANCH_TARGET.search(branch.operands)
            if branch.mnemonic == "BNOP" and not branch.predicated and target and target[2] == "5":
                # These coissued loads cannot affect the direct branch, and
                # the five NOPs prevent any subsequent packet from issuing.
                if any(insn != branch and (insn.mnemonic != "LDW" or protected_load(insn, protected))
                       for insn in packet):
                    raise UnknownSwitchPath
                return SwitchExit(branch, int(target[1], 16), tuple(branches))
        elapsed = 1
        writes = {}
        # All operands in this execute packet see the pre-packet state.
        for insn in packet:
            if insn.mnemonic == "BNOP":
                elapsed = max(elapsed, 1 + nop_cycles(insn))
            if insn.predicated:
                value = registers[insn.predicate.lstrip("!")][0]
                if bool(value) == insn.predicate.startswith("!"):
                    continue
            if insn.mnemonic == "NOP":
                elapsed = max(elapsed, 1 + nop_cycles(insn))
                continue
            if insn.mnemonic in {"B", "BNOP"}:
                target = BRANCH_TARGET.search(insn.operands)
                if not target or pending or elapsed > 6:
                    raise UnknownSwitchPath
                address = int(target[1], 16)
                if address <= pc:
                    raise UnknownSwitchPath
                pending = cycle + 6, address
                branches.append((insn, address))
                continue
            if insn.mnemonic == "LDW":
                operand = WORD_LOAD.fullmatch(insn.operands)
                if (not operand or int(operand[2] or operand[3] or "0", 0)
                        or pending or len(packet) != 1):
                    raise UnknownSwitchPath
                pointer, dest = operand[1].upper(), operand[4].upper()
                slot, _, proof = registers[pointer]
                jump, target_register = switch_path_transfer(insn, next_pc, region, headers, protected, visited)
                if not proof or target_register != dest:
                    raise UnknownSwitchPath
                return SwitchRead(slot, insn, jump, pointer, dest, proof, tuple(branches))
            args = [part.strip().upper() for part in insn.operands.split(",")]
            dest = args[-1]
            if not REGISTER.fullmatch(dest) or dest in writes:
                raise UnknownSwitchPath
            writes[dest] = ((seed_value & WORD_MASK, insn, None) if insn == seed
                            else switch_path_value(insn, args, registers, definitions))
        registers.update(writes)
        cycle += elapsed
        if pending and cycle >= pending[0]:
            if cycle != pending[0]:
                raise UnknownSwitchPath
            _, next_pc = pending
            pending = None
        pc = next_pc
    raise UnknownSwitchPath


def pending_switch_writes(packets, first, headers, entries, accessed):
    """Reject effects from before the window that could still write its registers."""
    cycles = 0
    end = packets[first][0].address
    for block in reversed(packets[max(0, first - 9):first]):
        if cycles >= 9 or after(block[-1], headers) != end:
            break
        end = block[0].address
        if any(insn.mnemonic == "CALLP" and not insn.predicated for insn in block):
            # The local continuation runs after the call and return delays.
            break
        if any(insn.mnemonic == "BNOP" and not insn.predicated
               and insn.operands.upper().replace(" ", "") == "B3,5" for insn in block):
            break
        extra = max((min(nop_cycles(insn), 5) for insn in block
                     if insn.mnemonic == "BNOP" or (insn.mnemonic == "NOP" and not insn.predicated)), default=0)
        cycles += 1 + extra
        for insn in block:
            op = insn.mnemonic
            if op in {"MV", "MVK", "MVKL", "MVKH", "EXT", "EXTU", "NOP", "SET", "CLR", "XOR",
                      "B", "BNOP", "BDEC", "BPOS", "CALLP"} or op in PATH_ARITHMETIC or op.startswith("ST"):
                continue
            # Loads have four delay slots. For other operations use the
            # longest C66x register-result delay (MPYDP/MPYID, nine slots).
            is_load = op.startswith("LD")
            operands = insn.operands
            if is_load and "++" not in operands and "--" not in operands:
                operands = operands.rsplit(",", 1)[-1]
            if cycles <= (4 if is_load else 9) and (op in FLOW or accessed.search(operands)):
                return True
        if end in entries and cycles < 9:
            return True
    return False


def split_switch_dispatches(packets, headers, protected, heads, definitions, sources, table, entries):
    """Exhaust a narrow selector through a local split switch and its default."""
    start, data = table
    words = {start + pos: int.from_bytes(data[pos:pos + 4], "little")
             for pos in range(0, len(data) - 3, 4) if (start + pos) % 4 == 0}
    entries = entries | set(words.values())
    predecessor_entries = entries | sources.keys()

    def site(insn):
        return {"address": insn.address, "size": insn.size, "mnemonic": insn.mnemonic}

    for index, packet in enumerate(packets):
        seed = packet[0]
        if len(packet) != 1 or seed.predicated or seed.mnemonic not in {"EXT", "EXTU"}:
            continue
        extract = NARROW_EXTRACT.fullmatch(seed.operands)
        if not extract or not 24 <= int(extract[2]) == int(extract[3]) <= 31:
            continue
        first = index
        for previous in range(index - 1, max(-1, index - 5), -1):
            block = packets[previous]
            current = packets[first][0].address
            if (current in entries or current in sources or block[0].parallel or after(block[-1], headers) != current
                    or any(insn.predicated or insn.mnemonic not in {"MVK", "MVKL", "NOP"} for insn in block)):
                break
            first = previous
        region = {}
        cursor = packets[first][0].address
        for block in packets[first:index + 40]:
            if block[0].parallel or block[0].address != cursor:
                break
            region[cursor] = block
            cursor = after(block[-1], headers)
        bases = {definitions[insn.address]["address"] for block in region.values() for insn in block
                 if insn.address in definitions} & words.keys()
        if len(bases) < 2 or has_conflicting_predecessor(
                packets, first, headers, protected, "", None, entries):
            continue
        visited, internal = set(), set()
        paths = defaultdict(lambda: defaultdict(list))
        defaults = set()
        try:
            for selector in range(1 << (32 - int(extract[2]))):
                outcome = follow_switch_path(region, packets[first][0].address, seed, extract, selector,
                                             headers, protected, definitions, visited)
                internal.update((address, branch.address) for branch, address in outcome.branches)
                if isinstance(outcome, SwitchExit):
                    defaults.add((outcome.branch, outcome.address))
                    continue
                key = outcome.load, outcome.jump, outcome.pointer, outcome.register
                paths[key][outcome.slot].append((selector, outcome.proof, outcome.branches))
        except (UnknownSwitchPath, KeyError, ValueError):
            continue
        if len(paths) < 2 or len(defaults) != 1:
            continue
        default_branch, default = next(iter(defaults))
        first_address = packets[first][0].address
        last_address = max(visited)
        if (default not in heads or first_address <= default <= last_address
                or any(first_address < address <= last_address
                       and (address in entries or any((address, source) not in internal
                                                      for source in sources.get(address, ())))
                       for address in predecessor_entries)):
            continue
        # EXT/EXTU abstracts its source to all values in the field. Any
        # other register used by the evaluated region must have settled.
        accessed = {name for block in region.values() for insn in block
                    if insn.address in visited and insn != seed
                    for name in re.findall(r"\b[AB]\d+\b", insn.operands.upper())}
        accessed.add(extract[4].upper())
        if pending_switch_writes(packets, first, headers, predecessor_entries,
                                 re.compile(rf"\b(?:{'|'.join(sorted(accessed))})\b", re.IGNORECASE)):
            continue
        rows = []
        for (load, jump, pointer, dest), slots in sorted(paths.items(), key=lambda item: min(item[1])):
            ordered = sorted(slots)
            base = ordered[0]
            _, proof, branches = slots[base][0]
            definition, offset, add = proof
            if (base != definition["address"] or ordered != list(range(base, base + 4 * len(slots), 4))
                    or (rows and base != rows[-1]["table"] + 4 * len(rows[-1]["targets"]))
                    or any(slot not in words or words[slot] not in heads for slot in ordered)
                    or any(other_proof != proof or other_branches != branches
                           for slot in ordered for _, other_proof, other_branches in slots[slot])):
                break
            rows.append({
                "table": base, "default": default, "targets": [words[slot] for slot in ordered],
                "base_register": definition["register"], "target_register": dest,
                "base_definition": definition["sequence"],
                "address_add": {**site(add), "offset_register": offset, "pointer_register": pointer},
                "guard": site(default_branch), "load": site(load), "jump": site(jump),
                "path": {"seed": site(seed), "input_register": extract[1].upper(), "shift": int(extract[2]),
                         "output_register": extract[4].upper(),
                         "branches": [{**site(branch), "target": target} for branch, target in branches],
                         "selectors": [[selector for selector, _, _ in slots[slot]] for slot in ordered]},
            })
        else:
            yield from rows


def disassemble(elf_path, dis6x="auto", *, backend=None, c6xdis=None, isa=None):
    from tic6x_tool.disasm.base import disassemble_elf
    if backend is not None:
        return disassemble_elf(Path(elf_path), backend=backend, dis6x=dis6x if dis6x != "auto" else None, c6xdis=c6xdis, isa=isa)
    return disassemble_elf(Path(elf_path), backend=dis6x, c6xdis=c6xdis, isa=isa)


def collect_candidates(elf_path, dis6x):
    with elf_path.open("rb") as stream:
        elf = ELFFile(stream)
        sections = executable_sections(elf)
        entry = elf["e_entry"]
        rom_layout = rom_init.read_layout(elf)
        readonly = [(section["sh_addr"], section.data()) for section in elf.iter_sections()
                    if section["sh_type"] == "SHT_PROGBITS" and section["sh_flags"] & SH_FLAGS.SHF_ALLOC
                    and not section["sh_flags"] & (SH_FLAGS.SHF_WRITE | SH_FLAGS.SHF_EXECINSTR)]
        data_ranges = [(section["sh_addr"], section["sh_addr"] + section["sh_size"])
                       for section in elf.iter_sections() if section["sh_flags"] & SH_FLAGS.SHF_ALLOC
                       and not section["sh_flags"] & SH_FLAGS.SHF_EXECINSTR and section["sh_size"]]
        static_executable = elf.get_section_by_name(".dynamic") is None
        switch = elf.get_section_by_name(".switch")
        switch_table = ((switch["sh_addr"], switch.data()) if switch is not None
                        and switch["sh_type"] == "SHT_PROGBITS" and switch["sh_flags"] & SH_FLAGS.SHF_ALLOC
                        and not switch["sh_flags"] & (SH_FLAGS.SHF_WRITE | SH_FLAGS.SHF_EXECINSTR) else None)
    ranges = [(address, address + len(data)) for (_, address), data in sections.items()]
    output = disassemble(elf_path, dis6x)

    packets, headers, protected = parse_listing(output, ranges)
    if not packets:
        raise ValueError("dis6x returned no instructions in executable sections")
    heads = {insn.address for packet in packets for insn in packet}
    jumps = list(register_jumps(packets, headers, heads))
    sources = branch_sources(packets)
    destinations = set(sources)
    values = list(address_references(packets, headers, range(1 << 32), jumps, destinations))
    references = [reference for reference in values if reference["address"] in heads]
    definitions = {reference["sequence"][1]["address"]: reference for reference in values}
    rom_references = ()
    if rom_layout and rom_layout[3] is None:
        start, data, _, _ = rom_layout
        rom_references = (item for item in values if start <= item["address"] <= start + len(data))
    initialized, initial_memory = rom_init.recover(rom_layout, heads, rom_references)
    initial_pointers = {item["slot"]: item["address"]
                        for item in (initialized or {}).get("address_references", ())}
    data_page = startup_data_page(entry, packets, headers, definitions, data_ranges) if static_executable else None
    known_targets = destinations | {entry} | {ref["address"] for ref in references} | set(initial_pointers.values())

    grouped = defaultdict(list)
    unresolved = 0
    unresolved_register_calls = []
    continuations = set()
    for index, packet in enumerate(packets):
        for insn in packet:
            if insn.mnemonic not in {"CALLP", "B", "BNOP"}:
                continue
            site = {"address": insn.address, "size": insn.size, "mnemonic": insn.mnemonic}
            if insn.mnemonic == "CALLP":
                operand = CALLP_TARGET.search(insn.operands)
                if operand is None:
                    raise ValueError(f"unrecognized CALLP operands at {insn.address:#x}: {insn.operands}")
                site["link"] = operand[2].upper()
                target = int(operand[1], 16)
            else:
                operand = BRANCH_TARGET.search(insn.operands)
                register = None if operand else BRANCH_REGISTER.fullmatch(insn.operands)
                if operand is None and register is None:
                    continue
                nop_count = int((operand or register)[2] or 0)
                link = delayed_link(insn, nop_count, packets, index, headers, protected)
                if link:
                    writer, return_address = link
                else:
                    split = split_delayed_link(insn, nop_count, packets, index, headers, protected)
                    if not split:
                        continue
                    low, writer, return_address = split
                    site["link_definition"] = [{"address": part.address, "size": part.size} for part in (low, writer)]
                    continuations.add((return_address, low.address, writer.address))
                site.update(link="B3", link_site=writer.address, link_size=writer.size, return_address=return_address)
                if insn.predicated:
                    site["predicate"] = insn.predicate
                if operand:
                    target = int(operand[1], 16)
                else:
                    name = register[1].upper()
                    definition = register_definition(insn, name, packets, index, headers, definitions, destinations)
                    site["target_register"] = name
                    if definition and definition["address"] in heads:
                        site["target_definition"] = definition["sequence"]
                        target = definition["address"]
                    else:
                        load, copies = call_load_source(
                            insn, name, packets, index, headers, protected, definitions, known_targets, data_page)
                        target = None
                        if copies:
                            site["target_copies"] = copies
                        if load:
                            slot = load.get("slot")
                            if slot is not None and any(start <= slot and slot + 4 <= end for start, end in data_ranges):
                                site["target_load"] = load
                                if "base_source" not in load:
                                    target = word_at(readonly, slot)
                                initial_value = word_at(initial_memory, slot)
                                if initial_value is not None:
                                    site["initial_value"] = initial_value
                                if slot in initial_pointers:
                                    site["initial_target"] = initial_pointers[slot]
                            else:
                                site["target_origin"] = {key: value for key, value in load.items()
                                                         if key not in {"slot", "base_definition", "base_source"}}
                        if target not in heads:
                            unresolved_register_calls.append(site)
                            continue
            if target in heads:
                grouped[target].append(site)
            else:
                unresolved += 1

    evidence = [{"kind": "elf_entry", "address": entry}] if entry in heads else []
    for jump in jumps:
        stub = jump["sequence"][0]["address"]
        jump["incoming_call_sites"] = [site["address"] for site in grouped.get(stub, ())]
        evidence.append(jump)
    evidence.extend(row for row in references if row["register"] != "B3"
                    or (row["address"], *(step["address"] for step in row["sequence"])) not in continuations)
    evidence.extend(scheduled_address_references(packets, headers, protected, heads, known_targets))
    vectors = interrupt_vector_tables(packets, headers, sections, definitions, destinations)
    evidence.extend({"kind": "interrupt_vector", "address": vector["address"]}
                    for table in vectors for vector in table["vectors"])
    if initialized:
        evidence.extend({"kind": "cinit_handler", **handler} for handler in initialized.get("handlers", ()))
    roots = set(grouped) | {item["address"] for item in evidence if item["kind"] not in CODE_ADDRESS_EVIDENCE}
    evidence.extend(tail_wrappers(packets, headers, heads, roots))
    evidence.extend(stack_tail_transfers(packets, headers, protected, heads))
    switches = None
    if switch_table:
        start, data = switch_table
        known_entries = roots | {item["address"] for item in evidence if item["kind"] in CODE_ADDRESS_EVIDENCE}
        known_entries.update(initial_pointers.values())
        switches = {
            "address": start,
            "size": len(data),
            "words": [int.from_bytes(data[offset:offset + 4], "little")
                      for offset in range(0, len(data) - 3, 4)],
            "trailing_bytes": data[len(data) & ~3:].hex(),
            "dispatches": [
                *switch_dispatches(packets, headers, protected, heads, definitions, destinations, switch_table, roots),
                *split_switch_dispatches(
                    packets, headers, protected, heads, definitions, sources, switch_table, known_entries),
            ],
        }

    return {
        "input_sha256": sha256(elf_path),
        "unresolved_call_sites": unresolved,
        "unresolved_register_calls": unresolved_register_calls,
        "candidates": [{"address": target, "call_sites": grouped[target]} for target in sorted(grouped)],
        "entry_evidence": evidence,
        "interrupt_vectors": vectors,
        "rom_init": initialized,
        **({"data_page": data_page} if data_page else {}),
        "switch": switches,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("--backend", default="auto", choices=["auto", "dis6x", "c6xdis"],
                        help="disassembler backend (default: auto)")
    parser.add_argument("--dis6x", default=None, help="TI dis6x executable")
    parser.add_argument("--c6xdis", default=None, help="tic6x-emu c6xdis executable")
    parser.add_argument("--isa", default=None, choices=["c66x", "c674x", "c64x+"],
                        help="override target ISA (default: detect from ELF attributes)")
    parser.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args()

    from tic6x_tool.disasm.base import resolve_backend
    try:
        impl = resolve_backend(args.backend, dis6x=args.dis6x, c6xdis=args.c6xdis, isa=args.isa)
        report = collect_candidates(args.elf, impl)
        args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, ELFError, RuntimeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    print(f"{args.output}: {len(report['candidates'])} call targets, "
          f"{report['unresolved_call_sites']} unresolved call sites, "
          f"{len(report['entry_evidence'])} entry evidence records")


if __name__ == "__main__":
    main()
