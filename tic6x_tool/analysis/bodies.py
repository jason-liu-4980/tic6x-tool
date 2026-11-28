#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Recover reachable C66x instruction ranges from a call-candidate report."""

import argparse
import json
import re
import subprocess
from bisect import bisect_left, bisect_right
from collections import defaultdict
from functools import lru_cache
from itertools import product
from pathlib import Path
from typing import NamedTuple

from elftools.common.exceptions import ELFError
from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile

from tic6x_tool.analysis.candidates import (B3, CALLP_TARGET, CODE_ADDRESS_EVIDENCE, FLOW, REGISTER_COPY, REGISTER_IMMEDIATE,
                            RETURN_LINK, WORD_MASK, after, call_register_write, disassemble, executable_sections,
                            nop_cycles, parse_listing, protected_load, scheduled_register_write, sha256, tail_wrappers,
                            writable_ranges)
from tic6x_tool.analysis.callback_tables import callback_tables
from tic6x_tool.analysis.callback_handles import attach_callback_handles
from tic6x_tool.analysis.indirect_tails import recover_indirect_tails
from tic6x_tool.analysis.register_branches import LeafProofs, recover_register_branches
from tic6x_tool.analysis.forward_contexts import attach_zero_slot_guards
from tic6x_tool.analysis.table_initializers import attach_table_initializers
from tic6x_tool.analysis.interrupt_dispatch import recover_interrupt_dispatches
from tic6x_tool.analysis.software_loops import KERNELS, attach_loop_counts, recover_software_loops
from tic6x_tool.analysis.rom_dispatch import prove_rom_dispatches
from tic6x_tool.analysis.rom_init import read_layout
from tic6x_tool.analysis.scoped_slots import trace_register_calls, trace_slot_stores
from tic6x_tool.analysis.guarded_stores import guarded_parameter_stores
from tic6x_tool.analysis.indexed_guards import attach_published_tables
from tic6x_tool.analysis.list_guards import bind_list_handles, recover_global_list_guards, recover_list_guards
from tic6x_tool.analysis.queue_guards import recover_queue_guards
from tic6x_tool.analysis.queue_initializers import attach_queue_initializations
from tic6x_tool.analysis.startup_pointers import startup_memory, startup_word
from tic6x_tool.analysis.startup_paths import recover_startup_paths
from tic6x_tool.analysis.task_contexts import recover_context_builders, recover_stack_contexts, recover_task_contexts
from tic6x_tool.analysis.tail_contexts import attach_tail_contexts
from tic6x_tool.analysis.pointer_origins import LocalValues, callback_contexts, register_access, site, slot_writes
from tic6x_tool.analysis.registry_callbacks import covered_instructions, delay, operands, register_writer, registry_callbacks

BRANCHES = {"B", "BNOP", "BDEC", "BPOS", "CALLP"}
HALTS = {"IDLE", "SWE", "SWENR", "ESTOP0", "ESTOP1"}
DIRECT = re.compile(r"(0x[0-9a-f]+)\)?(?:\s*,\s*[0-7])?$", re.IGNORECASE)
REGISTER = re.compile(r"([AB]\d+|IRP|NRP)(?:\s*,\s*[0-7])?$", re.IGNORECASE)
STACK_RESTORE = re.compile(r"\*\+\+B15\[\d+\]\s*,\s*B3(?::B2)?$", re.IGNORECASE)
STACK_ACCESS = re.compile(r"\*(?:\+\+|--|\+|-)?B15\b", re.IGNORECASE)
PREDICATES = ("A0", "A1", "A2", "B0", "B1", "B2")
CONTROL_REGISTERS = {"CSR", "IER", "IFR", "ICR", "ISR", "TSR", "ECR"}
CONTROL_LEAF_OPS = {"NOP", "MVC", "MV", "MVK", "SHL", "SHRU", "OR", "AND", "ANDN", "STNW"}


class State(NamedTuple):
    pc: int
    redirects: tuple = ()
    facts: tuple = ()
    writes: tuple = ()
    link: tuple | None = None


def merge_ranges(ranges):
    merged = []
    for start, end in sorted(ranges):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(end, merged[-1][1])
        else:
            merged.append([start, end])
    return merged


def entry_points(report):
    roots = defaultdict(set)
    for row in report["candidates"]:
        roots[row["address"]].add("call_target")
    for row in report.get("entry_evidence", ()):
        roots[row["address"]].add(row["kind"])
        if row["kind"] == "register_jump":
            roots[row["sequence"][0]["address"]].add("linker_stub")
    for row in (report.get("rom_init") or {}).get("address_references", ()):
        roots[row["address"]].add("rom_pointer")
    return roots


def transfers(report):
    calls = {}
    for row in report["candidates"]:
        for site in row["call_sites"]:
            calls[site["address"]] = row["address"], site.get("return_address")
    for site in report.get("unresolved_register_calls", ()):
        calls[site["address"]] = None, site["return_address"]
    jumps = {row["sequence"][2]["address"]: (row["address"],)
             for row in report.get("entry_evidence", ()) if row["kind"] == "register_jump"}
    switches = {row["jump"]["address"]: tuple(sorted(set(row["targets"])))
                for row in (report.get("switch") or {}).get("dispatches", ())}
    return calls, jumps, switches


def branch_choices(branches, values):
    """Enumerate BDEC/BPOS counter outcomes after evaluating packet predicates."""
    enabled = [insn for insn in branches if enabled_on_path(insn, values)]
    direct = tuple(insn for insn in enabled if insn.mnemonic not in {"BDEC", "BPOS"})
    counted = tuple(insn for insn in enabled if insn.mnemonic in {"BDEC", "BPOS"})
    for use in product((False, True), repeat=len(counted)):
        yield direct + tuple(insn for insn, take in zip(counted, use) if take)


def enabled_on_path(insn, values):
    predicate = insn.predicate
    if not predicate:
        return True
    value = values.get(predicate.lstrip("!"))
    return value is None or value != predicate.startswith("!")


def predicate_write(insn, values, pending):
    """Propagate only truth values known at the start of the execute packet."""
    if insn.predicated and insn.predicate.lstrip("!") not in values:
        return None
    if insn.mnemonic in {"MVK", "MVKL"} and (immediate := REGISTER_IMMEDIATE.fullmatch(insn.operands)):
        return bool(int(immediate[1], 0) & (0xffff if insn.mnemonic == "MVKL" else WORD_MASK))
    if insn.mnemonic == "MV" and (copy := REGISTER_COPY.fullmatch(insn.operands)):
        source = copy[1].upper()
        return None if source in pending else values.get(source)
    return None


def direct_operand(insn):
    if insn.mnemonic in BRANCHES:
        pattern = CALLP_TARGET if insn.mnemonic in {"CALLP", "BDEC", "BPOS"} else DIRECT
        return pattern.search(insn.operands)
    return None


def wrapper_crosses_entry(row, anchors):
    # A short jump within one routine can have the same shape as a wrapper.
    lower, upper = sorted((row["branch"]["address"], row["address"]))
    index = bisect_right(anchors, lower)
    return index < len(anchors) and anchors[index] < upper


class BodyWalker:
    def __init__(self, packets, headers, protected, ranges, report):
        self.headers = headers
        self.protected = protected
        self.packets = {insn.address: tuple(packet[offset:]) for packet in packets
                        for offset, insn in enumerate(packet)}
        self.insns = {insn.address: insn for packet in packets for insn in packet}
        self.ends = {insn.address: end for start, end in ranges for packet in packets for insn in packet
                     if start <= insn.address < end}
        self.roots = entry_points(report)
        self.fences = {address for address, kinds in self.roots.items()
                       if kinds - CODE_ADDRESS_EVIDENCE - {"rom_pointer", "tail_wrapper"}}
        anchors = sorted(self.fences)
        self.fences.update(row["address"] for row in report.get("entry_evidence", ())
                           if row["kind"] == "tail_wrapper" and wrapper_crosses_entry(row, anchors))
        self.calls, self.jumps, self.switches = transfers(report)
        self.ingress = set(self.roots)
        self.ingress.update(int(operand[1], 16) for insn in self.insns.values() if (operand := direct_operand(insn)))
        self.ingress.update(resume for _, resume in self.calls.values() if resume is not None)
        self.ingress.update(target for mapping in (self.jumps, self.switches) for targets in mapping.values()
                            for target in targets)
        self.alternate_returns, self.epilogue_helpers = self.link_helpers()

    def link_helpers(self):
        """Identify A3-link stack helpers by their straight-line register transfers."""
        targets = {target for site, (target, _) in self.calls.items()
                   if self.insns[site].mnemonic == "CALLP"
                   and self.insns[site].operands.upper().endswith(",A3")}
        a3 = re.compile(r"\bA3\b", re.IGNORECASE)
        alternate_returns, epilogues = {}, set()
        for target in targets:
            cursor = target
            restore_age = None
            transfer = None
            remaining = 0
            for _ in range(12):
                packet = self.packets.get(cursor, ())
                if not packet or any(insn.predicated for insn in packet):
                    break
                flow = [insn for insn in packet if insn.mnemonic in FLOW]
                if any(insn.mnemonic != "NOP" and
                       (insn.mnemonic not in {"STW", "STDW", "LDW", "LDDW"} or not STACK_ACCESS.search(insn.operands)
                        or call_register_write(insn, "A3", a3))
                       for insn in packet if insn not in flow):
                    break
                if flow:
                    branch = flow[0]
                    reg = REGISTER.fullmatch(branch.operands) if branch.mnemonic in {"B", "BNOP"} else None
                    if transfer or len(flow) != 1 or not reg:
                        break
                    register = reg[1].upper()
                    if register != "A3" and (register != "B3" or restore_age is None or restore_age < 5):
                        break
                    transfer = branch.address, register
                    remaining = 6
                elapsed = 1 + max(4 if protected_load(insn, self.protected) else nop_cycles(insn)
                                  for insn in packet)
                if transfer:
                    remaining -= elapsed
                    if remaining <= 0:
                        if transfer[1] == "A3":
                            alternate_returns[target] = transfer[0]
                        else:
                            epilogues.add(target)
                        break
                else:
                    b3_writers = [insn for insn in packet if call_register_write(insn, "B3", B3)]
                    if b3_writers:
                        writer = b3_writers[0]
                        restore_age = (0 if len(b3_writers) == 1 and writer.mnemonic in {"LDW", "LDDW"}
                                       and STACK_RESTORE.fullmatch(writer.operands) else None)
                    if restore_age is not None:
                        restore_age += elapsed
                cursor = after(packet[-1], self.headers)
                if cursor >= self.ends[packet[0].address]:
                    break
        return alternate_returns, epilogues

    @lru_cache(maxsize=None)
    def packet_effects(self, pc):
        packet = self.packets[pc]
        control = tuple(insn for insn in packet if insn.mnemonic in BRANCHES)
        stalls = [(insn, nop_cycles(insn)) for insn in packet if insn.mnemonic in {"NOP", "ADDKPC", "BNOP"}]
        stalls.extend((insn, 5) for insn in control if insn.mnemonic == "CALLP")
        if any(protected_load(insn, self.protected) for insn in packet):
            stalls.append((None, 4))
        relevant = {insn.predicate.lstrip("!") for insn in control if insn.predicated}
        relevant.update(insn.predicate.lstrip("!") for insn, count in stalls
                        if insn and insn.mnemonic != "BNOP" and insn.predicated and count)
        links = tuple(insn for insn in packet if insn.mnemonic not in BRANCHES - {"CALLP"}
                      and register_writer(insn, "B3"))
        relevant.update(insn.predicate.lstrip("!") for insn in links if insn.predicated)
        writers = []
        for insn in packet:
            if insn.mnemonic in BRANCHES - {"BDEC"}:
                continue
            writes = tuple((register, delay(insn, register)) for register in PREDICATES if register_writer(insn, register))
            if writes:
                if insn.predicated:
                    relevant.add(insn.predicate.lstrip("!"))
                if insn.mnemonic == "MV" and (copy := REGISTER_COPY.fullmatch(insn.operands)) and copy[1].upper() in PREDICATES:
                    relevant.add(copy[1].upper())
                writers.append((insn, writes))
        return control, stalls, tuple(sorted(relevant)), writers, links

    def options(self, state, observe=()):
        control, stalls, relevant, writers, links = self.packet_effects(state.pc)
        if observe:
            relevant = sorted(set(relevant) | {insn.predicate.lstrip("!") for insn in self.packets[state.pc]
                                               if insn.predicate.lstrip("!") in observe})
        facts = dict(state.facts)
        pending_writes = dict(state.writes)
        unknown = tuple(reg for reg in relevant if reg not in facts)
        for tests in product((False, True), repeat=len(unknown)):
            values = facts | dict(zip(unknown, tests))
            elapsed = 1 + max((count for insn, count in stalls if insn is None
                               or insn.mnemonic == "BNOP" or enabled_on_path(insn, values)), default=0)
            writes = dict(pending_writes)
            stable = {reg: value for reg, value in values.items() if reg not in writes}
            for insn, effects in writers:
                if enabled_on_path(insn, values):
                    for reg, cycles in effects:
                        truth = predicate_write(insn, values, pending_writes) if cycles == 1 else None
                        stable.pop(reg, None)
                        if truth is not None and reg not in writes:
                            stable[reg] = truth
                        writes[reg] = max(writes.get(reg, 0), cycles)
            if any(insn.mnemonic in KERNELS for insn in self.packets[state.pc]):
                stable.clear()
            link = state.link
            link_writes = [insn for insn in links if enabled_on_path(insn, values)]
            if link_writes:
                writer = link_writes[0]
                operand = RETURN_LINK.search(writer.operands) if writer.mnemonic == "ADDKPC" else None
                link = ((writer.address, int(operand[1], 16))
                        if len(link_writes) == 1 and operand and "B3" not in pending_writes else None)
                writes["B3"] = max(writes.get("B3", 0), max(delay(insn, "B3") for insn in link_writes))
            for taken in branch_choices(control, values):
                # An older redirect can mature while a later packet's NOP
                # cycles are still in progress. Retain later redirects.
                remaining = state.redirects[0][1] if state.redirects else 6 if taken else elapsed
                cycles = min(elapsed, remaining)
                outstanding = tuple(sorted((reg, left - cycles) for reg, left in writes.items() if left > cycles))
                yield taken, cycles, tuple(sorted(stable.items())), outstanding, link, tuple(sorted(values.items()))

    def skipped_layout(self, covered, edges):
        """Explain local holes behind completed, full-delay unconditional branches."""
        ordered = sorted(covered)
        witnesses = []
        for source in sorted({address for address, kind, _ in edges
                              if kind in {"branch", "return", "linker_jump", "switch"}}):
            branch = self.insns[source]
            if branch.mnemonic != "BNOP" or branch.predicated or nop_cycles(branch) < 5:
                continue
            start = after(self.packets[source][-1], self.headers)
            index = bisect_left(ordered, start)
            if index == len(ordered):
                continue
            end = ordered[index]
            # Limit the claim to a short local gap in the same code section.
            if not start < end <= start + 32 or end >= self.ends[source]:
                continue
            cursor = start
            skipped = []
            while cursor < end:
                insn = self.insns.get(cursor)
                if not insn or cursor in self.ingress or insn.mnemonic in FLOW:
                    break
                skipped.append((insn.address, insn.end))
                cursor = after(insn, self.headers)
            if cursor == end:
                witnesses.append({"branch": source, "size": branch.size, "next_reached": end,
                                  "ranges": merge_ranges(skipped)})
        return witnesses

    def walk(self, entry, graph=None, schedule=None, observe=(), exits=None, call_exits=None):
        visited = set()
        covered = set()
        edges = set()
        issues = set()
        path_calls = set()
        work = [State(entry)]

        def continue_at(address, source, kind, facts=(), writes=(), redirects=(), link=None):
            if address not in self.packets:
                issues.add((source, "missing_target", address))
            elif address != entry and address in self.fences and (not redirects or kind != "fallthrough"):
                edges.add((source, "entry_transfer" if kind != "fallthrough" else "entry_boundary", address))
                if kind == "fallthrough":
                    issues.add((source, "fallthrough_into_entry", address))
                if redirects:
                    issues.add((source, "redirect_after_exit", redirects[0][0]))
            else:
                following = State(address, redirects, facts, writes, link)
                if graph is not None:
                    graph[state].add(following)
                if schedule is not None:
                    schedule[following].add((state, elapsed, selected, kind, source))
                work.append(following)

        def finish(source, sequential, facts, writes, redirects, link):
            insn = self.insns[source]
            operand = direct_operand(insn)
            direct_target = int(operand[1], 16) if operand else None
            reg = REGISTER.fullmatch(insn.operands)
            is_return = reg and (reg[1].upper() in {"B3", "IRP", "NRP"}
                                 or self.alternate_returns.get(entry) == source)
            inferred_call = (link and link[1] == sequential and insn.mnemonic in {"B", "BNOP"}
                             and (operand or reg) and not is_return and not redirects
                             and source not in self.switches and source not in self.jumps)
            if insn.mnemonic == "CALLP" or source in self.calls or inferred_call:
                target, resume = self.calls.get(source, (direct_target, None))
                if redirects:
                    issues.add((source, "redirect_after_exit", redirects[0][0]))
                    return
                if (insn.mnemonic == "CALLP" and operand and operand[2].upper() == "A3"
                        and target in self.epilogue_helpers):
                    edges.add((source, "epilogue_call", target))
                    return
                if inferred_call and (source not in self.calls or resume != link[1]):
                    path_calls.add((source, target, link[0], link[1]))
                    resume = link[1]
                if call_exits is not None:
                    call_exits[source].add((state, elapsed, selected, ()))
                edges.add((source, "call", target))
                if target is None:
                    issues.add((source, "unresolved_call_target", None))
                if resume is not None and resume != sequential:
                    issues.add((source, "different_link_continuation", resume))
                continue_at(sequential if resume is None else resume, source, "call_return")
                return
            if source in self.switches:
                kind, targets = "switch", self.switches[source]
            elif source in self.jumps:
                kind, targets = "linker_jump", self.jumps[source]
            else:
                if direct_target is not None:
                    kind, targets = "branch", (direct_target,)
                elif is_return:
                    edges.add((source, "return", None))
                    if exits is not None:
                        exits[source].add((state, elapsed, selected, redirects))
                    if redirects:
                        issues.add((source, "redirect_after_exit", redirects[0][0]))
                    return
                else:
                    edges.add((source, "indirect", None))
                    issues.add((source, "unresolved_transfer", None))
                    if exits is not None:
                        exits[source].add((state, elapsed, selected, redirects))
                    return
            for target in targets:
                edges.add((source, kind, target))
                continue_at(target, source, kind, facts, writes, redirects, link if redirects else None)

        while work:
            state = work.pop()
            if state in visited:
                continue
            visited.add(state)
            if graph is not None:
                graph[state] = set()
            packet = self.packets[state.pc]
            covered.update(insn.address for insn in packet)
            sequential = after(packet[-1], self.headers)
            for insn in packet:
                if insn.mnemonic in FLOW - BRANCHES:
                    issues.add((insn.address, "software_pipeline", None))
                elif insn.mnemonic in HALTS:
                    issues.add((insn.address, "system_resume", None))
            for taken, elapsed, facts, writes, link, selected in self.options(state, observe):
                if len(taken) > 1:
                    issues.add((state.pc, "multiple_branches_in_packet", None))
                    continue
                queue = state.redirects + (((taken[0].address, 6),) if taken else ())
                redirects = tuple((site, remaining - elapsed) for site, remaining in queue)
                if redirects and redirects[0][1] == 0:
                    finish(redirects[0][0], sequential, facts, writes, redirects[1:], link)
                elif sequential >= self.ends[state.pc] or sequential not in self.packets:
                    issues.add((state.pc, "truncated_delay" if redirects else "section_fallthrough", None))
                else:
                    continue_at(sequential, packet[-1].address, "fallthrough", facts, writes,
                                redirects, link if redirects else None)
        ranges = merge_ranges((address, self.insns[address].end) for address in covered)
        return {"entry": entry, "sources": sorted(self.roots[entry]), "ranges": ranges,
                "instructions": len(covered), "bytes": sum(end - start for start, end in ranges),
                "skipped_layout": self.skipped_layout(covered, edges),
                "transfers": [{"address": site, "kind": kind, "target": target}
                              for site, kind, target in sorted(edges, key=edge_key)],
                "path_calls": [{"address": site, "size": self.insns[site].size,
                                "mnemonic": self.insns[site].mnemonic, "target": target,
                                **({"target_register": REGISTER.fullmatch(self.insns[site].operands)[1].upper()}
                                   if target is None else {}),
                                "link_site": link, "link_size": self.insns[link].size, "return_address": resume,
                                "local_target": target in covered}
                               for site, target, link, resume in sorted(
                                   path_calls, key=lambda row: (row[0], -1 if row[1] is None else row[1], *row[2:]))],
                "issues": [{"address": site, "kind": kind, "target": target}
                           for site, kind, target in sorted(issues, key=edge_key)]}


def edge_key(row):
    site, kind, target = row
    return site, kind, -1 if target is None else target


def refine_mixed_indirect(walker, functions):
    """Recheck ambiguous call/indirect sites with predicates on data writes observed."""
    addresses = sorted(walker.insns)
    evidence = []
    for body in functions:
        inferred = defaultdict(list)
        for call in body["path_calls"]:
            inferred[call["address"]].append(call)
        mixed = {edge["address"] for edge in body["transfers"] if edge["kind"] == "indirect"} & inferred.keys()
        if not mixed:
            continue
        observe = {insn.predicate.lstrip("!") for insn in covered_instructions(body, addresses, walker.insns)
                   if insn.predicated}
        refined = walker.walk(body["entry"], observe=observe)
        remaining = {edge["address"] for edge in refined["transfers"] if edge["kind"] == "indirect"}
        proved = set()
        for address in sorted(mixed - remaining):
            calls = [call for call in refined["path_calls"] if call["address"] == address]
            if calls == inferred[address]:
                proved.add(address)
                evidence.append({"entry": body["entry"], "address": address,
                                 "observed_predicates": sorted(observe), "calls": calls})
        body["transfers"] = [edge for edge in body["transfers"] if edge["kind"] != "indirect" or edge["address"] not in proved]
        body["issues"] = [issue for issue in body["issues"] if issue["kind"] != "unresolved_transfer"
                          or issue["address"] not in proved]
    return evidence


def recover_adjacent_control_leaves(walker, functions):
    occupied = merge_ranges(span for body in functions for span in body["ranges"])
    occupied_starts = [start for start, _ in occupied]
    insn_addresses = sorted(walker.insns)
    stack = register_access("B15")
    windows = {}
    anchors = {body["entry"] for body in functions if "call_target" in body["sources"]}
    for branch in walker.insns.values():
        if (branch.mnemonic != "BNOP" or branch.parallel or branch.predicated
                or not re.fullmatch(r"B3\s*,\s*[0-4]", branch.operands, re.IGNORECASE)):
            continue
        entry = branch.address
        if entry in walker.ingress and entry not in anchors:
            continue
        index = bisect_right(occupied_starts, entry)
        if entry not in anchors and index and occupied[index - 1][1] > entry:
            continue
        body = walker.walk(entry)
        if body["issues"] or body["transfers"] != [{"address": entry, "kind": "return", "target": None}]:
            continue
        window = list(covered_instructions(body, insn_addresses, walker.insns))
        if not window or window[0] != branch:
            continue
        if any(insn.mnemonic not in CONTROL_LEAF_OPS or insn.address in walker.ingress
               or scheduled_register_write(insn, "B3", B3) or scheduled_register_write(insn, "B15", stack)
               for insn in window[1:]):
            continue
        if not any(insn.mnemonic == "MVC" and CONTROL_REGISTERS.intersection(operands(insn)) for insn in window[1:]):
            continue
        if any(after(left, walker.headers) != right.address for left, right in zip(window, window[1:])):
            continue
        if entry not in anchors and index < len(occupied) and occupied[index][0] < window[-1].end:
            continue
        following = after(window[-1], walker.headers)
        windows[entry] = (following if following < walker.ends[entry] else None, window)

    successors = {following for following, _ in windows.values()}
    results = []
    for start in sorted(windows.keys() - successors):
        run = []
        entry = start
        while entry in windows:
            run.append(entry)
            entry = windows[entry][0]
        called = sorted(anchors.intersection(run))
        if len(called) < 2:
            continue
        for entry in run:
            if entry not in anchors:
                results.append({"entry": entry, "anchors": called, "run": run,
                                "window": [{**site(insn), "predicate": insn.predicate, "operands": operands(insn)}
                                           for insn in windows[entry][1]]})
    return results


def interior_delay_references(walker, functions):
    """Keep a bare address reference inside a proved return delay window as metadata."""
    owners = []
    for body in functions:
        entry = body["entry"]
        if ("call_target" not in body["sources"] or body["issues"]
                or body["transfers"] != [{"address": entry, "kind": "return", "target": None}]):
            continue
        branch = walker.insns[entry]
        operand = REGISTER.fullmatch(branch.operands)
        if (branch.mnemonic in {"B", "BNOP"} and not branch.predicated and operand
                and operand[1].upper() == "B3"):
            owners.append(body)

    addresses = sorted(walker.insns)
    results = []
    for body in functions:
        entry = body["entry"]
        if (body["sources"] != ["address_reference"] or not walker.insns[entry].parallel
                or len(body["transfers"]) != 1 or body["transfers"][0]["kind"] != "entry_boundary"
                or [issue["kind"] for issue in body["issues"]] != ["fallthrough_into_entry"]):
            continue
        parents = [owner for owner in owners if owner["entry"] < entry
                   and any(low <= entry < high for low, high in owner["ranges"])]
        if len(parents) != 1:
            continue
        owner, = parents
        end = owner["ranges"][-1][1]
        padding = [insn for insn in covered_instructions(body, addresses, walker.insns)
                   if not any(low <= insn.address < high for low, high in owner["ranges"])]
        boundary = body["transfers"][0]["target"]
        if all(end <= insn.address < boundary and insn.mnemonic == "NOP" for insn in padding):
            results.append({"address": entry, "owner": owner["entry"], "next_entry": boundary,
                            "padding": [site(insn) for insn in padding]})
    return results


def recover(elf_path, report, dis6x, entries=()):
    digest = sha256(elf_path)
    if report["input_sha256"] != digest:
        raise ValueError("candidate report belongs to a different input ELF")
    with elf_path.open("rb") as stream:
        elf = ELFFile(stream)
        sections = executable_sections(elf)
        writable = writable_ranges(elf)
        loaded = [(section["sh_addr"], section.data()) for section in elf.iter_sections()
                  if section["sh_type"] == "SHT_PROGBITS" and section["sh_flags"] & SH_FLAGS.SHF_ALLOC
                  and not section["sh_flags"] & SH_FLAGS.SHF_EXECINSTR]
        cinit = elf.get_section_by_name(".cinit")
        rom_layout = (read_layout(elf) if cinit is not None and cinit["sh_type"] == "SHT_PROGBITS"
                      and cinit["sh_flags"] & SH_FLAGS.SHF_ALLOC
                      and not cinit["sh_flags"] & (SH_FLAGS.SHF_WRITE | SH_FLAGS.SHF_EXECINSTR) else None)
    ranges = [(address, address + len(data)) for (_, address), data in sections.items()]
    packets, headers, protected = parse_listing(disassemble(elf_path, dis6x), ranges)
    walker = BodyWalker(packets, headers, protected, ranges, report)
    for address in entries:
        walker.roots[address].add("explicit")
        walker.ingress.add(address)
    missing = sorted(walker.roots.keys() - walker.packets.keys())
    if missing:
        raise ValueError(f"function entry is outside the decoded listing: {missing[0]:#x}")
    traversed_wrappers = []
    while True:
        functions = [walker.walk(entry) for entry in sorted(walker.roots)]
        path_calls = [call for body in functions for call in body["path_calls"]]
        local = {call["target"] for call in path_calls if call["local_target"]}
        inferred = {call["target"] for call in path_calls if call["target"] in walker.packets} - walker.fences - local
        if not inferred:
            break
        for target in inferred:
            walker.roots[target].add("path_call_target")
        walker.fences.update(inferred)
        walker.ingress.update(inferred)
        anchors = sorted(address for address, kinds in walker.roots.items()
                         if kinds - CODE_ADDRESS_EVIDENCE - {"rom_pointer", "tail_wrapper"})
        for wrapper in tail_wrappers(packets, headers, walker.insns, inferred):
            if wrapper_crosses_entry(wrapper, anchors):
                target = wrapper["address"]
                walker.roots[target].add("tail_wrapper")
                walker.fences.add(target)
                walker.ingress.add(target)
                traversed_wrappers.append(wrapper)
    control_leaves = recover_adjacent_control_leaves(walker, functions)
    leaf_entries = {row["entry"] for row in control_leaves}
    for entry in leaf_entries:
        walker.roots[entry].add("adjacent_control_leaf")
    walker.fences.update(leaf_entries)
    walker.ingress.update(leaf_entries)
    if leaf_entries:
        functions = [walker.walk(entry) for entry in sorted(walker.roots)]
    interior_references = interior_delay_references(walker, functions)
    interior = {row["address"] for row in interior_references}
    for address in interior:
        del walker.roots[address]
    functions = [body for body in functions if body["entry"] not in interior]
    loops = recover_software_loops(packets, headers, protected, walker.ends)
    predicate_refinements = refine_mixed_indirect(walker, functions)
    starts = [row["start"]["address"] for row in loops["loops"]]
    for body in functions:
        body["software_loops"] = [address for address in starts
                                  if any(start <= address < end for start, end in body["ranges"])]
    rom_dispatches = prove_rom_dispatches(packets, headers, protected, rom_layout, report, functions)
    initial = startup_memory(rom_layout, report, rom_dispatches, walker.insns)
    startup_paths = recover_startup_paths(walker, functions, report, initial)
    local_values = LocalValues(packets, headers, walker.ingress)
    attach_loop_counts(walker, functions, local_values, loops)
    call_evidence = trace_register_calls(
        walker, functions, local_values, report, loops, writable, initial, loaded)
    attach_published_tables(walker, functions, local_values, report, loops, call_evidence.indexed_guards, initial)
    attach_callback_handles(walker, functions, local_values, report, loops, call_evidence.cursor_callbacks,
                            call_evidence.indexed_guards, writable)
    list_guards = recover_list_guards(walker, functions, local_values, report, loops)
    bind_list_handles(walker, functions, local_values, report, loops, call_evidence.cursor_callbacks, list_guards, writable)
    global_list_guards = recover_global_list_guards(walker, functions, local_values, report, loops, writable)
    queue_guards = recover_queue_guards(walker, functions, local_values, report, loops, writable)
    attach_queue_initializations(walker, functions, local_values, report, loops, writable, initial, queue_guards)
    guarded_stores = guarded_parameter_stores(walker, functions, local_values, report, loops, writable)
    constant_calls = call_evidence.constants
    resolved_calls = {(row["entry"], row["address"]): row["target"] for row in constant_calls}
    unreachable_calls = {(row["entry"], row["address"]) for row in call_evidence.unreachable}
    handled_calls = resolved_calls.keys() | unreachable_calls
    for body in functions:
        entry = body["entry"]
        for edge in body["transfers"]:
            if (edge["kind"] == "call" and edge["target"] is None
                    and (target := resolved_calls.get((entry, edge["address"]))) is not None):
                edge.update(target=target, source="register_constant")
            elif edge["kind"] == "call" and edge["target"] is None and (entry, edge["address"]) in unreachable_calls:
                edge.update(kind="unreachable_call", source="constant_predicate")
        body["issues"] = [issue for issue in body["issues"] if issue["kind"] != "unresolved_call_target"
                          or (entry, issue["address"]) not in handled_calls]
    pointer_slots = slot_writes(packets, local_values, report, writable, walker.insns, call_evidence.slot_loads)
    trace_slot_stores(walker, functions, local_values, report, loops, pointer_slots)
    for row in pointer_slots:
        if snapshot := startup_word(row["slot"], initial):
            row["startup"] = snapshot
            if snapshot["word"] in walker.roots:
                snapshot["target"] = snapshot["word"]
    by_entry = {body["entry"]: body for body in functions}
    leaves = LeafProofs(walker, local_values, functions, report, loops)

    @lru_cache(maxsize=None)
    def callback_path(entry):
        return leaves.flow(by_entry[entry], None, None)

    contexts = callback_contexts(walker, functions, local_values, report, callback_path)
    registries = registry_callbacks(walker, functions, local_values, report, writable)
    tables = callback_tables(walker, functions, local_values, report, writable)
    tails = recover_indirect_tails(walker, functions, local_values)
    attach_tail_contexts(walker, functions, local_values, report, loops, tails, call_evidence.cursor_callbacks, writable, initial)
    tails_by_entry = defaultdict(set)
    for row in tails:
        tails_by_entry[row["entry"]].add(row["branch"]["address"])
    for body in functions:
        proved = tails_by_entry.get(body["entry"], ())
        if not proved:
            continue
        for edge in body["transfers"]:
            if edge["address"] in proved and edge["kind"] == "indirect":
                edge["kind"] = "indirect_tail"
        for issue in body["issues"]:
            if issue["address"] in proved and issue["kind"] == "unresolved_transfer":
                issue["kind"] = "unresolved_tail_target"
    stack_contexts = recover_stack_contexts(walker, functions, local_values)
    stack_builders = recover_context_builders(walker, functions, local_values, report, stack_contexts)
    context_sites = {(row["entry"], row["branch"]["address"]) for row in stack_contexts}
    for body in functions:
        for edge in body["transfers"]:
            if edge["kind"] == "indirect" and (body["entry"], edge["address"]) in context_sites:
                edge["kind"] = "stack_context_transfer"
        for issue in body["issues"]:
            if issue["kind"] == "unresolved_transfer" and (body["entry"], issue["address"]) in context_sites:
                issue["kind"] = "unresolved_context_target"
    register_branches = recover_register_branches(walker, functions, local_values, report, loops, initial)
    attach_zero_slot_guards(walker, functions, local_values, report, loops, initial, register_branches)
    attach_table_initializers(walker, functions, loops, writable, register_branches)
    interrupt_dispatches = recover_interrupt_dispatches(walker, functions, local_values, report, loops, register_branches)
    task_entries, saved_stack_frames = recover_task_contexts(walker, functions, local_values, report, loops,
        stack_contexts, stack_builders, register_branches, writable)
    resolved = {(row["entry"], row["branch"]["address"]): row for row in register_branches}
    branch_kinds = {"copied_link_return": "return", "register_entry_jump": "register_entry_jump",
                    "incoming_b3_transfer": "incoming_b3_transfer",
                    "preserved_link_transfer": "indirect_forward"}
    for body in functions:
        entry = body["entry"]
        for edge in body["transfers"]:
            if edge["kind"] == "indirect" and (proof := resolved.get((entry, edge["address"]))):
                edge.update(kind=branch_kinds[proof["kind"]],
                            target=proof["target"], source=proof["kind"])
        issues = []
        for issue in body["issues"]:
            proof = resolved.get((entry, issue["address"])) if issue["kind"] == "unresolved_transfer" else None
            if proof is None:
                issues.append(issue)
            elif proof["kind"] == "preserved_link_transfer":
                issues.append({**issue, "kind": "unresolved_forward_target"})
        body["issues"] = issues
    for proof in rom_dispatches:
        if proof["status"] != "proved":
            continue
        body = by_entry[proof["entry"]]
        targets = defaultdict(set)
        for call in proof["invocations"]:
            targets[call["site"]].add(call["target"])
        proved = set(targets) | set(proof["not_reached"])
        edges = []
        for edge in body["transfers"]:
            address = edge["address"]
            if edge["kind"] != "call" or edge["target"] is not None or address not in proved:
                edges.append(edge)
            elif address in targets:
                edges.extend({**edge, "target": target, "source": "rom_trace"} for target in sorted(targets[address]))
            else:
                edges.append({**edge, "kind": "rom_dispatch_not_reached", "source": "rom_trace"})
        body["transfers"] = edges
        body["issues"] = [issue for issue in body["issues"]
                          if issue["kind"] != "unresolved_call_target" or issue["address"] not in proved]
    for context in contexts:
        evidence = defaultdict(set)
        for row in context["contexts"]:
            evidence[row["target"]].add(row["caller"])
        edges = by_entry[context["entry"]]["transfers"]
        edges.extend({"address": context["address"], "kind": "context_call", "target": target,
                      "source": "direct_caller_context", "caller_sites": sorted(callers)}
                     for target, callers in sorted(evidence.items()))
    for row in call_evidence.loaded_slots:
        if row["target"] is not None:
            by_entry[row["entry"]]["transfers"].append({"address": row["address"], "kind": "context_call",
                "target": row["target"], "source": "loaded_slot_word", "slot": row["slot"]})
    return {"input_sha256": digest, "instruction_ranges": merge_ranges(
                (insn.address, insn.end) for insn in walker.insns.values()),
            "nop_ranges": merge_ranges((insn.address, insn.end) for insn in walker.insns.values()
                                       if insn.mnemonic == "NOP"),
            "software_loops": loops, "rom_dispatches": rom_dispatches,
            "pointer_slots": pointer_slots, "callback_contexts": contexts, "registry_callbacks": registries,
            "callback_tables": tables, "indirect_tails": tails, "register_branches": register_branches,
            "interrupt_dispatches": interrupt_dispatches,
            "stack_contexts": stack_contexts, "stack_builders": stack_builders, "constant_calls": constant_calls,
            "unreachable_calls": call_evidence.unreachable,
            "loaded_call_slots": call_evidence.loaded_slots,
            "stack_task_entries": task_entries, "saved_stack_frames": saved_stack_frames,
            "startup_guards": call_evidence.guards, "startup_paths": startup_paths, "startup_calls": call_evidence.startup_calls,
            "stack_callback_calls": call_evidence.stack_callbacks, "returned_callback_calls": call_evidence.returned_callbacks,
            "cursor_callback_calls": call_evidence.cursor_callbacks,
            "indexed_null_guards": call_evidence.indexed_guards,
            "list_null_guards": list_guards,
            "global_list_guards": global_list_guards,
            "queue_receive_guards": queue_guards,
            "adjacent_control_leaves": control_leaves,
            "interior_address_references": interior_references,
            "traversed_tail_wrappers": traversed_wrappers,
            "guarded_parameter_stores": guarded_stores,
            "predicate_refinements": predicate_refinements,
            "functions": functions}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("candidates", type=Path)
    parser.add_argument("--backend", default="auto", choices=["auto", "dis6x", "c6xdis"])
    parser.add_argument("--dis6x", default=None)
    parser.add_argument("--c6xdis", default=None)
    parser.add_argument("--isa", default=None, choices=["c66x", "c674x", "c64x+"])
    parser.add_argument("--entry", type=lambda value: int(value, 0), action="append", default=[])
    parser.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args()
    from tic6x_tool.disasm.base import resolve_backend
    try:
        impl = resolve_backend(args.backend, dis6x=args.dis6x, c6xdis=args.c6xdis, isa=args.isa)
        report = json.loads(args.candidates.read_text(encoding="utf-8"))
        result = recover(args.elf, report, impl, args.entry)
        args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, ELFError, RuntimeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    bodies = result["functions"]
    print(f"{args.output}: {len(bodies)} entry traversals, {sum(bool(row['issues']) for row in bodies)} with issues")
    software = result["software_loops"]
    loops = software["loops"]
    print(f"Software loops: {sum('kernel' in loop and not loop['issues'] for loop in loops)}/{len(loops)} "
          f"static schedules, {len(software['unassociated'])} unassociated markers, "
          f"{sum(bool(loop['observations']) for loop in loops)} packet-count observations")
    rom = [row for row in result["rom_dispatches"] if row["status"] == "proved"]
    if rom:
        sites = {invocation["site"] for row in rom for invocation in row["invocations"]}
        print(f"ROM dispatch: {len(sites)} sites with proved targets, "
              f"{sum(len(row['not_reached']) for row in rom)} not reached, "
              f"{sum(len(row['invocations']) for row in rom)} handler invocations")


if __name__ == "__main__":
    main()
