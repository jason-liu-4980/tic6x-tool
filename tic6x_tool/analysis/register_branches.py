# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Resolve register branches to an independent entry or a copy of the incoming link."""

from collections import defaultdict

from tic6x_tool.analysis.candidates import BRANCH_REGISTER, BRANCH_TARGET, CALLP_TARGET, CODE_ADDRESS_EVIDENCE
from tic6x_tool.analysis.pointer_origins import site
from tic6x_tool.analysis.registry_callbacks import UNKNOWN_DELAY, RegisterFlow, covered_instructions, delay, enabled, number, register_writer
from tic6x_tool.analysis.startup_pointers import bounded_parameter, first_pointer_load, startup_targets

ADDRESS_ENTRY_SOURCES = CODE_ADDRESS_EVIDENCE | {"explicit"}


def entry_links(report, functions):
    links = defaultdict(set)
    for row in report["candidates"]:
        links[row["address"]].update(call["link"] for call in row["call_sites"])
    for body in functions:
        for call in body["path_calls"]:
            if call["target"] is not None and not call["local_target"]:
                links[call["target"]].add("B3")
    stubs = [(row["sequence"][0]["address"], row["address"]) for row in report.get("entry_evidence", ())
             if row["kind"] == "register_jump" and row["register"] != "B3"]
    changed = True
    while changed:
        changed = False
        for stub, target in stubs:
            new = links[stub] - links[target]
            if new:
                links[target].update(new)
                changed = True
    return {address for address, registers in links.items() if registers == {"B3"}}


def issuing_states(flow, branch, exits):
    """Recover states issuing this redirect on paths that actually finish it."""
    if any(queued for _, _, _, queued in exits):
        return set()
    work = [(state, facts) for state, _, facts, _ in exits]
    seen = set()
    issuers = set()
    while work:
        state, facts = work.pop()
        if (state, facts) in seen:
            continue
        seen.add((state, facts))
        if any(source == branch.address for source, _ in state.redirects):
            work.extend((parent, selected) for parent, _, selected, _, _ in flow.schedule[state])
        elif branch in flow.walker.packets[state.pc] and enabled(branch, facts) is True:
            issuers.add(state)
        else:
            return set()
    return issuers


def forwarding_sites(flow, exits):
    """Show that paths to the redirect leave the incoming B3 and B15 untouched."""
    if (not exits or any(queued for _, _, _, queued in exits) or flow.schedule[flow.root]
            or any(issue["kind"] == "software_pipeline" for issue in flow.body["issues"])):
        return None
    work = [(state, facts) for state, _, facts, _ in exits]
    seen = set()
    issued = set()
    while work:
        state, facts = work.pop()
        if (state, facts) in seen:
            continue
        seen.add((state, facts))
        for insn in flow.walker.packets[state.pc]:
            if enabled(insn, facts) is False:
                continue
            if any(register_writer(insn, register) for register in ("B3", "B15")):
                return None
            issued.add(insn.address)
        for parent, _, selected, kind, _ in flow.schedule[state]:
            if kind == "call_return":
                return None
            work.append((parent, selected))
    return [site(flow.walker.insns[address]) for address in sorted(issued)]


def direct_linked_calls(report, functions):
    calls = defaultdict(set)
    for row in report["candidates"]:
        for call in row["call_sites"]:
            calls[call["address"]].add((row["address"], call["link"], call.get("return_address"), call.get("link_site")))
    for body in functions:
        for call in body["path_calls"]:
            calls[call["address"]].add((call["target"], "B3", call["return_address"], call["link_site"]))
    return {address: next(iter(options)) for address, options in calls.items() if len(options) == 1}


class LeafProofs:
    """Use all reached instructions of a closed leaf, including delay packets."""

    def __init__(self, walker, values, functions, report, software):
        self.walker = walker
        self.values = values
        self.calls = direct_linked_calls(report, functions)
        self.stubs = {row["sequence"][0]["address"]: row for row in report.get("entry_evidence", ())
                      if row["kind"] == "register_jump" and row["register"] != "B3"}
        self.split_links = {call["address"]: call for target in report["candidates"] for call in target["call_sites"]
                            if "link_definition" in call}
        self.bodies = {body["entry"]: body for body in functions}
        self.addresses = sorted(walker.insns)
        self.cache = {}
        self.preserved = {}
        self.buffered = {address for loop in software["loops"] for packet in loop["packets"]
                         for key in (("buffered", "program_only") if loop["issues"] else ("buffered",))
                         for address in packet[key]}
        self.loop_markers = set()
        self.while_loops = []
        for loop in software["loops"]:
            if loop["issues"] or "kernel" not in loop:
                continue
            self.loop_markers.update(marker["address"] for marker in (
                loop["start"], loop["kernel"], *loop["post_masks"],
                *(packet["mask"] for packet in loop["packets"] if "mask" in packet)))
            if loop["termination"] == "predicate" and "reload" not in loop:
                self.while_loops.append((loop["kernel"]["address"],
                                         [loop["start"]["address"], *(packet["address"] for packet in loop["packets"])],
                                         {address for packet in loop["packets"] for address in packet["buffered"]}))

    def flow(self, body, exits, entry_link, call_exits=None):
        observe = {insn.predicate.lstrip("!") for insn in covered_instructions(body, self.addresses, self.walker.insns)
                   if insn.predicated}
        return BranchFlow(self.walker, body["entry"], self.values, observe, exits, entry_link, self, call_exits)

    def link_evidence(self, source, resume, link_site):
        evidence = {"link_site": site(self.walker.insns[link_site]), "return_address": resume}
        if call := self.split_links.get(source):
            evidence.update(link_definition=call["link_definition"], predicate=call.get("predicate", ""))
        return evidence

    def footprint(self, entry, allow_calls=False):
        key = entry, allow_calls
        if key not in self.cache:
            self.cache[key] = None
            self.cache[key] = self.prove_leaf(entry, allow_calls)
        return self.cache[key]

    def prove_leaf(self, entry, allow_calls):
        body = self.bodies.get(entry)
        local = {"branch", "switch", "return", "indirect"}
        if allow_calls:
            local.add("call")
        if body is None or any(edge["kind"] not in local for edge in body["transfers"]):
            return None
        exits = defaultdict(set)
        flow = self.flow(body, exits, "B3")
        if any(edge["kind"] not in local for edge in flow.body["transfers"]):
            return None
        returns = []
        for edge in flow.body["transfers"]:
            kind, address = edge["kind"], edge["address"]
            if kind in {"branch", "switch"}:
                if not any(start <= edge["target"] < end for start, end in flow.body["ranges"]):
                    return None
                continue
            if kind == "call":
                call = self.calls.get(address)
                if not call or call[0] != edge["target"] or not self.footprint(call[0], allow_calls=True):
                    return None
                continue
            branch = self.walker.insns[address]
            match = BRANCH_REGISTER.fullmatch(branch.operands) if branch.mnemonic in {"B", "BNOP"} else None
            if not match or not (states := issuing_states(flow, branch, exits[address])):
                return None
            register = match[1].upper()
            value = flow.read(address, register, states)
            if not value or value["kind"] != "entry_link":
                return None
            returns.append({"branch": {**site(branch), "predicate": branch.predicate},
                            "target_register": register, "value": value})
        proved = {row["branch"]["address"] for row in returns}
        for issue in flow.body["issues"]:
            if issue["kind"] == "software_pipeline" and issue["address"] in self.loop_markers:
                continue
            if issue["kind"] != "unresolved_transfer" or issue["address"] not in proved:
                return None
        if not returns:
            return None
        return list(covered_instructions(flow.body, self.addresses, self.walker.insns)), returns

    def preservation(self, source, register):
        key = source, register
        if key not in self.preserved:
            self.preserved[key] = None
            self.preserved[key] = self.prove_preservation(source, register)
        return self.preserved[key]

    def prove_preservation(self, source, register):
        target, link, resume, link_site = self.calls[source]
        if target is None or link != "B3":
            return None
        caller = self.walker.insns[source]
        if caller.mnemonic == "CALLP":
            operand = CALLP_TARGET.search(caller.operands)
            if not operand or operand[2].upper() != "B3":
                return None
        elif caller.mnemonic in {"B", "BNOP"} and link_site in self.walker.insns and resume is not None:
            operand = BRANCH_TARGET.search(caller.operands)
        else:
            return None
        if not operand or int(operand[1], 16) != target:
            return None
        stub = self.stubs.get(target)
        if stub and stub["register"] == register:
            return None
        implementation = stub["address"] if stub else target
        footprint = self.footprint(implementation, allow_calls=True)
        if not footprint or any(register_writer(insn, register) for insn in footprint[0]):
            return None
        children = []
        for edge in self.bodies[implementation]["transfers"]:
            if edge["kind"] == "call":
                if not (child := self.preservation(edge["address"], register)):
                    return None
                children.append(child)
        evidence = {"call": site(caller), "target": target, "register": register,
                    "returns": footprint[1], "leaf_sites": [
                        {**site(insn), **({"listing_operands": insn.operands} if insn.mnemonic == "SUB" else {})}
                        for insn in footprint[0]]}
        if stub:
            evidence["via_jump"] = stub
        if children:
            evidence["nested_calls"] = children
        if caller.mnemonic != "CALLP":
            evidence.update(self.link_evidence(source, resume, link_site))
        return evidence


class BranchFlow(RegisterFlow):
    def __init__(self, walker, entry, values, observe, exits, entry_link, leaves, call_exits=None):
        super().__init__(walker, entry, values, observe, exits, entry_link, call_exits)
        self.leaves = leaves
        self.buffered = [insn for insn in covered_instructions(self.body, leaves.addresses, walker.insns)
                         if insn.address in leaves.buffered]
        self.used_leaves = {}
        self.successors = None

    def while_blockers(self, hazards, register):
        blockers = set()
        for kernel, heads, buffered in self.leaves.while_loops:
            writes = hazards & buffered
            if not writes:
                continue
            latency = max(delay(self.walker.insns[address], register) for address in writes)
            if latency == UNKNOWN_DELAY or not self.locations[kernel]:
                continue
            if self.successors is None:
                self.successors = defaultdict(set)
                for child, predecessors in self.schedule.items():
                    for parent, elapsed, _, _, _ in predecessors:
                        self.successors[parent].add((child, elapsed))
            region = {state for head in heads for insn in self.walker.packets[head]
                      for state in self.locations[insn.address]}
            exits = self.locations[kernel]
            if any(child not in region for parent in region - exits for child, _ in self.successors[parent]):
                continue
            hazards.difference_update(writes)
            blockers.update(region)
            # SPLOOPW goes idle before the post-kernel stream resumes. Allow
            # earlier results to retire before trusting a new register writer.
            work = [(state, 0) for state in exits]
            seen = {}
            while work:
                state, elapsed = work.pop()
                if elapsed > latency or elapsed >= seen.get(state, latency + 1):
                    continue
                seen[state] = elapsed
                work.extend((child, elapsed + duration) for child, duration in self.successors[state])
            blockers.update(seen)
        return blockers

    def reaching(self, states, register, terminal=()):
        # The body walk sees the loading stream once. Reject a dependency that
        # could also be written by a buffered execution on a path to the use.
        hazards = {insn.address for insn in self.buffered if register_writer(insn, register)}
        blockers = self.while_blockers(hazards, register) if hazards else ()
        if hazards:
            work = [parent for parent, _, _, _, _ in terminal] if terminal else list(states)
            seen = set()
            while work:
                state = work.pop()
                if state in seen:
                    continue
                seen.add(state)
                if any(insn.address in hazards for insn in self.walker.packets[state.pc]):
                    return None
                work.extend(parent for parent, _, _, _, _ in self.schedule[state])
        return super().reaching(states, register, terminal, blockers)

    def call_preserves(self, source, register):
        if super().call_preserves(source, register):
            return True
        if register == "B3" or source not in self.leaves.calls:
            return False
        evidence = self.leaves.preservation(source, register)
        if not evidence:
            return False
        self.used_leaves[source, register] = evidence
        return True


def startup_forwarding(flow, value, memory, entries):
    if not memory or value["kind"] != "load" or value["base"]["kind"] != "load":
        return {}
    load = flow.walker.insns[first_pointer_load(value)["site"]["address"]]
    if not load.predicated:
        return {}
    predicate = load.predicate
    guard = flow.read(load.address, predicate.lstrip("!"), flow.active_states(load))
    bounds = bounded_parameter(guard, not predicate.startswith("!")) if guard else None
    contexts = startup_targets(value, bounds, memory, entries) if bounds else []
    return {"startup_guard": {"predicate": predicate, "value": guard, **bounds},
            "startup_contexts": contexts} if contexts else {}


def recover_register_branches(walker, functions, values, report, software, memory=()):
    entries = {body["entry"] for body in functions}
    b3_entries = entry_links(report, functions)
    leaves = LeafProofs(walker, values, functions, report, software)
    results = []
    for body in functions:
        called = {edge["address"] for edge in body["transfers"] if edge["kind"] == "call"}
        pending = {edge["address"] for edge in body["transfers"] if edge["kind"] == "indirect"} - called
        if not pending:
            continue
        entry = body["entry"]
        exits = defaultdict(set)
        external_entry = ADDRESS_ENTRY_SOURCES.intersection(body["sources"])
        flow = leaves.flow(body, exits, "B3" if entry in b3_entries or external_entry else None)
        for address in sorted(pending):
            branch = walker.insns[address]
            match = BRANCH_REGISTER.fullmatch(branch.operands) if branch.mnemonic in {"B", "BNOP"} else None
            if not match or not (states := issuing_states(flow, branch, exits[address])):
                continue
            register = match[1].upper()
            flow.used_leaves.clear()
            value = flow.read(address, register, states)
            target = number(value)
            forwarding = None
            if value and value["kind"] == "entry_link":
                kind = "copied_link_return" if entry in b3_entries else "incoming_b3_transfer"
            elif target in entries and not any(start <= target < end for start, end in body["ranges"]):
                kind = "register_entry_jump"
            elif value and value["kind"] in {"argument", "load"} and (forwarding := forwarding_sites(flow, exits[address])):
                kind = "preserved_link_transfer"
            else:
                continue
            result = {"entry": entry, "branch": {**site(branch), "predicate": branch.predicate},
                      "target_register": register, "value": value, "kind": kind, "target": target}
            if flow.used_leaves:
                result["preserved_by_leaves"] = [flow.used_leaves[key] for key in sorted(flow.used_leaves)]
            if forwarding:
                result["forwarding_sites"] = forwarding
                result.update(startup_forwarding(flow, value, memory, entries))
            results.append(result)
    return results
