# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Recover forwarding guards for a writable callback slot that holds zero."""

from collections import defaultdict

from tic6x_tool.analysis.list_guards import zero_load_gate
from tic6x_tool.analysis.register_branches import LeafProofs, issuing_states
from tic6x_tool.analysis.registry_callbacks import number
from tic6x_tool.analysis.scoped_slots import fixed_slot, trace_slot_stores
from tic6x_tool.analysis.startup_pointers import startup_word


def attach_zero_slot_guards(walker, functions, values, report, software, initial, branches):
    if not initial:
        return
    leaves = LeafProofs(walker, values, functions, report, software)
    slots = {}
    for row in branches:
        if row["kind"] != "preserved_link_transfer" or (slot := fixed_slot(row["value"])) is None:
            continue
        if not (snapshot := startup_word(slot, initial)) or snapshot["word"] != 0:
            continue
        load = walker.insns[row["value"]["site"]["address"]]
        branch = walker.insns[row["branch"]["address"]]
        if load.predicated:
            continue
        exits = defaultdict(set)
        flow = leaves.flow(leaves.bodies[row["entry"]], exits, None)
        if not (issuers := issuing_states(flow, branch, exits[branch.address])):
            continue
        if guard := zero_load_gate(flow, load, branch, issuers):
            row["zero_slot_guard"] = {"startup": snapshot, **guard}
            slots.setdefault(slot, {"slot": slot, "writes": []})
    if slots:
        trace_slot_stores(walker, functions, values, report, software, slots.values())
    for row in branches:
        if guard := row.get("zero_slot_guard"):
            guard["clears"] = [write for write in slots[guard["startup"]["slot"]]["writes"]
                               if number(write["path_value"]) == 0]
