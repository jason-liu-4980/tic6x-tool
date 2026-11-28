# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Bind interrupt-vector selectors to an initialized dispatch table."""

from collections import defaultdict
import re

from tic6x_tool.analysis.candidates import FLOW, after
from tic6x_tool.analysis.pointer_origins import site
from tic6x_tool.analysis.queue_guards import call_input
from tic6x_tool.analysis.register_branches import LeafProofs
from tic6x_tool.analysis.registry_callbacks import displacement, number, operands, register_writer


def prefix_to_call(walker, entry, call):
    branch = walker.insns[call["address"]]
    resume = (after(walker.packets[branch.address][-1], walker.headers) if branch.mnemonic == "CALLP"
              else call["return_address"])
    prefix, pc = [], entry
    while pc < resume and (packet := walker.packets.get(pc)):
        if any(insn.mnemonic in FLOW and insn != branch for insn in packet):
            return None
        prefix.extend(packet)
        pc = after(packet[-1], walker.headers)
    if pc == resume and branch in prefix and not branch.predicated:
        return prefix, resume
    return None


def selector_origin(flow, paths, call, register, prefix):
    walker = flow.walker
    push = prefix[0]
    if (walker.packets[push.address] != (push,) or push.mnemonic != "STW" or push.predicated
            or not re.fullmatch(r"[AB]\d+,\*B15--\[2\]", push.operands, re.IGNORECASE)):
        return None
    terminal = tuple((state, cycles, facts, "call_input", call) for state, cycles, facts, queued in paths if not queued)
    if not terminal or len(terminal) != len(paths):
        return None
    writes = flow.reaching((), register, terminal)
    if not writes or len(writes) != 1:
        return None
    (move, states), = writes.items()
    if not move or move.mnemonic != "MV" or move.predicated:
        return None
    source = operands(move)[0]
    reads = flow.reaching(states, source)
    load = prefix[1]
    if (not reads or set(reads) != {load} or load.mnemonic != "LDW" or load.predicated
            or operands(load)[1] != source or displacement(operands(load)[0], "B15", 4) != 4):
        return None
    # Both the vector stub and the dispatcher push eight bytes. The stub has
    # restored SP by the time the dispatcher reloads the selector at SP+4.
    return {"push": site(push), "load": {**site(load), "register": source},
            "move": site(move), "offset": -4}


def amr_write(insn):
    return insn.mnemonic == "MVC" and operands(insn)[-1] == "AMR"


def bind_vectors(vectors, targets):
    by_index = {target["index"]: target for target in targets}
    return [{"vector": vector["address"], "index": vector["index"], "selector": vector["selector"], **{
        key: by_index[vector["selector"]][key] for key in ("slot", "target", "store")}}
        for vector in vectors if vector["selector"] in by_index]


def ordered_installations(walker, bodies, table, initializer):
    """Prove that a caller installs ISTP immediately after the fill returns."""
    writes = {item["write"]["address"] for item in table["installations"]}
    ordered = []
    for caller in initializer["callers"]:
        fill = caller["call"]
        successor = after(walker.packets[fill["address"]][-1], walker.headers)
        packet = walker.packets.get(successor, ())
        calls = {insn.address: insn for insn in packet if insn.mnemonic == "CALLP" and not insn.predicated}
        for edge in bodies[caller["entry"]]["transfers"]:
            if edge["kind"] != "call" or edge["address"] not in calls or edge["target"] not in bodies:
                continue
            target = bodies[edge["target"]]
            if target["issues"] or len(target["transfers"]) != 1 or target["transfers"][0]["kind"] != "return":
                continue
            for write in sorted(writes):
                if any(lo <= write < hi for lo, hi in target["ranges"]):
                    ordered.append({"caller": caller["entry"], "fill": fill, "install": site(calls[edge["address"]]),
                                    "installer": target["entry"], "write": write})
    return ordered


def recover_interrupt_dispatches(walker, functions, values, report, software, branches):
    tables = report.get("interrupt_vectors", ())
    forwards = {row["entry"]: row for row in branches if row.get("table_initializers")}
    if not tables or not forwards:
        return []
    calls = {call["address"]: call for target in report["candidates"] for call in target["call_sites"]
             if call["link"] == "B3"}
    leaves = LeafProofs(walker, values, functions, report, software)
    routes = []
    for table in tables:
        vectors = defaultdict(list)
        for vector in table["vectors"]:
            vectors[vector["target"]].append(vector)
        for entry, group in vectors.items():
            route = []
            node = entry
            seen = set()
            while node in leaves.bodies and node not in seen and node not in forwards:
                seen.add(node)
                body = leaves.bodies[node]
                for edge in body["transfers"]:
                    if edge["kind"] != "call" or edge["target"] not in leaves.bodies or edge["address"] not in calls:
                        continue
                    if result := prefix_to_call(walker, node, calls[edge["address"]]):
                        prefix, resume = result
                        route.append((body, edge, prefix, resume))
                        node = edge["target"]
                        break
                else:
                    break
            if not route or node not in forwards:
                continue
            forward = forwards[node]
            parameter = forward["value"]["index"]["register"]
            origin = None
            verified = []
            for body, edge, prefix, resume in route:
                exits = defaultdict(set)
                flow = leaves.flow(body, None, None, call_exits=exits)
                call = edge["address"]
                writes = [insn for insn in prefix if amr_write(insn)]
                if not verified:
                    origin = selector_origin(flow, exits[call], call, parameter, prefix)
                    if not origin or len(writes) != 1 or writes[0].predicated:
                        break
                    clear = writes[0]
                    register = operands(clear)[0]
                    value = flow.read(clear.address, register)
                    if (number(value) != 0 or value.get("copies") or value.get("alternatives")
                            or len(value.get("definition", {}).get("definition", ())) != 1):
                        break
                    origin["amr_clear"] = {"write": site(clear), "register": register, "value": value}
                elif writes or call_input(flow, exits[call], call, parameter) != {"kind": "argument", "register": parameter}:
                    break
                verified.append({"entry": body["entry"], "target": edge["target"], "call": call, "resume": resume,
                                 "prefix": [site(insn) for insn in prefix]})
            if (len(verified) != len(route)
                    or any(amr_write(walker.insns[step["address"]]) for step in forward["forwarding_sites"])):
                continue
            for context in forward["table_initializers"]:
                if bindings := bind_vectors(group, context["targets"]):
                    routes.append({"istp": table["base"], "origin": origin, "parameter": parameter, "calls": verified,
                                   "forward": forward["branch"]["address"], "initializer": context["entry"],
                                   "installation_order": ordered_installations(walker, leaves.bodies, table, context),
                                   "vectors": bindings})
    return routes
