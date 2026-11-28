# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Recover register transfers through saved stack frames."""

from collections import defaultdict
from typing import NamedTuple

from tic6x_tool.analysis.callback_tables import argument_field
from tic6x_tool.analysis.candidates import BRANCH_REGISTER, STACK_LINK_RESTORE, after
from tic6x_tool.analysis.indirect_tails import link_save
from tic6x_tool.analysis.list_guards import callp_target
from tic6x_tool.analysis.pointer_origins import ARGUMENTS, STORE_WIDTHS, site
from tic6x_tool.analysis.queue_guards import call_input
from tic6x_tool.analysis.register_branches import LeafProofs, issuing_states
from tic6x_tool.analysis.registry_callbacks import (CIRCULAR_BASES, RegisterFlow, covered_instructions, displacement, field_offset,
                                number, operands, register_writer, stack_argument, stack_field)
from tic6x_tool.analysis.rom_dispatch import MEMORY, InitializationTrace, Stack, UnsupportedTrace, Value


class FrameFlow(RegisterFlow):
    def resolve(self, writer, origins, register, depth):
        if writer is None and register == "B15":
            return {"kind": "entry_stack", "register": register}
        return super().resolve(writer, origins, register, depth)


def stack_kind(value):
    if value["kind"] == "entry_stack":
        return "entry_stack"
    if (value["kind"] == "load" and value["width"] == 4 and value["base"]["kind"] == "argument"
            and field_offset(value) is not None):
        return "selected_stack"
    return None


def stack_context(flow, branch, exits):
    if not (issuers := issuing_states(flow, branch, exits)):
        return None
    register = BRANCH_REGISTER.fullmatch(branch.operands)[1].upper()
    target = flow.read(branch.address, register, issuers)
    if not target or target["kind"] != "load" or target["width"] != 4 or target["base_register"] != "B15":
        return None
    stack = target["base"]
    kind = stack_kind(stack)
    offset = field_offset(target)
    if not kind or offset is None:
        return None
    terminal = tuple((state, cycles, facts, "exit", branch.address) for state, cycles, facts, _ in exits)
    link_writers = flow.reaching((), "B3", terminal)
    stack_writers = flow.reaching((), "B15", terminal)
    if not link_writers or len(link_writers) != 1 or link_writers != stack_writers:
        return None
    (restore, origins), = link_writers.items()
    match = STACK_LINK_RESTORE.fullmatch(restore.operands) if restore and restore.mnemonic == "LDW" else None
    if not match or flow.read(restore.address, "B15", origins) != stack:
        return None
    advance = int(match[1], 0) * 4
    if not 0 < offset < advance or advance % 8:
        return None
    arguments = {}
    for arg in ("A4", "B4"):
        value = flow.value_from_writers(flow.reaching((), arg, terminal), arg)
        if (value and value["kind"] == "load" and value["width"] == 4 and value["base"] == stack
                and value["site"] != target["site"]):
            arguments[arg] = value
    return {"entry": flow.root.pc, "branch": {**site(branch), "predicate": branch.predicate},
            "target_register": register, "target_load": target, "target_offset": offset,
            "stack_kind": kind, "link_restore": {**site(restore), "predicate": restore.predicate},
            "stack_advance": advance, "arguments": arguments}


def recover_stack_contexts(walker, functions, values):
    addresses = sorted(walker.insns)
    results = []
    for body in functions:
        calls = {edge["address"] for edge in body["transfers"] if edge["kind"] == "call"}
        pending = {edge["address"] for edge in body["transfers"] if edge["kind"] == "indirect"} - calls
        if not pending or any(issue["kind"] == "software_pipeline" for issue in body["issues"]):
            continue
        covered = list(covered_instructions(body, addresses, walker.insns))
        if not any(insn.mnemonic == "LDW" and STACK_LINK_RESTORE.fullmatch(insn.operands) for insn in covered):
            continue
        observe = {insn.predicate.lstrip("!") for insn in covered if insn.predicated}
        exits = defaultdict(set)
        flow = FrameFlow(walker, body["entry"], values, observe, exits)
        for address in sorted(pending):
            branch = walker.insns[address]
            if (branch.mnemonic in {"B", "BNOP"} and BRANCH_REGISTER.fullmatch(branch.operands)
                    and (context := stack_context(flow, branch, exits[address]))):
                results.append(context)
    return results


class FrameArgument(NamedTuple):
    register: str


def replay_stack_builder(walker, body):
    """Replay a closed builder with symbolic arguments and a separate output stack."""
    if any(edge["kind"] not in {"branch", "return"} for edge in body["transfers"]) or body["issues"]:
        return None
    trace = InitializationTrace(walker.packets, walker.headers, walker.protected,
                                (0, b"", {}, None), {"records": [], "handlers": []}, {}, walker.insns)
    trace.registers.update({register: Value(FrameArgument(register)) for register in ARGUMENTS})
    trace.registers["A4"] = Value(Stack(0))
    try:
        trace.run(body["entry"])
    except UnsupportedTrace:
        return None
    if any(not any(start <= address < end for start, end in body["ranges"]) for address in trace.executed):
        return None
    stack = trace.read("A4").word
    if not isinstance(stack, Stack) or not -4096 <= stack.offset < 0 or stack.offset % 8:
        return None
    # The saved SP itself is below the first populated word of the frame.
    if set(trace.stack) != set(range(stack.offset + 4, 1, 4)):
        return None
    words = {offset - stack.offset: value.word for offset, value in trace.stack.items()}
    if not all(isinstance(word, (FrameArgument, int)) for word in words.values()):
        return None
    return words, [site(walker.insns[address]) for address in sorted(trace.executed)]


def frame_roles(selected, glue):
    first = selected["stack_advance"]
    return {"resume_pc": selected["target_offset"], "resume_link": first,
            "task_pc": first + glue["target_offset"], "task_link": first + glue["stack_advance"],
            **{arg: first + field_offset(value) for arg, value in glue["arguments"].items()}}


def recover_context_builders(walker, functions, values, report, contexts):
    glues = {row["entry"]: row for row in contexts if row["stack_kind"] == "entry_stack"
             and set(row["arguments"]) == {"A4", "B4"}
             and all(field_offset(value) is not None for value in row["arguments"].values())}
    selected = [row for row in contexts if row["stack_kind"] == "selected_stack"]
    if not glues or not selected:
        return []
    references = {row["sequence"][0]["address"] for row in report.get("entry_evidence", ())
                  if row["kind"] == "address_reference" and row["address"] in glues}
    incoming = {row["address"]: [call for call in row["call_sites"] if call["mnemonic"] == "CALLP"]
                for row in report["candidates"]}
    owners = defaultdict(list)
    for body in functions:
        for edge in body["transfers"]:
            if edge["kind"] == "call":
                owners[edge["address"]].append(body["entry"])
    flows = {}
    results = []
    for body in functions:
        entry = body["entry"]
        if not incoming.get(entry) or not any(start <= address < end for start, end in body["ranges"]
                                              for address in references):
            continue
        replay = replay_stack_builder(walker, body)
        if not replay:
            continue
        words, instructions = replay
        for dispatch in selected:
            glue = glues.get(words.get(dispatch["stack_advance"]))
            if not glue:
                continue
            roles = frame_roles(dispatch, glue)
            if not set(roles.values()) <= words.keys() or len(set(roles.values())) != len(roles):
                continue
            fields = {}
            for name, offset in roles.items():
                value = words[offset]
                fields[name] = {"offset": offset, **({"value": value} if isinstance(value, int)
                                                       else {"parameter": value.register})}
            parameters = {item["parameter"] for item in fields.values() if "parameter" in item}
            callers = []
            for call in incoming[entry]:
                caller = walker.insns[call["address"]]
                entries = owners[caller.address]
                if len(entries) != 1:
                    continue
                owner = entries[0]
                if owner not in flows:
                    flows[owner] = RegisterFlow(walker, owner, values)
                bindings = {register: flows[owner].call_argument(caller, register) for register in sorted(parameters)}
                code = {name: fields[name].get("value", number(bindings.get(fields[name].get("parameter"))))
                        for name in ("resume_pc", "resume_link", "task_pc", "task_link")}
                if all(address in walker.insns for address in code.values()):
                    callers.append({"call": site(caller), "bindings": {reg: value for reg, value in bindings.items()
                                                                      if number(value) is not None}, "targets": code})
            results.append({"entry": entry, "instructions": instructions, "frame_bytes": max(words), "fields": fields,
                            "selected_transfer": dispatch["branch"]["address"], "glue_transfer": glue["branch"]["address"],
                            "callers": callers})
    return results


def task_entries(leaves, values, report, builders, forwards, incoming, caller_flow, writable):
    walker = leaves.walker
    trampolines = {row["entry"]: row for row in forwards if row["kind"] == "preserved_link_transfer"
                   and row["value"]["kind"] == "argument" and row["value"]["register"] in {"A4", "B4"}}
    refs = {row["store"]["address"]: row for row in report.get("entry_evidence", ())
            if row["kind"] == "scheduled_address_reference" and row.get("store")}

    def upstream(entry, parameter, active):
        key = entry, parameter
        if key in active:
            return
        for owner, call in incoming.get(entry, ()):
            yield from argument(entry, owner, call, parameter, active | {key})

    def argument(entry, owner, call, parameter, active):
        flow, exits = caller_flow(owner)
        value = call_input(flow, exits[call.address], call.address, parameter)
        if not value:
            return
        step = {"entry": entry, "caller_entry": owner, "call": site(call), "register": parameter, "value": value}
        if (target := number(value)) in walker.insns:
            yield target, [step]
        elif value["kind"] == "argument":
            for target, chain in upstream(owner, value["register"], active):
                yield target, [step, *chain]
        elif value["kind"] == "load" and value["width"] == 4 and (field := argument_field(value)):
            if value["base_register"] in CIRCULAR_BASES and field["offset"] and not flow.eabi_linear:
                return
            step["field"] = field
            for parent, source in incoming.get(owner, ()):
                params = stack_argument(source, field["parameter"], values)
                if not params:
                    continue
                origin, _ = caller_flow(parent)
                word = stack_field(source, params["offset"] + field["offset"], 4, values, refs, origin, writable)
                if word and word.get("word") in walker.insns:
                    yield word["word"], [step, {"entry": owner, "caller_entry": parent, "call": site(source),
                                               "params": params, "stack_field": word}]

    results = []
    for builder in builders:
        for context in builder["callers"]:
            frame = context["targets"]
            forward = trampolines.get(frame["task_pc"])
            enter = leaves.footprint(frame["resume_pc"])
            if (not forward or not enter or any(register_writer(insn, "B15") or insn.mnemonic in STORE_WIDTHS
                                               for insn in enter[0])):
                continue
            register = forward["value"]["register"]
            field = builder["fields"].get(register, {})
            if field.get("value") in walker.insns:
                targets = [(field["value"], [])]
            elif parameter := field.get("parameter"):
                targets = [result for owner, call in incoming[builder["entry"]] if call.address == context["call"]["address"]
                           for result in argument(builder["entry"], owner, call, parameter, {(builder["entry"], parameter)})]
            else:
                continue
            for target, steps in targets:
                results.append({"builder": builder["entry"], "builder_call": context["call"]["address"],
                                "forward": forward["branch"]["address"], "register": register,
                                "frame_offset": field["offset"], "target": target, "steps": steps,
                                "enter_return": {"entry": frame["resume_pc"], "instructions": [site(insn) for insn in enter[0]],
                                                 "returns": enter[1]}})
    return results


def saved_frame_register(flow, address, register, save):
    writers = flow.reaching(flow.locations[address], register)
    if not writers or len(writers) != 1:
        return None
    (writer, states), = writers.items()
    if writer == save and register == "B15":
        return []
    if (writer and writer.mnemonic == "MV" and not writer.predicated and operands(writer) == ["B15", register]
            and set(flow.reaching(states, "B15") or ()) == {save}):
        return [{**site(writer), "source": "B15", "destination": register}]
    return None


def saved_frames(walker, leaves, contexts, incoming, values):
    results = []
    for context in contexts:
        entry, branch = context["entry"], context["branch"]["address"]
        body = leaves.bodies[entry]
        if (context["stack_kind"] != "selected_stack" or not incoming.get(entry) or body["software_loops"]
                or any(edge["address"] != branch for edge in body["transfers"])):
            continue
        selected = argument_field(context["target_load"]["base"])
        saved = link_save(walker.packets[entry])
        if not selected or not saved or saved[1] != context["stack_advance"]:
            continue
        save, length = saved
        flow = leaves.flow(body, None, "B3")
        stores = []
        publish, resume = None, None
        for insn in covered_instructions(body, leaves.addresses, walker.insns):
            if insn == save or insn.mnemonic not in STORE_WIDTHS:
                continue
            source, dest = operands(insn)
            width = STORE_WIDTHS[insn.mnemonic]
            if insn.mnemonic == "STW" and source == "B15" and not insn.predicated:
                memory = flow.memory(insn.address, dest, 4)
                field = argument_field(memory) if memory else None
                if (publish is None and field and field["offset"] == selected["offset"]
                        and field["parameter"] != selected["parameter"]
                        and saved_frame_register(flow, insn.address, "B15", save) == []
                        and flow.dominates(insn.address, branch)):
                    publish = {"store": site(insn), "memory": memory, "field": field}
                    continue
            match = MEMORY.fullmatch(dest)
            base = match[2] if match else None
            offset = displacement(dest, base, width) if base else None
            copies = saved_frame_register(flow, insn.address, base, save) if base else None
            if offset is None or not 0 < offset < offset + width <= length or copies is None or base in CIRCULAR_BASES:
                break
            effect = {"store": {**site(insn), "predicate": insn.predicate}, "base": base, "source": source,
                      "offset": offset, "width": width, "copies": copies}
            target_offset = context["target_offset"]
            if offset < target_offset + 4 and target_offset < offset + width:
                link = flow.read(insn.address, "B3") if source == "B3" else None
                if (resume is not None or offset != target_offset or width != 4 or insn.predicated
                        or not link or link["kind"] != "entry_link" or not flow.dominates(insn.address, branch)):
                    break
                resume = {**effect, "value": link}
            else:
                stores.append(effect)
        else:
            if not publish or not resume:
                continue
            callers = []
            for owner, call in incoming[entry]:
                packet = values.packets[values.indices[call.address]]
                continuation = after(packet[-1], walker.headers)
                if continuation in walker.insns:
                    callers.append({"entry": owner, "call": site(call), "packet": [site(insn) for insn in packet],
                                    "continuation": continuation})
            if callers:
                results.append({"entry": entry, "transfer": branch, "save_link": site(save), "link_offset": length,
                                "publish": publish, "resume": resume, "stores": stores, "callers": callers})
    return results


def recover_task_contexts(walker, functions, values, report, software, contexts, builders, forwards, writable):
    leaves = LeafProofs(walker, values, functions, report, software)
    incoming = defaultdict(list)
    for body in functions:
        for edge in body["transfers"]:
            if edge["kind"] != "call" or edge["target"] is None:
                continue
            call = walker.insns[edge["address"]]
            if callp_target(leaves, call) == edge["target"]:
                incoming[edge["target"]].append((body["entry"], call))
    flows = {}

    def caller_flow(entry):
        if entry not in flows:
            exits = defaultdict(set)
            body = leaves.bodies[entry]
            flow = leaves.flow(body, None, None, call_exits=exits)
            flow.eabi_linear = not any(insn.mnemonic == "MVC" and operands(insn)[-1] == "AMR"
                                       for insn in covered_instructions(body, leaves.addresses, walker.insns))
            flows[entry] = flow, exits
        return flows[entry]

    tasks = task_entries(leaves, values, report, builders, forwards, incoming, caller_flow, writable)
    return tasks, saved_frames(walker, leaves, contexts, incoming, values)
