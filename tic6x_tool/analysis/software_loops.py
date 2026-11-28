# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Recover the static loading schedule of C66x software-pipelined loops."""

from tic6x_tool.analysis.candidates import FLOW, after, nop_cycles, packet_stalls, protected_load
from tic6x_tool.analysis.pointer_origins import site
from tic6x_tool.analysis.registry_callbacks import operands, register_writer

STARTS = {"SPLOOP", "SPLOOPD", "SPLOOPW"}
KERNELS = {"SPKERNEL", "SPKERNELR"}
MASKS = {"SPMASK", "SPMASKR"}
CONTROLS = STARTS | KERNELS | MASKS
UNITS = ("L1", "L2", "S1", "S2", "D1", "D2", "M1", "M2")
MAX_BUFFER_CYCLES = 48
MANUAL_PACKET_COUNT = 14


def stage_field(ii, stage, cycle):
    """Pack the SPKERNEL field, whose stage bits run in reverse order."""
    cycle_bits = (ii - 1).bit_length()
    stage_bits = 6 - cycle_bits
    if not 1 <= ii <= 14 or not 0 <= stage < 1 << stage_bits or not 0 <= cycle < ii:
        raise ValueError("SPKERNEL stage or cycle outside its iteration interval")
    reverse_stage = int(f"{stage:0{stage_bits}b}"[::-1], 2)
    return (reverse_stage << cycle_bits) | cycle


def marker(insn, **fields):
    return {"address": insn.address, "size": insn.size, "mnemonic": insn.mnemonic,
            "predicate": insn.predicate, **fields}


def mask_marker(insn):
    names = tuple(unit.strip().upper().lstrip(".") for unit in insn.operands.split(",") if unit.strip())
    if len(set(names)) != len(names) or any(unit not in UNITS for unit in names):
        raise ValueError("invalid SPMASK unit list")
    return marker(insn, units=list(names), mask=sum(1 << UNITS.index(unit) for unit in names))


def extra_cycles(insn, protected):
    # PROT inserts NOP cycles in the fetch format, including for full-width loads.
    return max(nop_cycles(insn), 4 if protected_load(insn, protected) else 0)


def kernel_marker(insn, ii):
    if insn.mnemonic == "SPKERNELR":
        return marker(insn, fetch_delay=0)
    stage, cycle = (int(arg.strip(), 0) for arg in insn.operands.split(","))
    return marker(insn, stage=stage, cycle=cycle, field=stage_field(ii, stage, cycle), fetch_delay=stage * ii + cycle)


def counted_iterations(mnemonic, ii, ilc):
    # C66x SPRUGH7 §8.9.3: SPLOOPD suppresses ILC decrements during startup.
    return ilc + ((4 + ii - 1) // ii if mnemonic == "SPLOOPD" else 0)


def attach_loop_counts(walker, functions, values, software):
    """Find constant ILC writes in a straight-line prefix from a function entry."""
    loops = {loop["start"]["address"]: loop for loop in software["loops"]
             if loop["termination"] == "ILC" and not loop["start"]["predicate"] and not loop["issues"]
             and "kernel" in loop and "reload" not in loop}
    for body in functions:
        if not body["software_loops"] or body["software_loops"][0] not in loops:
            continue
        address = body["software_loops"][0]
        loop = loops[address]
        first, last = values.indices[body["entry"]], values.indices[address]
        prefix = values.packets[first:last + 1]
        if (not prefix or prefix[0][0].address != body["entry"] or prefix[-1][0].address != address
                or any(after(left[-1], walker.headers) != right[0].address for left, right in zip(prefix, prefix[1:]))
                or any(insn.address in walker.ingress for packet in prefix for insn in packet
                       if insn.address != body["entry"])
                or any(insn.mnemonic in FLOW - STARTS or (insn.mnemonic == "NOP" and insn.predicated)
                       for packet in prefix for insn in packet)
                or any(insn.mnemonic in STARTS for packet in prefix[:-1] for insn in packet)):
            continue
        writers = [(index, insn) for index, packet in enumerate(prefix) for insn in packet
                   if register_writer(insn, "ILC")]
        if len(writers) != 1:
            continue
        (index, write), = writers
        delay = sum(1 + packet_stalls(packet, walker.protected) for packet in prefix[index:-1])
        if (write.mnemonic != "MVC" or write.predicated or operands(write)[1] != "ILC"
                or (loop["start"]["mnemonic"] == "SPLOOP" and delay < 4)):
            continue
        value = values.value(write, operands(write)[0])
        if value and all(step["address"] >= body["entry"] for step in (*value["definition"], *value.get("copies", ()))):
            loop["count"] = {"entry": body["entry"], "write": site(write), "value": value,
                             "cycles_before_start": delay,
                             "iterations": counted_iterations(loop["start"]["mnemonic"], loop["start"]["ii"], value["value"])}


def recover_software_loops(packets, headers, protected, section_ends):
    """Associate loading packets, masks and local reload markers with each loop."""
    loops, unassociated = [], []
    active = post = previous = None
    cycle = post_cycle = 0

    def issue(loop, address, reason):
        loop["issues"].append({"address": address, "kind": reason})

    for packet in packets:
        first = packet[0]
        if previous and (after(previous, headers) != first.address or previous.end == section_ends[previous.address]):
            if active:
                issue(active, active["start"]["address"], "section_or_listing_end")
            active = post = None
        previous = packet[-1]
        controls = [insn for insn in packet if insn.mnemonic in CONTROLS]
        control = controls[0] if controls else None
        if len(controls) > 1 or (control and control != first):
            unassociated.extend(marker(insn, reason="unexpected_control_packet") for insn in controls)
            if active:
                issue(active, first.address, "unexpected_control_packet")
                active = None
            post = None
            continue
        if not control and active is None and post is None:
            continue
        stalls = [(insn, extra_cycles(insn, protected)) for insn in packet]
        duration = 1 + max(count for _, count in stalls)
        if control and control.mnemonic in STARTS:
            if active:
                issue(active, first.address, "next_loop_before_kernel")
            post = None
            ii = int(control.operands, 0)
            active = {"start": marker(control, ii=ii), "setup": [insn.address for insn in packet[1:]],
                      "packets": [], "issues": [], "observations": [], "post_masks": [],
                      "termination": "predicate" if control.mnemonic == "SPLOOPW" else "ILC"}
            if control.mnemonic == "SPLOOPW":
                active["predicate_test"] = {"terminate_when": "false", "cycles_before_boundary": 3,
                                            "minimum_iterations": 1}
            loops.append(active)
            cycle = 0
            if not 1 <= ii <= 14 or duration != 1 or (control.mnemonic == "SPLOOPW" and not control.predicated):
                issue(active, first.address, "invalid_loop_start")
            continue

        mask = None
        if control and control.mnemonic in MASKS:
            try:
                mask = mask_marker(control)
            except ValueError:
                unassociated.append(marker(control, reason="invalid_unit_mask"))
                if active:
                    issue(active, first.address, "invalid_unit_mask")
        if active is None:
            if control and control.mnemonic in KERNELS:
                unassociated.append(marker(control, reason="no_loop_start"))
            if mask:
                if post is None:
                    unassociated.append({**mask, "reason": "no_open_post_loop_stream"})
                else:
                    post["post_masks"].append({**mask, "post_fetch_cycle": post_cycle})
                    if control.mnemonic == "SPMASKR":
                        if post["start"]["mnemonic"] == "SPLOOPW" or not post["start"]["predicate"]:
                            issue(post, first.address, "reload_without_counted_loop_predicate")
                        elif post["kernel"]["mnemonic"] == "SPKERNELR" or "reload" in post:
                            issue(post, first.address, "multiple_reload_markers")
                        else:
                            post["reload"] = {**mask, "post_fetch_cycle": post_cycle}
            post_cycle += duration
            if post_cycle >= MAX_BUFFER_CYCLES or any(insn.mnemonic in FLOW - CONTROLS for insn in packet):
                post = None
            continue

        buffered, program_only, caret_disagreements = [], [], []
        units = set(mask["units"] if mask else ())
        for insn in packet:
            if insn.mnemonic in CONTROLS or insn.mnemonic == "NOP":
                continue
            masked = insn.unit[:2] in units
            # dis6x annotates cross-path memory instructions using T1/T2.
            # The encoded SPMASK controls the functional unit D1/D2.
            if (insn.unit in {"D1T2", "D2T1"} and insn.masked != masked
                    and insn.masked == (f"D{insn.unit[-1]}" in units)):
                caret_disagreements.append(insn.address)
            elif insn.masked and not masked:
                issue(active, insn.address, "mask_marker_differs_from_unit")
            (program_only if masked else buffered).append(insn.address)
            if (insn.mnemonic in FLOW or insn.mnemonic == "ADDKPC"
                    or (insn.predicated and nop_cycles(insn))):
                issue(active, insn.address, "unmodeled_loading_control_or_timing")
        timing = [marker(insn, extra_cycles=count,
                         kind="protected_load" if protected_load(insn, protected) else "explicit_nop")
                  for insn, count in stalls if count]
        ii = active["start"]["ii"]
        active["packets"].append({"address": first.address, "cycle": cycle, "cycles": duration,
                                  **({"stage": cycle // ii, "phase": cycle % ii} if ii > 0 else {}),
                                  "buffered": buffered, "program_only": program_only,
                                  **({"listing_caret_disagreements": caret_disagreements} if caret_disagreements else {}),
                                  **({"timing": timing} if timing else {}),
                                  **({"mask": mask} if mask else {})})
        cycle += duration
        if not control or control.mnemonic not in KERNELS:
            continue
        active["load_cycles"] = cycle
        active["nonempty_packets"] = sum(bool(row["buffered"]) for row in active["packets"])
        if not ii <= cycle <= MAX_BUFFER_CYCLES or duration != 1:
            issue(active, first.address, "buffer_cycle_limits")
        if active["nonempty_packets"] > MANUAL_PACKET_COUNT:
            active["observations"].append("program_packets_exceed_manual_buffer_count")
        try:
            active["kernel"] = kernel_marker(control, ii)
        except ValueError:
            issue(active, first.address, "invalid_kernel_fields")
            unassociated.append(marker(control, reason="invalid_kernel_fields"))
        else:
            if active["termination"] == "predicate":
                if control.mnemonic == "SPKERNELR" or active["kernel"]["fetch_delay"]:
                    issue(active, first.address, "invalid_while_kernel")
                active["nominal_drain_cycles"] = 0
            else:
                active["nominal_drain_cycles"] = max(0, cycle - ii)
                if cycle <= ii:
                    issue(active, first.address, "counted_loop_too_short")
            if control.mnemonic == "SPKERNELR":
                active["reload"] = active["kernel"]
                if not active["start"]["predicate"]:
                    issue(active, first.address, "reload_without_counted_loop_predicate")
            post = active
            post_cycle = 0
        active = None
    if active:
        issue(active, active["start"]["address"], "section_or_listing_end")
    return {"loops": loops, "unassociated": unassociated}
