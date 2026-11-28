#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Score a C6x candidate report against the matching symbolized ELF."""

import argparse
from bisect import bisect_left, bisect_right
from collections import defaultdict
import json
from pathlib import Path, PurePosixPath
from xml.etree import ElementTree

from elftools.common.exceptions import ELFError
from elftools.elf.constants import SH_FLAGS
from elftools.elf.elffile import ELFFile

from tic6x_tool.analysis.candidates import CODE_ADDRESS_EVIDENCE, executable_sections, sha256
from tic6x_tool.analysis.bodies import merge_ranges
from tic6x_tool.analysis.pointer_origins import register_call_sites
from tic6x_tool.analysis.rom_init import BOUND_NAMES, RECORD, WORD, read_layout


def switch_extents(dispatches):
    extents = set()
    split = defaultdict(list)
    for row in dispatches:
        extent = row["table"], len(row["targets"]) * 4
        if "path" in row:
            split[row["path"]["seed"]["address"]].append(extent)
        else:
            extents.add(extent)
    for parts in split.values():
        parts.sort()
        if all(address + size == following for (address, size), (following, _) in zip(parts, parts[1:])):
            extents.add((parts[0][0], sum(size for _, size in parts)))
        else:
            extents.update(parts)
    return extents


def score_rom_init(recovered, tree, layout):
    table = next((node for node in tree.iterfind(".//cptbl")
                  if node.findtext("name") == "__TI_cinit_table"), None)
    handlers = next((node for node in tree.iterfind(".//handler_table")
                     if node.findtext("handler_table_name") == "__TI_handler_table"), None)
    if table is None or handlers is None or layout is None or layout[3] is None:
        return None
    base, raw, _, bounds = layout
    fields = ("load_address", "run_address", "load_size", "run_size")
    codecs = {"copy": "none", "zero_init": "zero", "rle": "rle24", "lzss": "lzss"}
    expected_records = {(*[int(node.findtext(field), 0) for field in fields],
                         codecs.get(node.findtext("compression"), node.findtext("compression")))
                        for node in table.findall("cprec")}
    expected_handlers = {}
    for node in handlers.findall("handler"):
        index = int(node.findtext("index"), 0)
        address = bounds[0] + 4 * index
        if not bounds[0] <= address < bounds[1]:
            raise ValueError(f"linker XML handler index {index} outside the ELF table")
        expected_handlers[index] = WORD.unpack_from(raw, address - base)[0]
    actual_records = {(row["load"], row["run"], row.get("encoded_size"), row["size"], row["codec"])
                      for row in recovered.get("records", ())}
    actual_handlers = {index: row["address"] for index, row in enumerate(recovered.get("handlers", ()))}
    return {
        "bounds_match": bounds is not None and recovered.get("bounds") == dict(zip(BOUND_NAMES, bounds)),
        "reference_records": len(expected_records),
        "matched_records": len(expected_records & actual_records),
        "extra_records": len(actual_records - expected_records),
        "reference_handlers": len(expected_handlers),
        "matched_handlers": len(expected_handlers.items() & actual_handlers.items()),
        "extra_handlers": len(actual_handlers.items() - expected_handlers.items()),
    }


def score_bodies(report, references, components):
    """Compare reached instruction bytes with the final linked code extents."""
    def bytes_in(ranges):
        return {address for start, end in ranges for address in range(start, end)}

    decoded = bytes_in(report["instruction_ranges"])
    nops = bytes_in(report["nop_ranges"])
    functions = {row["entry"]: row for row in report["functions"]}
    rows = []
    for entry, definitions in sorted(references.items()):
        linked_ends = {end for symbol in definitions for end in components.get((entry, symbol), ())}
        symbol_ends = {end for end in definitions.values() if end != entry}
        row = {"entry": entry, "symbols": sorted(definitions),
               "reference_source": "linker_component" if linked_ends else "elf_symbol"}
        if linked_ends and symbol_ends and linked_ends != symbol_ends:
            row["symbol_ends"] = sorted(symbol_ends)
        ends = linked_ends or symbol_ends
        if len(ends) != 1:
            rows.append({**row, "status": "conflicting_sizes"})
            continue
        end, = ends
        row["reference_end"] = end
        if entry not in functions:
            rows.append({**row, "status": "no_body"})
            continue
        body = functions[entry]
        expected = decoded & set(range(entry, end))
        reached = bytes_in(body["ranges"])
        missing = expected - reached
        extra = reached - expected
        omitted_code = missing - nops
        skipped = bytes_in(extent for witness in body.get("skipped_layout", ()) for extent in witness["ranges"])
        unexplained = omitted_code - skipped
        status = ("different" if extra or unexplained else "branch_skipped" if omitted_code else
                  "nop_only_gap" if missing else "exact")
        rows.append({**row,
                     "status": status,
                     "reference_instruction_bytes": len(expected), "reachable_bytes": len(reached),
                     "missing_bytes": len(missing), "missing_non_nop_bytes": len(omitted_code),
                     "explained_skip_bytes": len(omitted_code & skipped), "unexplained_non_nop_bytes": len(unexplained),
                     "extra_bytes": len(extra),
                     "missing_non_nop_ranges": merge_ranges((address, address + 1) for address in omitted_code),
                     "extra_ranges": merge_ranges((address, address + 1) for address in extra),
                     "issue_kinds": sorted({issue["kind"] for issue in body["issues"]})})
    return {"reference_entries": len(references),
            "linker_extents": sum(row["reference_source"] == "linker_component" for row in rows),
            "symbol_size_disagreements": sum("symbol_ends" in row for row in rows),
            **{status: sum(row["status"] == status for row in rows)
               for status in ("exact", "nop_only_gap", "branch_skipped", "different", "no_body", "conflicting_sizes")},
            "functions": rows}


def score_rom_dispatches(bodies, layout):
    traces = [row for row in bodies.get("rom_dispatches", ()) if row["status"] == "proved"]
    invocations = [item for row in traces for item in row["invocations"]]
    resolved = {item["site"] for item in invocations}
    not_reached = {address for row in traces for address in row["not_reached"]} - resolved
    expected = []
    if layout and layout[3]:
        base, raw, _, (handlers, handler_end, records, record_end) = layout
        for load, run in RECORD.iter_unpack(raw[records - base:record_end - base]):
            if not base <= load < records:
                raise ValueError("reference initialization record points outside .cinit")
            index = raw[load - base]
            slot = handlers + WORD.size * index
            if slot + WORD.size > handler_end:
                raise ValueError("reference initialization record selects a missing handler")
            expected.append((load, run, index, slot, WORD.unpack_from(raw, slot - base)[0]))
    fields = ("record", "run", "handler_index", "slot", "target")
    expected_set = set(expected)
    return {"resolved_sites": len(resolved), "not_reached_sites": len(not_reached), "invocations": len(invocations),
            "reference_records": len(expected),
            "matched_invocations": sum(tuple(item[key] for key in fields) in expected_set for item in invocations),
            "complete_record_order": bool(expected) and any(
                [tuple(item[key] for key in fields) for item in row["invocations"]] == expected for row in traces)}


def allocated_sections(elf):
    return {
        (section.name, section["sh_addr"], section["sh_size"], section["sh_type"], section["sh_flags"]):
        None if section["sh_type"] == "SHT_NOBITS" else section.data()
        for section in elf.iter_sections() if section["sh_flags"] & SH_FLAGS.SHF_ALLOC
    }


def verify_link_layout(tree, entry, sections):
    xml_entry = tree.findtext("entry_point/address")
    if xml_entry is None or int(xml_entry, 0) != entry:
        raise ValueError(f"linker XML entry {xml_entry} differs from reference ELF entry {entry:#x}")
    extents = {
        (group.findtext("name"), int(group.findtext("run_address", "0"), 0), int(group.findtext("size", "0"), 0))
        for group in tree.iterfind("logical_group_list/logical_group")
    }
    for name, address, size, _, _ in sections:
        if size and (name, address, size) not in extents:
            raise ValueError(f"linker XML has no matching extent for ELF section {name} at {address:#x}, size {size:#x}")


def link_archives(tree, required, required_version):
    banner = tree.findtext("banner", "")
    if required_version is not None and not banner.endswith(f" v{required_version}"):
        raise ValueError(f"linker XML expected version {required_version}; recorded {banner or 'no banner'}")
    archives = defaultdict(set)
    for item in tree.iterfind("./input_file_list/input_file"):
        if item.findtext("kind") == "archive":
            directory = item.findtext("path", "").replace("\\", "/")
            filename, member = item.findtext("file"), item.findtext("name")
            if not filename or not member:
                raise ValueError("linker XML archive entry has no file or member name")
            archives[PurePosixPath(directory) / filename].add(member)
    for path in required:
        expected = PurePosixPath(path.replace("\\", "/"))
        matches = {archive for archive in archives if archive.name == expected.name}
        if matches != {expected}:
            found = ", ".join(str(archive) for archive in sorted(matches)) or "none"
            raise ValueError(f"linker XML expected archive {expected}; recorded {found}")
    return {"banner": banner, "archives": [
        {"path": str(path), "members": sorted(archives[path])} for path in sorted(archives)
    ]}


def linked_rts_memset(tree, ranges, sized, zero_sized):
    members = {node.get("id"): PurePosixPath(node.findtext("path", "").replace("\\", "/")) / node.findtext("file")
               for node in tree.iterfind("./input_file_list/input_file")
               if node.findtext("kind") == "archive" and node.findtext("file") == "rts6600_elf.lib"
               and node.findtext("name") == "memset.c.obj"}
    components = {node.get("id"): node for node in tree.iterfind("./object_component_list/object_component")
                  if node.findtext("name") == ".text:memset"}
    targets = {}
    for symbol in tree.iterfind("./symbol_table/symbol"):
        if symbol.findtext("name") != "memset":
            continue
        address = int(symbol.findtext("value", "0"), 0)
        ref = symbol.find("object_component_ref")
        if ref is None or (component := components.get(ref.get("idref"))) is None:
            continue
        start = int(component.findtext("run_address", "0"), 0)
        end = start + int(component.findtext("size", "0"), 0)
        member = component.find("input_file_ref")
        if (address != start or ("memset" not in sized.get(address, ()) and "memset" not in zero_sized.get(address, ()))
                or not any(low <= start < end <= high for low, high in ranges)
                or member is None or (archive := members.get(member.get("idref"))) is None):
            continue
        targets[address] = {"archive": str(archive), "member": "memset.c.obj", "symbol": "memset"}
    return targets


def linked_function_components(tree, ranges, sized, zero_sized):
    extents = defaultdict(set)
    supported = defaultdict(set)
    components = {}
    entries = sorted(sized.keys() | zero_sized.keys())
    for node in tree.iterfind("./object_component_list/object_component"):
        name = node.findtext("name", "")
        if name != ".text" and not name.startswith(".text:"):
            continue
        start = int(node.findtext("run_address", "0"), 0)
        end = start + int(node.findtext("size", "0"), 0)
        if not any(low <= start < end <= high for low, high in ranges):
            continue
        if component_id := node.get("id"):
            components[component_id] = {"id": component_id, "name": name, "start": start, "end": end}
        if name.startswith(".text:"):
            section_symbol = name.removeprefix(".text:")
            extents[start, name.rsplit(":", 1)[-1]].add(end)
            if section_symbol in zero_sized.get(start, ()):
                supported[start].add(section_symbol)
                extents[start, section_symbol].add(end)

    references = defaultdict(set)
    for node in tree.iterfind("./symbol_table/symbol"):
        symbol = node.findtext("name")
        address = int(node.findtext("value", "0"), 0)
        if symbol in zero_sized.get(address, ()):
            references[address, symbol].update(ref.get("idref") for ref in node.findall("object_component_ref"))

    shared = defaultdict(set)
    for (entry, symbol), refs in sorted(references.items()):
        if len(refs) != 1 or not (component := components.get(next(iter(refs)))):
            continue
        start, end = component["start"], component["end"]
        if not start <= entry < end:
            continue
        supported[entry].add(symbol)
        if entry == start and bisect_left(entries, end) - bisect_left(entries, start) == 1:
            extents[entry, symbol].add(end)
        elif (entry, symbol) not in extents:
            shared[entry, component["id"]].add(symbol)

    bounded = sized.keys() | {entry for entry, symbol in extents if symbol in supported.get(entry, ())}
    groups = [{"entry": entry, "symbols": sorted(symbols), "component": components[component_id]}
              for (entry, component_id), symbols in sorted(shared.items()) if entry not in bounded]
    return extents, supported, groups


def score_shared_components(bodies, groups):
    functions = {row["entry"]: row for row in bodies["functions"]}
    intervals = sorted((start, end, row["entry"]) for row in functions.values() for start, end in row["ranges"])
    starts = [start for start, _, _ in intervals]
    rows = []
    for row in groups:
        entry = row["entry"]
        component = row["component"]
        start, end = component["start"], component["end"]
        if entry in functions:
            spans = functions[entry]["ranges"]
            inside = (any(low <= entry < high for low, high in spans)
                      and all(start <= low < high <= end for low, high in spans))
            rows.append({**row, "status": "within_component" if inside else "outside_component"})
            continue
        containing = sorted({owner for low, high, owner in intervals[:bisect_right(starts, entry)]
                             if low <= entry < high and start <= owner < end})
        rows.append({**row, "status": "inside_recovered_body" if containing else "no_body",
                     **({"containing_entries": containing} if containing else {})})
    return {"reference_entries": len({row["entry"] for row in rows}), "functions": rows,
            **{status: len({row["entry"] for row in rows if row["status"] == status})
               for status in ("within_component", "outside_component", "inside_recovered_body", "no_body")}}


def score(report, input_path, reference, link_info, bodies=None, required_archives=(), required_version=None):
    if (required_archives or required_version is not None) and not link_info:
        raise ValueError("linker provenance checks need --link-info")
    if report["input_sha256"] != sha256(input_path):
        raise ValueError("candidate report belongs to a different input ELF")
    if bodies is not None and bodies["input_sha256"] != report["input_sha256"]:
        raise ValueError("function-body report belongs to a different input ELF")
    with input_path.open("rb") as input_stream, reference.open("rb") as ref_stream:
        elf = ELFFile(ref_stream)
        input_elf = ELFFile(input_stream)
        entry_point = elf["e_entry"]
        sections = executable_sections(elf)
        if executable_sections(input_elf) != sections:
            raise ValueError("input and reference executable sections differ")
        if input_elf["e_entry"] != entry_point:
            raise ValueError("input and reference ELF entries differ")
        allocated = allocated_sections(elf)
        if allocated_sections(input_elf) != allocated:
            raise ValueError("input and reference ELF allocated sections differ")
        ranges = [(address, address + len(data)) for (_, address), data in sections.items()]
        symbols = elf.get_section_by_name(".symtab")
        if symbols is None:
            raise ValueError("reference ELF has no symbol table")
        sized = {}
        body_reference = {}
        zero_sized = {}
        static_base = None
        layout = read_layout(elf)
        switch_section = elf.get_section_by_name(".switch")
        switch_bytes = switch_section.data() if switch_section is not None else None
        switch_address = switch_section["sh_addr"] if switch_section is not None else None
        for symbol in symbols.iter_symbols():
            entry = symbol.entry
            address = entry["st_value"]
            if symbol.name == "__TI_STATIC_BASE" and entry["st_shndx"] != "SHN_UNDEF":
                static_base = address
            if (entry["st_info"]["type"] != "STT_FUNC" or entry["st_shndx"] == "SHN_UNDEF"
                    or not any(start <= address < end for start, end in ranges)):
                continue
            if entry["st_size"]:
                sized.setdefault(address, set()).add(symbol.name)
                if bodies is not None:
                    body_reference.setdefault(address, {})[symbol.name] = address + entry["st_size"]
            else:
                zero_sized.setdefault(address, set()).add(symbol.name)
        if not sized:
            raise ValueError("reference ELF has no sized function symbols in executable sections")

    supported_zero_sized = {}
    linked_jumps = set()
    rom_reference = None
    switch_reference = None
    switches = report.get("switch")
    initialized = report.get("rom_init") or {}
    linked_extents = defaultdict(set)
    shared_components = []
    rts_memset = {}
    provenance = None
    if link_info:
        tree = ElementTree.parse(link_info)
        verify_link_layout(tree, entry_point, allocated)
        provenance = link_archives(tree, required_archives, required_version)
        provenance.update(link_info_sha256=sha256(link_info), reference_elf_sha256=sha256(reference),
                          input_elf_sha256=report["input_sha256"], entry=entry_point)
        linked_extents, supported_zero_sized, shared_components = linked_function_components(tree, ranges, sized, zero_sized)
        rts_memset = linked_rts_memset(tree, ranges, sized, zero_sized)
        linked_jumps = {
            (int(node.findtext("trampoline_address"), 0), int(node.findtext("callee_addr"), 0))
            for node in tree.iterfind(".//far_call_trampoline")
        }
        rom_reference = score_rom_init(initialized, tree, layout)
        if switches is not None:
            expected_switches = {(int(node.findtext("run_address"), 0), int(node.findtext("size"), 0))
                                 for node in tree.iterfind(".//object_component")
                                 if node.findtext("name", "").startswith(".switch:")}
            actual_switches = switch_extents(switches["dispatches"])
            raw = b"".join(value.to_bytes(4, "little") for value in switches["words"])
            raw += bytes.fromhex(switches["trailing_bytes"])
            switch_reference = {
                "section_matches": switches["address"] == switch_address and raw == switch_bytes,
                "reference_tables": len(expected_switches),
                "matched_tables": len(expected_switches & actual_switches),
                "extra_tables": sorted(actual_switches - expected_switches),
                "missing_tables": sorted(expected_switches - actual_switches),
            }

    targets = {candidate["address"] for candidate in report["candidates"]}
    evidence = (*report.get("entry_evidence", ()), *(bodies or {}).get("traversed_tail_wrappers", ()))
    evidence_targets = {item["address"] for item in evidence if item["kind"] not in CODE_ADDRESS_EVIDENCE}
    address_targets = {item["address"] for item in evidence if item["kind"] in CODE_ADDRESS_EVIDENCE}
    init_targets = {item["address"] for item in initialized.get("address_references", ())}
    path_calls = defaultdict(set)
    if bodies is not None:
        path_entries = {body["entry"] for body in bodies["functions"] if "path_call_target" in body["sources"]}
        for body in bodies["functions"]:
            for call in body["path_calls"]:
                if call["target"] in path_entries and not call["local_target"]:
                    path_calls[call["target"]].add(call["address"])
    remaining_sized = sized.keys() - targets - evidence_targets - address_targets - init_targets
    recovered_jumps = {(item["sequence"][0]["address"], item["address"])
                       for item in evidence if item["kind"] == "register_jump"}
    matched_jumps = linked_jumps & recovered_jumps
    unclassified = targets - sized.keys() - supported_zero_sized.keys()
    confirmed_stubs = unclassified & {stub for stub, _ in matched_jumps}
    unresolved_sites = report.get("unresolved_register_calls", ())
    rom_dispatch = score_rom_dispatches(bodies, layout) if bodies is not None else None
    pointer_analysis = None
    tail_analysis = None
    branch_analysis = None
    stack_analysis = None
    combined_indirect = {}
    if bodies is not None:
        sites = register_call_sites(report, bodies["functions"])
        proved = [row for row in bodies.get("rom_dispatches", ()) if row["status"] == "proved"]
        closed = {item["site"] for row in proved for item in row["invocations"]}
        closed.update(address for row in proved for address in row["not_reached"])
        constants = {row["address"] for row in bodies.get("constant_calls", ())}
        closed.update(constants)
        new_sites = sites.keys() - {site["address"] for site in unresolved_sites}
        remaining = sites.keys() - closed
        combined_indirect = {"including_body_traversal": len(sites), "additional_from_body_traversal": len(new_sites),
                             "remaining_without_global_target": len(remaining), "resolved_from_register_constants": len(constants)}
        slots = bodies.get("pointer_slots", ())
        contexts = bodies.get("callback_contexts", ())
        registries = bodies.get("registry_callbacks", ())
        tables = bodies.get("callback_tables", ())
        scoped = {row["address"] for row in contexts if row["contexts"]}
        scoped.update(row["address"] for row in (*registries, *tables)
                      if any(registration["contexts"] for registration in row["registrations"]))
        scoped.update(address for row in slots if "target" in row.get("startup", {}) for address in row["call_sites"])
        code_stores = {address for row in slots if any("code_target" in write for write in row["writes"])
                       for address in row["call_sites"]}
        scoped.update(code_stores)
        startup_calls = {row["address"] for row in bodies.get("startup_calls", ()) if row["contexts"]}
        scoped.update(startup_calls)
        stack_calls = {row["address"] for row in bodies.get("stack_callback_calls", ()) if row["contexts"]}
        scoped.update(stack_calls)
        returned_calls = {row["address"] for row in bodies.get("returned_callback_calls", ()) if row["contexts"]}
        scoped.update(returned_calls)
        cursor_calls = {row["address"] for row in bodies.get("cursor_callback_calls", ()) if row["contexts"]}
        scoped.update(cursor_calls)
        guarded = {row["address"] for row in bodies.get("startup_guards", ())}
        branched_guards = {row["address"] for row in bodies.get("startup_guards", ()) if row.get("redirects")}
        replayed = {address for row in bodies.get("startup_paths", ()) for address in row["skipped_calls"]}
        guarded.update(replayed)
        indexed_guards = {row["address"] for row in bodies.get("indexed_null_guards", ())}
        indexed_tables = {row["address"] for row in bodies.get("indexed_null_guards", ()) if row.get("published_zero_tables")}
        initialized_handles = {row["address"] for row in bodies.get("indexed_null_guards", ()) if row.get("handle_bindings")}
        guarded.update(initialized_handles)
        initialized_lists = {address for row in bodies.get("list_null_guards", ()) if row.get("handle_bindings")
                             for address in row["skipped_calls"]}
        guarded.update(initialized_lists)
        global_lists = {address for row in bodies.get("global_list_guards", ()) if row.get("initializations")
                        for address in row["skipped_calls"]}
        guarded.update(global_lists)
        empty_queues = {address for row in bodies.get("queue_receive_guards", ()) for address in row["skipped_calls"]}
        initialized_queues = {address for row in bodies.get("queue_receive_guards", ()) if row.get("initializations")
                              for address in row["skipped_calls"]}
        guarded.update(initialized_queues)
        combined_indirect.update(with_scoped_target=len(remaining & scoped),
                                 with_startup_call_targets=len(remaining & startup_calls),
                                 with_stack_callback_targets=len(remaining & stack_calls),
                                 with_returned_callback_targets=len(remaining & returned_calls),
                                 with_cursor_callback_targets=len(remaining & cursor_calls),
                                 with_bounded_null_test=len(remaining & indexed_guards),
                                 with_published_zero_table=len(remaining & indexed_tables),
                                 uncovered_call_addresses=sorted(remaining - scoped),
                                 inactive_with_startup_values=len(remaining & guarded),
                                 startup_guards_with_redirects=len(remaining & branched_guards),
                                 startup_paths_skipped_calls=len(remaining & replayed),
                                 startup_guards_with_bound_handles=len(remaining & initialized_handles),
                                 startup_guards_with_empty_lists=len(remaining & initialized_lists),
                                 startup_guards_with_published_lists=len(remaining & global_lists),
                                 inactive_when_queue_empty=len(remaining & empty_queues),
                                 startup_guards_with_initialized_queues=len(remaining & initialized_queues),
                                 without_target_or_guard=sorted(remaining - scoped - guarded))
        tails = bodies.get("indirect_tails", ())
        branches = bodies.get("register_branches", ())
        stack_contexts = bodies.get("stack_contexts", ())
        stack_analysis = {kind: len({row["branch"]["address"] for row in stack_contexts if row["stack_kind"] == kind})
                          for kind in ("selected_stack", "entry_stack")}
        stack_builders = bodies.get("stack_builders", ())
        tasks = bodies.get("stack_task_entries", ())
        saved = bodies.get("saved_stack_frames", ())
        stack_analysis.update(builders=len(stack_builders),
                              initial_contexts=sum(len(row["callers"]) for row in stack_builders),
                              initial_transfer_sites=len({row[key] for row in stack_builders if row["callers"]
                                                          for key in ("selected_transfer", "glue_transfer")}),
                              task_entry_targets=sorted({row["target"] for row in tasks}),
                              saved_resume_targets=sorted({caller["continuation"] for row in saved for caller in row["callers"]}))
        branch_analysis = {"copied_link_returns": len({row["branch"]["address"] for row in branches
                                                        if row["kind"] == "copied_link_return"}),
                           "register_entry_jumps": len({row["branch"]["address"] for row in branches
                                                       if row["kind"] == "register_entry_jump"}),
                           "preserved_link_transfers": len({row["branch"]["address"] for row in branches
                                                            if row["kind"] == "preserved_link_transfer"}),
                           "startup_pointer_contexts": sum(len(row.get("startup_contexts", ())) for row in branches),
                           "zero_slot_guards": sum("zero_slot_guard" in row for row in branches),
                           "with_slot_clears": sum(bool(row.get("zero_slot_guard", {}).get("clears")) for row in branches),
                           "table_initializers": sum(len(row.get("table_initializers", ())) for row in branches),
                           "initialized_table_slots": sum(len(context["targets"]) for row in branches
                                                          for context in row.get("table_initializers", ())),
                           "interrupt_selector_routes": len(bodies.get("interrupt_dispatches", ())),
                           "interrupt_vectors_bound": len({vector["vector"] for route in bodies.get("interrupt_dispatches", ())
                                                           for vector in route["vectors"]}),
                           "with_leaf_preservation": len({row["branch"]["address"] for row in branches
                                                          if row.get("preserved_by_leaves")}),
                           "with_delayed_leaf_call": len({row["branch"]["address"] for row in branches
                                                          if any("link_site" in leaf
                                                                 for leaf in row.get("preserved_by_leaves", ()))}),
                           "with_multi_exit_leaf": len({row["branch"]["address"] for row in branches
                                                        if any(len(leaf.get("returns", ())) > 1
                                                               for leaf in row.get("preserved_by_leaves", ()))}),
                           "refined_indirect_sites": len({row["address"] for row in bodies.get("predicate_refinements", ())})}
        other_indirect = {edge["address"] for row in bodies["functions"]
                          for edge in row["transfers"] if edge["kind"] == "indirect"}
        call_edges = {edge["address"] for row in bodies["functions"]
                      for edge in row["transfers"] if edge["kind"] == "call"}
        tail_analysis = {"sites": len({row["branch"]["address"] for row in tails}),
                         "with_load": len({row["branch"]["address"] for row in tails if "target_load" in row}),
                         "with_registered_field_target": sum(any(not context["bypassed"]
                             for context in row.get("field_registrations", ())) for row in tails),
                         "with_bypassed_field_registration": sum(any(context["bypassed"]
                             for context in row.get("field_registrations", ())) for row in tails),
                         "with_zero_enable_guard": sum("zero_enable_guard" in row for row in tails),
                         "with_interrupt_binding": sum(bool(row.get("interrupt_bindings")) for row in tails),
                         "with_handle_publication": sum(any(context["handle_publications"]
                             for context in row.get("field_registrations", ())) for row in tails),
                         "with_driver_slot_return": sum(any("return_pointer" in publication
                             for context in row.get("field_registrations", ()) for publication in context["handle_publications"])
                             for row in tails),
                         "other_unclassified_sites": len(other_indirect),
                         "also_seen_as_call": len(other_indirect & call_edges)}
        fills = {}
        for row in tails:
            for context in row.get("field_registrations", ()):
                for publication in context["handle_publications"]:
                    fill = publication.get("initial_fill_call")
                    if fill and (library := rts_memset.get(fill["call"]["target"])):
                        branch, call = row["branch"]["address"], fill["call"]["address"]
                        fills[branch, call, fill["flag_address"]] = {"branch": branch, "call": call,
                            "object": fill["object"], "flag_address": fill["flag_address"], **library}
        tail_analysis["linked_zero_fills"] = [fills[key] for key in sorted(fills)]
        steps = [item.get("steps", [item]) for row in contexts for item in row["contexts"]]
        guarded_stores = bodies.get("guarded_parameter_stores", ())
        pointer_analysis = {"writable_slots": len(slots),
                            "guarded_parameter_stores": sum(len(row["stores"]) for row in guarded_stores),
                            "guarded_parameter_store_contexts": sum(len(row["contexts"]) for row in guarded_stores),
                            "call_sites": len({address for row in slots for address in row["call_sites"]}),
                            "path_load_sites": len({proof["address"] for row in slots for proof in row.get("path_loads", ())}),
                            "startup_code_target_sites": len({address for row in slots if "target" in row.get("startup", {})
                                                              for address in row["call_sites"]}),
                            "startup_null_sites": len({address for row in slots if row.get("startup", {}).get("word") == 0
                                                       for address in row["call_sites"]}),
                            "joined_load_sites": len({proof["address"] for row in slots for proof in row.get("path_loads", ())
                                                      if proof.get("alternate_loads")}),
                            "runtime_code_store_sites": len(code_stores),
                            "fixed_writes": len({write["address"] for row in slots for write in row["writes"]}),
                            "scoped_callback_sites": len({row["address"] for row in contexts}),
                            "scoped_callback_edges": len(steps),
                            "max_callback_chain": max(map(len, steps), default=0),
                            "guarded_callback_contexts": sum(any("selection" in step for step in chain) for chain in steps),
                            "registry_read_sites": len({row["address"] for row in registries}),
                            "registry_contracts": sum(len(row["registrations"]) for row in registries),
                            "registry_contexts": sum(len(registration["contexts"]) for row in registries
                                                     for registration in row["registrations"]),
                            "callback_table_sites": len({row["address"] for row in tables}),
                            "callback_table_contexts": sum(len(registration["contexts"]) for row in tables
                                                           for registration in row["registrations"])}
    data_page = report.get("data_page", {}).get("address")

    def records(addresses, names):
        return [{"address": f"{address:#010x}", "symbols": sorted(names.get(address, ()))}
                for address in sorted(addresses)]

    return {
        "candidate_targets": len(targets),
        **({"linker_provenance": provenance} if provenance is not None else {}),
        **({"function_bodies": score_bodies(bodies, body_reference, linked_extents),
            "zero_sized_bodies": score_bodies(bodies, {
                address: {name: address for name in names if (address, name) in linked_extents}
                for address, names in supported_zero_sized.items()
                if address not in body_reference and any((address, name) in linked_extents for name in names)
            }, linked_extents), "zero_sized_shared_components": score_shared_components(bodies, shared_components),
            "interior_address_references": bodies.get("interior_address_references", [])}
           if bodies is not None else {}),
        "indirect_calls": {
            "resolved_readonly_load": sum(bool(site.get("target_load"))
                                          for candidate in report["candidates"] for site in candidate["call_sites"]),
            "unresolved": len(unresolved_sites),
            **combined_indirect,
            "with_fixed_slot": sum("target_load" in site for site in unresolved_sites),
            "with_data_page_slot": sum(site.get("target_load", {}).get("base_source") == "startup_dp"
                                       for site in unresolved_sites),
            "with_dynamic_load": sum("target_origin" in site for site in unresolved_sites),
            "with_rom_initial_value": sum("initial_value" in site for site in unresolved_sites),
            "with_rom_initial_target": sum("initial_target" in site for site in unresolved_sites),
        },
        **({"rom_dispatch": rom_dispatch, "pointer_analysis": pointer_analysis, "indirect_tails": tail_analysis,
            "register_branches": branch_analysis, "stack_contexts": stack_analysis}
           if rom_dispatch is not None else {}),
        "data_page_reference": {"reference": static_base, "recovered": data_page, "matched": data_page == static_base}
        if static_base is not None else None,
        "sized_reference_entries": len(sized),
        "matched_sized": records(targets & sized.keys(), sized),
        "missed_sized": records(sized.keys() - targets, sized),
        "additional_sized_with_entry_evidence": records((evidence_targets - targets) & sized.keys(), sized),
        "missed_sized_after_entry_evidence": records(sized.keys() - targets - evidence_targets, sized),
        "additional_sized_with_address_reference": records(
            (address_targets - targets - evidence_targets) & sized.keys(), sized),
        "additional_sized_with_cinit_reference": records(
            (init_targets - targets - evidence_targets - address_targets) & sized.keys(), sized),
        "missed_sized_after_address_references": records(remaining_sized, sized),
        "additional_sized_with_path_calls": [
            {**row, "call_sites": sorted(path_calls[int(row["address"], 16)])}
            for row in records(remaining_sized & path_calls.keys(), sized)],
        "missed_sized_after_path_calls": records(remaining_sized - path_calls.keys(), sized),
        "rom_init_reference": rom_reference,
        "switch_reference": switch_reference,
        "register_jumps": {
            "recovered": len(recovered_jumps),
            "reference": len(linked_jumps) if link_info else None,
            "matched": len(matched_jumps) if link_info else None,
            "unmatched": sorted(recovered_jumps - linked_jumps) if link_info else None,
            "missed": sorted(linked_jumps - recovered_jumps) if link_info else None,
        },
        "matched_zero_sized_with_link_evidence": records(
            (targets - sized.keys()) & supported_zero_sized.keys(), supported_zero_sized),
        "unclassified_targets": records(unclassified, zero_sized),
        "confirmed_linker_stub_targets": records(confirmed_stubs, zero_sized),
        "remaining_unclassified_targets": records(unclassified - confirmed_stubs, zero_sized),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidates", type=Path)
    parser.add_argument("input_elf", type=Path)
    parser.add_argument("reference_elf", type=Path)
    parser.add_argument("--link-info", type=Path, help="TI linker XML from the reference build")
    parser.add_argument("--require-linker-version", metavar="VERSION", help="require this version in the linker banner")
    parser.add_argument("--require-link-archive", action="append", default=[], metavar="PATH",
                        help="require this archive path in the linker XML; may be repeated")
    parser.add_argument("--bodies", type=Path, help="reachable instruction ranges from tic6x-tool bodies")
    parser.add_argument("-o", "--output", type=Path, help="write matched, missed and unclassified addresses")
    args = parser.parse_args()
    try:
        report = json.loads(args.candidates.read_text(encoding="utf-8"))
        bodies = json.loads(args.bodies.read_text(encoding="utf-8")) if args.bodies else None
        result = score(report, args.input_elf, args.reference_elf, args.link_info, bodies,
                       args.require_link_archive, args.require_linker_version)
        if args.output:
            args.output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except (OSError, ValueError, ELFError, ElementTree.ParseError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")

    print(f"Call targets: {result['candidate_targets']}")
    if args.require_link_archive or args.require_linker_version is not None:
        print(f"Linker provenance: {result['linker_provenance']['banner']}; "
              f"{len(set(args.require_link_archive))} required archive paths matched")
    if bodies is not None:
        summary = result["function_bodies"]
        print(f"Function bodies: {summary['exact']}/{summary['reference_entries']} exact, "
              f"{summary['nop_only_gap']} with only NOP gaps, {summary['branch_skipped']} with explained code skips, "
              f"{summary['different']} different, "
              f"{summary['no_body']} without an entry traversal, {summary['conflicting_sizes']} ambiguous sizes")
        print(f"Body reference uses {summary['linker_extents']} linker extents, "
              f"{summary['symbol_size_disagreements']} differ from ELF symbol sizes")
        zero = result["zero_sized_bodies"]
        if zero["reference_entries"]:
            print(f"Zero-size symbols with linker extents: {zero['exact']}/{zero['reference_entries']} exact, "
                  f"{zero['nop_only_gap']} with only NOP gaps")
    indirect = result["indirect_calls"]
    print(f"Register calls via readonly slots: {indirect['resolved_readonly_load']}; "
          f"unresolved: {indirect['unresolved']}, including {indirect['with_fixed_slot']} fixed slots "
          f"({indirect['with_data_page_slot']} via DP), {indirect['with_dynamic_load']} dynamic loads")
    print(f"ROM initial values at {indirect['with_rom_initial_value']} call sites, "
          f"including {indirect['with_rom_initial_target']} code pointers")
    if bodies is not None:
        rom = result["rom_dispatch"]
        print(f"Register calls before ROM analysis: {indirect['including_body_traversal']} unique sites, "
              f"{indirect['additional_from_body_traversal']} added by body traversal")
        if rom["resolved_sites"] or rom["not_reached_sites"]:
            print(f"ROM dispatch: {rom['resolved_sites']} resolved, {rom['not_reached_sites']} not reached, "
                  f"{rom['matched_invocations']}/{rom['invocations']} invocations match linked records")
        print(f"Register calls without a global target: {indirect['remaining_without_global_target']}")
        if indirect["resolved_from_register_constants"]:
            print(f"Register calls resolved from constants: {indirect['resolved_from_register_constants']}")
        print(f"Scoped register-call targets: {indirect['with_scoped_target']} sites, "
              f"{len(indirect['uncovered_call_addresses'])} without a concrete scoped target")
        if indirect["with_startup_call_targets"]:
            print(f"Bounded startup pointer chains: {indirect['with_startup_call_targets']} call sites")
        if indirect["with_stack_callback_targets"]:
            print(f"Stack-saved callback arguments: {indirect['with_stack_callback_targets']} call sites")
        if indirect["with_returned_callback_targets"]:
            print(f"Callbacks loaded from returned pointers: {indirect['with_returned_callback_targets']} call sites")
        if indirect["with_cursor_callback_targets"]:
            print(f"Callbacks loaded from a table cursor: {indirect['with_cursor_callback_targets']} call sites")
        if indirect["with_bounded_null_test"]:
            print(f"Bounded indexed null tests: {indirect['with_bounded_null_test']} call sites, "
                  f"{indirect['with_published_zero_table']} with a zero table published at the same field offset")
        if indirect["inactive_with_startup_values"]:
            print(f"Calls inactive with startup values: {indirect['inactive_with_startup_values']}, "
                  f"{indirect['startup_guards_with_redirects']} from local redirect guards, "
                  f"{indirect['startup_paths_skipped_calls']} from closed paths, "
                  f"{indirect['startup_guards_with_bound_handles']} through bound callback handles, "
                  f"{indirect['startup_guards_with_empty_lists']} with initialized empty lists, "
                  f"{indirect['startup_guards_with_published_lists']} through published empty lists, "
                  f"{indirect['startup_guards_with_initialized_queues']} through initialized queues; "
                  f"{len(indirect['without_target_or_guard'])} sites without a target or startup guard proof")
        if indirect["inactive_when_queue_empty"]:
            print(f"Calls inactive on zero-wait empty queue paths: {indirect['inactive_when_queue_empty']}")
        pointer = result["pointer_analysis"]
        if pointer["guarded_parameter_stores"]:
            print(f"Guarded indexed stores: {pointer['guarded_parameter_stores']} stores, "
                  f"{pointer['guarded_parameter_store_contexts']} call contexts that bypass them")
        print(f"Pointer analysis: {pointer['writable_slots']} writable slots across {pointer['call_sites']} call sites, "
              f"{pointer['fixed_writes']} fixed writes, {pointer['scoped_callback_edges']} scoped contexts "
              f"at {pointer['scoped_callback_sites']} callback sites, "
              f"maximum chain {pointer['max_callback_chain']}")
        if pointer["path_load_sites"] or pointer["startup_code_target_sites"] or pointer["startup_null_sites"]:
            print(f"Writable slot origins: {pointer['path_load_sites']} additional sites from call paths, "
                  f"{pointer['startup_code_target_sites']} with a startup code pointer, "
                  f"{pointer['startup_null_sites']} with a startup null")
        if pointer["joined_load_sites"] or pointer["runtime_code_store_sites"]:
            print(f"Writable slot paths: {pointer['joined_load_sites']} joined load sites, "
                  f"{pointer['runtime_code_store_sites']} with a known runtime code store")
        if pointer["registry_read_sites"]:
            print(f"Indexed registries: {pointer['registry_read_sites']} read sites, "
                  f"{pointer['registry_contracts']} field publication contracts, "
                  f"{pointer['registry_contexts']} concrete registration contexts")
        if pointer["callback_table_sites"]:
            print(f"Callback slots: {pointer['callback_table_sites']} dispatch sites, "
                  f"{pointer['callback_table_contexts']} concrete registration contexts")
        tails = result["indirect_tails"]
        stack = result["stack_contexts"]
        if any(stack.values()):
            print(f"Stack context transfers: {stack['selected_stack']} through a selected SP, "
                  f"{stack['entry_stack']} through the entry SP; {stack['builders']} initial frame builders, "
                  f"{stack['initial_contexts']} direct caller contexts")
            if stack["initial_transfer_sites"] or stack["saved_resume_targets"]:
                print(f"Task stack evidence: {stack['initial_transfer_sites']} transfers with initial frames, "
                      f"{len(stack['task_entry_targets'])} task entry targets, "
                      f"{len(stack['saved_resume_targets'])} saved resume targets")
        branches = result["register_branches"]
        if branches["copied_link_returns"] or branches["register_entry_jumps"] or branches["preserved_link_transfers"]:
            print(f"Register branches: {branches['copied_link_returns']} copied-link returns, "
                  f"{branches['register_entry_jumps']} jumps to known entries, "
                  f"{branches['with_leaf_preservation']} with leaf preservation evidence, "
                  f"{branches['preserved_link_transfers']} preserved-link transfers, "
                  f"{branches['startup_pointer_contexts']} startup pointer contexts")
            if branches["zero_slot_guards"]:
                print(f"Forwarding slots: {branches['zero_slot_guards']} zero-slot guards, "
                      f"{branches['with_slot_clears']} with explicit clears")
            if branches["table_initializers"]:
                print(f"Forwarding tables: {branches['table_initializers']} initializer contexts, "
                      f"{branches['initialized_table_slots']} slots with entry targets")
            if branches["interrupt_selector_routes"]:
                print(f"Interrupt dispatch: {branches['interrupt_vectors_bound']} vectors bound through "
                      f"{branches['interrupt_selector_routes']} selector routes")
        if tails["sites"]:
            print(f"Indirect tails: {tails['sites']} stack-restoring sites, {tails['with_load']} with a target load; "
                  f"{tails['other_unclassified_sites']} other unclassified indirect transfer sites, "
                  f"{tails['also_seen_as_call']} also seen as calls")
            print(f"Tail callback contexts: {tails['with_registered_field_target']} registered field targets, "
                  f"{tails['with_bypassed_field_registration']} bypassed field registrations, "
                  f"{tails['with_zero_enable_guard']} zero-enable guards, "
                  f"{tails['with_interrupt_binding']} interrupt arguments, {tails['with_handle_publication']} handle publications")
            if tails["with_driver_slot_return"] or tails["linked_zero_fills"]:
                print(f"Tail callback handles: {tails['with_driver_slot_return']} return from the interrupt argument slot, "
                      f"{len(tails['linked_zero_fills'])} enable fields within linked RTS zero fills")
        if branches["refined_indirect_sites"]:
            print(f"Predicate refinement removed {branches['refined_indirect_sites']} alternate indirect sites")
    if result["data_page_reference"]:
        print(f"Startup data page matches linker symbol: {result['data_page_reference']['matched']}")
    print(f"Sized-symbol matches: {len(result['matched_sized'])}/{result['sized_reference_entries']}")
    print(f"Additional sized matches from entry evidence: {len(result['additional_sized_with_entry_evidence'])}")
    print(f"Sized entries still missing after call and entry evidence: "
          f"{len(result['missed_sized_after_entry_evidence'])}")
    print(f"Additional sized entries with address-reference evidence: "
          f"{len(result['additional_sized_with_address_reference'])}")
    print(f"Additional sized entries with ROM-initialized pointer evidence: "
          f"{len(result['additional_sized_with_cinit_reference'])}")
    if bodies is not None:
        print(f"Additional sized entries from body-traversed calls: {len(result['additional_sized_with_path_calls'])}")
    print(f"Sized entries with no evidence: {len(result['missed_sized_after_path_calls'])}")
    jumps = result["register_jumps"]
    if jumps["reference"] is not None:
        print(f"Linker trampoline pairs: {jumps['matched']}/{jumps['reference']} matched, "
              f"{len(jumps['unmatched'])} unmatched")
    rom = result["rom_init_reference"]
    if rom:
        print(f"ROM init: {rom['matched_records']}/{rom['reference_records']} records, "
              f"{rom['matched_handlers']}/{rom['reference_handlers']} handlers, bounds match={rom['bounds_match']}")
    switch = result["switch_reference"]
    if switch:
        print(f"Switch section matches={switch['section_matches']}; "
              f"dispatch extents: {switch['matched_tables']}/{switch['reference_tables']} match linker XML")
    print(f"Additional zero-size matches supported by linker XML: "
          f"{len(result['matched_zero_sized_with_link_evidence'])}")
    shared = result.get("zero_sized_shared_components")
    if shared and shared["reference_entries"]:
        print(f"Zero-size symbols in shared components: {shared['within_component']} recovered within the component, "
              f"{shared['inside_recovered_body']} inside a recovered body, {shared['outside_component']} outside the component, "
              f"{shared['no_body']} without a recovered body")
    print(f"Unclassified targets: {len(result['unclassified_targets'])}")
    if args.link_info:
        print(f"Of those, {len(result['confirmed_linker_stub_targets'])} are linker stubs; "
              f"{len(result['remaining_unclassified_targets'])} remain unclassified")


if __name__ == "__main__":
    main()
