#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Validate C66x call candidates with IDALib on a temporary copy of the ELF."""

import argparse
import json
import os
import shutil
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

from elftools.elf.elffile import ELFFile

from tic6x_tool.analysis.candidates import FLOW, Instruction, WORD_MASK, interrupt_vector_stub, sha256, writable_ranges
from tic6x_tool.analysis.callback_tables import argument_field, dispatch_extent, registration_selector, slot_expression
from tic6x_tool.analysis.callback_handles import object_slot
from tic6x_tool.analysis.cursor_callbacks import cursor_group, registration_shape
from tic6x_tool.analysis.guarded_stores import indexed_object_store, predicate_field, predicate_word
from tic6x_tool.analysis.bodies import CONTROL_LEAF_OPS, CONTROL_REGISTERS, merge_ranges
from tic6x_tool.analysis.indexed_guards import zero_table
from tic6x_tool.analysis.interrupt_dispatch import bind_vectors
from tic6x_tool.analysis.list_guards import config_address, config_object, data_page_list_shape, empty_list_operand, head_shape
from tic6x_tool.analysis.pointer_origins import SAVED, STORE_WIDTHS, register_call_sites
from tic6x_tool.analysis.queue_guards import queue_slot
from tic6x_tool.analysis.queue_initializers import bound_offset, bound_word
from tic6x_tool.analysis.register_branches import ADDRESS_ENTRY_SOURCES, entry_links
from tic6x_tool.analysis.scoped_slots import fixed_slot
from tic6x_tool.analysis.registry_callbacks import (ADDRESS_SCALES, CIRCULAR_BASES, LOAD_WIDTHS, VALUE_OPERATIONS,
                                field_offset, fixed_table, number, operation_word)
from tic6x_tool.analysis.software_loops import MASKS, STARTS, counted_iterations, stage_field
from tic6x_tool.analysis.rom_dispatch import MEMORY
from tic6x_tool.analysis.table_initializers import replay_initializer, table_targets
from tic6x_tool.analysis.rom_init import read_layout
from tic6x_tool.analysis.startup_pointers import (bounded_parameter, branch_guard_bounds, first_pointer_load, startup_memory,
                              startup_targets, startup_word)
from tic6x_tool.analysis.task_contexts import frame_roles, stack_kind
from tic6x_tool.disasm.checks import compact_s2ext, equivalent_alias, native_operands, packet_continues, wide_extract, wide_extract_fields
from tic6x_tool.disasm.operands import predicate_text


def configure_idalib(ida_dir):
    ida_dir = ida_dir.resolve()
    os.environ["IDADIR"] = str(ida_dir)
    sys.path.insert(0, str(ida_dir / "idalib/python"))


@contextmanager
def temporary_database(elf_path):
    import idapro

    with tempfile.TemporaryDirectory(prefix="c6x-idalib-") as directory:
        copied_elf = Path(directory) / elf_path.name
        shutil.copyfile(elf_path, copied_elf)
        if idapro.open_database(str(copied_elf), False) != 0:
            raise RuntimeError(f"IDA could not open {elf_path}")
        try:
            yield
        finally:
            idapro.close_database(save=False)


def check_sites(report, elf_path, bodies=None):
    with temporary_database(elf_path):
        import ida_bytes
        import ida_ida
        import ida_idp
        import ida_nalt
        import ida_ua

        actual_hash = (ida_nalt.retrieve_input_file_sha256() or b"").hex()
        if actual_hash != report["input_sha256"]:
            raise ValueError("IDA input SHA-256 differs from the candidate report")
        if bodies is not None and actual_hash != bodies["input_sha256"]:
            raise ValueError("IDA input SHA-256 differs from the function-body report")

        insn = ida_ua.insn_t()

        def decode(site, mnemonic):
            return (ida_ua.decode_insn(insn, site["address"]) == site["size"]
                    and insn.get_canon_mnem().upper() == mnemonic)

        def is_register(operand, register):
            return operand.type == ida_ua.o_reg and ida_idp.get_reg_name(operand.reg, 4).upper() == register

        def verify_wide_predicate(site, predicate):
            if site["size"] != 4:
                return True
            word = ida_bytes.get_dword(site["address"])
            return predicate_text(word >> 28) == (f"[{predicate}]" if predicate else "")

        def decodes_call(site, mnemonic, target, register=None):
            return (decode(site, mnemonic) and insn.ops[0].type == ida_ua.o_near
                    and insn.ops[0].addr == target
                    and (register is None or is_register(insn.ops[1], register)))

        def verify_loop_marker(site):
            mnemonic = site["mnemonic"]
            if not decode(site, mnemonic):
                return False
            operand = insn.ops[0]
            if mnemonic in STARTS:
                if operand.type != ida_ua.o_imm or operand.value != site["ii"]:
                    return False
                raw = ida_bytes.get_bytes(site["address"], site["size"])
                if not raw:
                    return False
                word = int.from_bytes(raw, "little")
                if site["size"] == 2:
                    predicate = ("B0" if word & 1 else "A0") if word & 0x8000 else ""
                else:
                    register = ("", "B0", "B1", "B2", "A1", "A2", "A0", None)[word >> 29]
                    if register is None:
                        return False
                    predicate = ("!" if word & (1 << 28) else "") + register
                return predicate == site["predicate"]
            if mnemonic in MASKS:
                return ((operand.type == ida_ua.o_imm and operand.value == site["mask"])
                        or (operand.type == ida_ua.o_idpspec1 and operand.reg == site["mask"]))
            if mnemonic == "SPKERNEL":
                return operand.type == ida_ua.o_idpspec2 and operand.value == site["field"]
            return mnemonic == "SPKERNELR" and operand.type == ida_ua.o_void

        def verify_loop_timing(site):
            if not decode(site, site["mnemonic"]):
                return False
            if site["kind"] == "protected_load":
                header = ida_bytes.get_dword((site["address"] & ~31) + 28)
                return header >> 28 == 0xe and bool(header & (1 << 20)) and site["extra_cycles"] == 4
            operand = insn.ops[0]
            return (site["mnemonic"] == "NOP" and operand.type == ida_ua.o_imm
                    and operand.value == site["extra_cycles"] + 1)

        def verify_switch_extract(path):
            seed = path["seed"]
            if not decode(seed, seed["mnemonic"]):
                return False
            if (is_register(insn.ops[0], path["input_register"])
                    and all(insn.ops[i].type == ida_ua.o_imm and insn.ops[i].value == path["shift"] for i in (1, 2))
                    and is_register(insn.ops[3], path["output_register"])):
                return True
            address = seed["address"]
            raw = ida_bytes.get_bytes(address, seed["size"])
            if not raw:
                return False
            word = int.from_bytes(raw, "little")
            if seed["size"] == 2:
                header = ida_bytes.get_bytes((address & ~31) + 28, 4)
                extracted = compact_s2ext(word, int.from_bytes(header, "little"), address) if header else None
            else:
                extracted = wide_extract(word)
            return extracted == (seed["mnemonic"], path["input_register"], path["shift"], path["output_register"])

        def verify_address_pair(evidence, executable=True):
            low, high = evidence["sequence"][:2]
            target = evidence["address"]
            register = evidence["register"]
            for site, mnemonic, mask in ((low, "MVK", 0xffff), (high, "MVKH", 0xffff0000)):
                if (not decode(site, mnemonic) or insn.ops[0].type != ida_ua.o_imm
                        or (insn.ops[0].value & mask) != (target & mask)
                        or not is_register(insn.ops[1], register)):
                    return site["address"]
            if executable and not ida_ua.decode_insn(insn, target):
                return target
            return None

        def verify_scheduled_reference(evidence):
            mismatch = verify_address_pair(evidence)
            if mismatch is not None:
                return mismatch
            control = evidence["via"]
            if "target" in control:
                if not decodes_call(control, control["mnemonic"], control["target"], control.get("link")):
                    return control["address"]
            elif not decode(control, control["mnemonic"]) or not is_register(insn.ops[0], control["register"]):
                return control["address"]
            for step in control.get("leaf_sites", ()):
                if not decode(step, step["mnemonic"]):
                    return step["address"]
            ret = control.get("leaf_return")
            if ret and (not decode(ret, ret["mnemonic"]) or not is_register(insn.ops[0], "B3")):
                return ret["address"]
            register = evidence["register"]
            for copy in evidence["copies"]:
                if (copy["source"] != register or not decode(copy, "MV")
                        or not is_register(insn.ops[0], register)
                        or not is_register(insn.ops[1], copy["destination"])):
                    return copy["address"]
                register = copy["destination"]
            store = evidence["store"]
            if register != store["value_register"] or not decode(store, store["mnemonic"]):
                return store["address"]
            source = insn.ops[0]
            if store["mnemonic"] == "STW":
                return None if store["source"] == register and is_register(source, register) else store["address"]
            if source.type == ida_ua.o_idpspec0:
                pair = ":".join(ida_idp.get_reg_name(reg, 4).upper() for reg in (source.reg + 1, source.reg))
                if pair == store["source"] and register in pair.split(":"):
                    return None
            return store["address"]

        def verify_load_operand(load, fallback_register):
            if not decode(load, "LDW") or not is_register(insn.ops[1], load.get("value_register", fallback_register)):
                return False
            source = insn.ops[0]
            if ida_idp.get_reg_name(source.reg, 4).upper() != load["base_register"]:
                return False
            if "index_register" in load:
                return (source.type == ida_ua.o_phrase
                        and ida_idp.get_reg_name(source.specflag1, 4).upper() == load["index_register"])
            return source.type == ida_ua.o_displ and source.addr == load["displacement"]

        def verify_target_copies(site, load=None):
            register = load.get("value_register", site["target_register"]) if load else None
            for copy in site.get("target_copies", ()):
                if ((register and copy["source"] != register) or not decode(copy, "MV")
                        or not is_register(insn.ops[0], copy["source"])
                        or not is_register(insn.ops[1], copy["destination"])):
                    return False
                register = copy["destination"]
            return register is None or register == site["target_register"]

        def verify_pointer_load(site):
            load = site["target_load"]
            base = load["slot"] - load["displacement"]
            if verify_address_pair({"sequence": load["base_definition"], "register": load["base_register"],
                                    "address": base}, executable=False) is not None:
                return False
            return verify_load_operand(load, site["target_register"]) and verify_target_copies(site, load)

        def verify_constant(value, destination):
            register = value["register"]
            sequence = value["definition"]
            if len(sequence) == 2:
                if verify_address_pair({"sequence": sequence, "address": value["value"], "register": register},
                                       executable=False) is not None:
                    return False
            elif (len(sequence) != 1 or not decode(sequence[0], "MVK")
                  or insn.ops[0].type != ida_ua.o_imm or insn.ops[0].value & 0xffffffff != value["value"]
                  or not is_register(insn.ops[1], register)):
                return False
            return verify_copy_chain(register, destination, value.get("copies", ()))

        def verify_copy_chain(register, destination, copies):
            for copy in copies:
                if (copy["source"] != register or not decode(copy, "MV")
                        or not is_register(insn.ops[0], register)
                        or not is_register(insn.ops[1], copy["destination"])):
                    return False
                register = copy["destination"]
            return register == destination

        def verify_registry_memory(memory, operation, register, load, eabi_linear=False):
            base = memory["base_register"]
            index = memory.get("index_register")
            widths = LOAD_WIDTHS if load else STORE_WIDTHS
            if (memory["width"] != widths.get(operation["mnemonic"])
                    or not verify_registry_value(memory["base"], base, eabi_linear)
                    or (memory.get("index") and not verify_registry_value(memory["index"], index, eabi_linear))
                    or not decode(operation, operation["mnemonic"])):
                return False
            source, value = (insn.ops[0], insn.ops[1]) if load else (insn.ops[1], insn.ops[0])
            if not is_register(value, register) or ida_idp.get_reg_name(source.reg, 4).upper() != base:
                return False
            if index:
                return (source.type == ida_ua.o_phrase
                        and ida_idp.get_reg_name(source.specflag1, 4).upper() == index)
            return source.type == ida_ua.o_displ and source.addr == memory["displacement"]

        def verify_registry_value(value, destination, eabi_linear=False):
            kind = value["kind"]
            if kind not in {"argument", "constant", "computed", "load", "entry_link", "entry_stack"}:
                return False
            copies = value.get("copies", ())
            if "alternatives" in value:
                register = value["register"]
                options = value["alternatives"]
                if (kind not in {"constant", "entry_link"} or len(options) < 2 or not all(
                        option["kind"] == kind and number(option) == number(value)
                        and verify_registry_value(option, register, eabi_linear) for option in options)):
                    return False
            elif "operation" in value:
                register, operation = value["register"], value["operation"]
                sources = operation["values"]
                mnemonic = operation["mnemonic"]
                if (mnemonic not in VALUE_OPERATIONS
                        or len(sources) != len(operation["inputs"]) or len(sources) != (3 if mnemonic == "EXTU" else 2)):
                    return False
                operands, words = [], []
                for i, (source, operand) in enumerate(zip(sources, operation["inputs"])):
                    if isinstance(source, int):
                        if int(operand, 0) != source:
                            return False
                        operands.append(source)
                        words.append(source)
                        continue
                    if source["kind"] == "input":
                        if mnemonic != "SHRU" or i != 0 or source["register"] != operand:
                            return False
                    elif not verify_registry_value(source, operand, eabi_linear):
                        return False
                    operands.append(operand)
                    words.append(number(source))
                if mnemonic in {"SHL", "SHRU", "EXTU"} and any(not isinstance(shift, int) or not 0 <= shift < 32
                                                              for shift in operands[1:]):
                    return False
                if (mnemonic in ADDRESS_SCALES and operands[0] in CIRCULAR_BASES
                        and not (eabi_linear and operation.get("eabi_linear"))):
                    return False
                expected = None if None in words else operation_word(mnemonic, words, operation.get("result_shift", 0))
                if (expected is None and kind != "computed" or expected is not None and number(value) != expected
                        or not verify_registry_operation(operation, operands, register)):
                    return False
            elif kind == "constant":
                definition = value["definition"]
                register = definition["register"]
                if value["value"] != definition["value"] or not verify_constant(definition, register):
                    return False
            else:
                register = value["register"]
            if kind == "load" and not verify_registry_memory(value, value["site"], register, True, eabi_linear):
                return False
            return verify_copy_chain(register, destination, copies)

        def verify_registry_operation(operation, operands, register):
            mnemonic = operation["mnemonic"]
            if not decode(operation, mnemonic):
                return False
            if mnemonic == "MPYLI":
                result = insn.ops[2]
                if result.type != ida_ua.o_idpspec0 or not all(
                        isinstance(operand, str) and is_register(insn.ops[i], operand) for i, operand in enumerate(operands)):
                    return False
                pair = [ida_idp.get_reg_name(result.reg + 1, 4).upper(), ida_idp.get_reg_name(result.reg, 4).upper()]
                return (operation.get("pair") == pair and register in pair
                        and operation.get("result_shift") == (32 if register == pair[0] else 0))

            def matches(args):
                return all((insn.ops[i].type == ida_ua.o_imm and insn.ops[i].value & WORD_MASK == operand & WORD_MASK)
                           if isinstance(operand, int) else is_register(insn.ops[i], operand)
                           for i, operand in enumerate((*args, register)))

            if matches(operands) or (mnemonic in {"ADD", "AND", "OR", "XOR", "CMPEQ"} and matches(operands[::-1])):
                return True
            if mnemonic == "EXTU" and operation["size"] == 4:
                word = ida_bytes.get_dword(operation["address"])
                return wide_extract_fields(word) == (mnemonic, *operands, register)
            return False

        def verify_callback_table_registration(row, registration):
            value = registration["value"]
            source = registration["source_register"]
            shape = registration_selector(registration["memory"], row["base"], row["stride"])
            if (shape is None or shape.get("selector_register") != registration.get("selector_register")
                    or value["kind"] != "argument" or not verify_registry_value(value, source)
                    or not verify_registry_memory(registration["memory"], registration["store"], source, False)):
                return False
            return verify_wide_predicate(registration["store"], registration["predicate"])

        def verify_indirect_tail(row):
            branch, save, restore = row["branch"], row["save"], row["restore"]
            if (not decode(branch, branch["mnemonic"]) or not is_register(insn.ops[0], row["target_register"])
                    or not verify_wide_predicate(branch, branch["predicate"]) or not decode(save, "STW")
                    or not is_register(insn.ops[0], "B3") or not verify_wide_predicate(save, "")):
                return False
            push = insn.ops[1]
            if (push.type != ida_ua.o_displ or ida_idp.get_reg_name(push.reg, 4).upper() != "B15"
                    or push.specflag2 != 10 or push.addr != row["frame_bytes"]
                    or not verify_stack_pop(restore, row["frame_bytes"]) or not 5 <= restore["cycles_to_target"] <= 6):
                return False
            load = row.get("target_load")
            return (not load or (verify_registry_value(load, row["target_register"])
                                 and argument_field(load) == row.get("target_field")))

        def verify_stack_pop(restore, displacement):
            if (not decode(restore, "LDW") or not is_register(insn.ops[1], "B3")
                    or not verify_wide_predicate(restore, restore["predicate"])):
                return False
            pop = insn.ops[0]
            return (pop.type == ida_ua.o_displ and ida_idp.get_reg_name(pop.reg, 4).upper() == "B15"
                    and pop.specflag2 == 9 and pop.addr == displacement)

        def verify_stack_context(row):
            branch, target, register = row["branch"], row["target_load"], row["target_register"]
            stack = target["base"]
            return (branch["mnemonic"] in {"B", "BNOP"} and decode(branch, branch["mnemonic"])
                    and is_register(insn.ops[0], register) and verify_wide_predicate(branch, branch["predicate"])
                    and target["kind"] == "load" and target["width"] == 4 and target["base_register"] == "B15"
                    and stack_kind(stack) == row["stack_kind"] and field_offset(target) == row["target_offset"]
                    and 0 < row["target_offset"] < row["stack_advance"] and row["stack_advance"] % 8 == 0
                    and verify_registry_value(target, register) and verify_stack_pop(row["link_restore"], row["stack_advance"])
                    and all(arg in {"A4", "B4"} and value["kind"] == "load" and value["width"] == 4 and value["base"] == stack
                            and verify_registry_value(value, arg) for arg, value in row["arguments"].items()))

        def verify_stack_builder(row, transfers):
            selected = transfers.get(row["selected_transfer"])
            glue = transfers.get(row["glue_transfer"])
            fields = row["fields"]
            if (not selected or not glue or selected["stack_kind"] != "selected_stack"
                    or glue["stack_kind"] != "entry_stack" or set(glue["arguments"]) != {"A4", "B4"}
                    or any(field_offset(value) is None for value in glue["arguments"].values())
                    or frame_roles(selected, glue) != {name: field["offset"] for name, field in fields.items()}
                    or fields["resume_link"].get("value") != glue["entry"]
                    or row["frame_bytes"] % 8 or row["frame_bytes"] < max(field["offset"] for field in fields.values())
                    or not any(step["address"] == row["entry"] for step in row["instructions"])
                    or not all(decode(step, step["mnemonic"]) for step in row["instructions"])):
                return False
            for context in row["callers"]:
                bindings = context["bindings"]
                if (not decodes_call(context["call"], "CALLP", row["entry"], "B3")
                        or not all(number(value) is not None and verify_registry_value(value, register)
                                   for register, value in bindings.items())):
                    return False
                targets = {name: fields[name].get("value", number(bindings.get(fields[name].get("parameter"))))
                           for name in ("resume_pc", "resume_link", "task_pc", "task_link")}
                if targets != context["targets"] or not all(target is not None and ida_ua.decode_insn(insn, target)
                                                            for target in targets.values()):
                    return False
            return True

        def verify_context_call(call, owner, callee, functions):
            return (any(edge["address"] == call["address"] and edge["kind"] == "call" and edge["target"] == callee
                        for edge in functions.get(owner, {}).get("transfers", ()))
                    and decodes_call(call, "CALLP", callee, "B3"))

        def packet_successor(step):
            address, size = step["address"], step["size"]
            header = ida_bytes.get_dword((address & ~31) + 28) if size == 2 else 0
            parallel = packet_continues(ida_bytes.get_byte(address), size, header, address)
            if parallel is None:
                return None, None
            end = address + size
            if end % 32 == 28 and ida_bytes.get_dword(end) >> 28 == 0xe:
                end += 4
            return end, parallel

        def next_packet(step):
            pc, parallel = packet_successor(step)
            while parallel:
                size = ida_ua.decode_insn(insn, pc)
                if size not in {2, 4}:
                    return None
                pc, parallel = packet_successor({"address": pc, "size": size})
            return pc

        def verify_task_entry(row, builders, forwards, functions):
            builder = builders.get(row["builder"])
            forward = forwards.get(row["forward"])
            if not builder or not forward or forward["kind"] != "preserved_link_transfer":
                return False
            register = row["register"]
            frame = next((item["targets"] for item in builder["callers"]
                          if item["call"]["address"] == row["builder_call"]), None)
            field = builder["fields"].get(register)
            if (not frame or not field or field["offset"] != row["frame_offset"] or forward["entry"] != frame["task_pc"]
                    or forward["value"]["kind"] != "argument" or forward["value"]["register"] != register):
                return False
            enter = row["enter_return"]
            sites = enter["instructions"]
            addresses = {step["address"] for step in sites}
            if (enter["entry"] != frame["resume_pc"] or enter["entry"] not in addresses
                    or any(step["mnemonic"] in STORE_WIDTHS for step in sites)
                    or not verify_registers_unchanged(sites, {"B15"}) or not enter["returns"]
                    or not all(verify_leaf_return(ret, addresses) for ret in enter["returns"])):
                return False
            steps = row["steps"]
            if not steps:
                return field.get("value") == row["target"] and bool(ida_ua.decode_insn(insn, row["target"]))
            if steps[0]["call"]["address"] != row["builder_call"]:
                return False
            entry, parameter, pending = builder["entry"], field.get("parameter"), None
            for index, step in enumerate(steps):
                owner = step["caller_entry"]
                last = index == len(steps) - 1
                if step["entry"] != entry or not verify_context_call(step["call"], owner, entry, functions):
                    return False
                if pending:
                    params, word = step.get("params"), step.get("stack_field")
                    return (last and params and word and params["register"] == pending["parameter"]
                            and verify_stack_argument(params) and word["offset"] == params["offset"] + pending["offset"]
                            and word["width"] == 4 and word["word"] == row["target"] and verify_stack_field(word)
                            and bool(ida_ua.decode_insn(insn, row["target"])))
                value = step.get("value")
                if not value or step["register"] != parameter or not verify_registry_value(value, parameter, eabi_linear=True):
                    return False
                if number(value) is not None:
                    return last and number(value) == row["target"] and bool(ida_ua.decode_insn(insn, row["target"]))
                if value["kind"] == "argument":
                    parameter = value["register"]
                elif value["kind"] == "load" and value["width"] == 4 and (pending := argument_field(value)):
                    if pending != step.get("field"):
                        return False
                else:
                    return False
                entry = owner
            return False

        def verify_saved_frame(row, contexts, functions):
            context = contexts.get(row["transfer"])
            if not context or context["entry"] != row["entry"] or context["stack_kind"] != "selected_stack":
                return False
            length, save = row["link_offset"], row["save_link"]
            if (length != context["stack_advance"] or not decode(save, "STW") or not verify_predicate(save, "")
                    or not is_register(insn.ops[0], "B3") or insn.ops[1].type != ida_ua.o_displ
                    or ida_idp.get_reg_name(insn.ops[1].reg, 4).upper() != "B15"
                    or insn.ops[1].specflag2 != 10 or insn.ops[1].addr != length):
                return False
            selected = argument_field(context["target_load"]["base"])
            publish = row["publish"]
            if (not selected or argument_field(publish["memory"]) != publish["field"]
                    or publish["field"]["offset"] != selected["offset"] or publish["field"]["parameter"] == selected["parameter"]
                    or not verify_registry_memory(publish["memory"], publish["store"], "B15", False)
                    or not verify_predicate(publish["store"], "")):
                return False

            def stack_write(write):
                store, width, base = write["store"], write["width"], write["base"]
                if (STORE_WIDTHS.get(store["mnemonic"]) != width or not 0 < write["offset"] < write["offset"] + width <= length
                        or not verify_copy_chain("B15", base, write["copies"]) or not decode(store, store["mnemonic"])
                        or not verify_predicate(store, store["predicate"])):
                    return False
                source, dest = insn.ops[0], insn.ops[1]
                if width == 8 and source.type == ida_ua.o_idpspec0:
                    pair = [ida_idp.get_reg_name(source.reg + 1, 4).upper(), ida_idp.get_reg_name(source.reg, 4).upper()]
                    source_ok = pair == write["source"].split(":")
                else:
                    source_ok = is_register(source, write["source"])
                return (source_ok and dest.type == ida_ua.o_displ and dest.specflag2 not in {8, 9, 10, 11}
                        and ida_idp.get_reg_name(dest.reg, 4).upper() == base and dest.addr == write["offset"])

            resume = row["resume"]
            offset = context["target_offset"]
            if (resume["source"] != "B3" or resume["width"] != 4 or resume["offset"] != offset
                    or resume["store"]["predicate"] or resume["value"]["kind"] != "entry_link"
                    or not verify_registry_value(resume["value"], "B3") or not stack_write(resume)
                    or any((write["offset"] < offset + 4 and offset < write["offset"] + write["width"])
                           or not stack_write(write) for write in row["stores"])):
                return False
            for caller in row["callers"]:
                packet = caller["packet"]
                if not packet or caller["call"] not in packet or not verify_context_call(caller["call"], caller["entry"], row["entry"], functions):
                    return False
                for index, step in enumerate(packet):
                    if not decode(step, step["mnemonic"]):
                        return False
                    following = index + 1 < len(packet)
                    expected = packet[index + 1]["address"] if following else caller["continuation"]
                    if packet_successor(step) != (expected, following):
                        return False
                if not ida_ua.decode_insn(insn, caller["continuation"]):
                    return False
            return bool(row["callers"])

        def verify_preserved_leaf(leaf):
            call = leaf["call"]
            sites = leaf["leaf_sites"]
            stub = leaf.get("via_jump")
            destination = stub["address"] if stub else leaf["target"]
            if not any(site["address"] == destination for site in sites) or leaf["register"] == "B3":
                return False
            if stub and (stub["sequence"][0]["address"] != leaf["target"]
                         or stub["register"] in {"B3", leaf["register"]} or verify_jump(stub) is not None):
                return False
            mnemonic = call["mnemonic"]
            if mnemonic == "CALLP":
                if not decodes_call(call, mnemonic, leaf["target"], "B3"):
                    return False
            elif (mnemonic not in {"B", "BNOP"} or not decodes_call(call, mnemonic, leaf["target"])
                  or not verify_evidence_link(call, leaf)):
                return False
            if "returns" in leaf:
                addresses = {site["address"] for site in sites}
                if not leaf["returns"] or not all(verify_leaf_return(row, addresses) for row in leaf["returns"]):
                    return False
            else:
                ret = leaf["return"]
                if ret not in sites or not decode(ret, ret["mnemonic"]) or not is_register(insn.ops[0], "B3"):
                    return False
            nested = leaf.get("nested_calls", ())
            if any(child["register"] != leaf["register"] or child["call"] not in sites
                   or not verify_preserved_leaf(child) for child in nested):
                return False
            if {step["address"] for step in sites if step["mnemonic"] == "CALLP"} - {
                    child["call"]["address"] for child in nested}:
                return False
            return verify_registers_unchanged(sites, {leaf["register"]})

        def verify_registers_unchanged(sites, registers):
            changed = [getattr(ida_idp, f"CF_CHG{i}") for i in range(1, 7)]
            for step in sites:
                if ida_ua.decode_insn(insn, step["address"]) != step["size"]:
                    return False
                actual = insn.get_canon_mnem().upper()
                if actual != step["mnemonic"] and not ("listing_operands" in step and equivalent_alias(
                        step["mnemonic"], step["listing_operands"], actual,
                        native_operands(insn, ida_ua, ida_idp.get_reg_name))):
                    return False
                for i, operand in enumerate(insn.ops):
                    if operand.type in {ida_ua.o_displ, ida_ua.o_phrase} and operand.specflag2 in {8, 9, 10, 11}:
                        if ida_idp.get_reg_name(operand.reg, 4).upper() in registers:
                            return False
                    if i >= len(changed) or not insn.get_canon_feature() & changed[i]:
                        continue
                    if any(is_register(operand, register) for register in registers):
                        return False
                    if operand.type == ida_ua.o_idpspec0 and any(
                            ida_idp.get_reg_name(reg, 4).upper() in registers for reg in (operand.reg, operand.reg + 1)):
                        return False
            return True

        def verify_adjacent_control_leaf(row, functions, direct_targets):
            entry, anchors, run, window = (row[key] for key in ("entry", "anchors", "run", "window"))
            if (run != sorted(set(run)) or entry not in run or len(set(anchors)) < 2
                    or not set(anchors) <= direct_targets.intersection(run) or entry in direct_targets
                    or not set(run) <= functions.keys() or not window or window[0]["address"] != entry):
                return False
            for start, following in zip(run, run[1:]):
                spans = functions[start]["ranges"]
                if not spans or spans[0][0] != start:
                    return False
                end = spans[-1][1]
                if end != following and (following != end + 4 or end % 32 != 28
                                         or ida_bytes.get_dword(end) >> 28 != 0xe):
                    return False
            branch = window[0]
            if (branch["mnemonic"] != "BNOP" or branch["predicate"] or len(branch["operands"]) != 2
                    or not decode(branch, "BNOP") or not is_register(insn.ops[0], "B3")
                    or not verify_predicate(branch, "") or insn.ops[1].type != ida_ua.o_imm
                    or not 0 <= insn.ops[1].value <= 4 or insn.ops[1].value != int(branch["operands"][1], 0)
                    or functions[entry]["transfers"] != [{"address": entry, "kind": "return", "target": None}]
                    or merge_ranges((step["address"], step["address"] + step["size"]) for step in window)
                    != functions[entry]["ranges"]):
                return False
            control = False
            for step in window[1:]:
                mnemonic = step["mnemonic"]
                if mnemonic not in CONTROL_LEAF_OPS or not decode(step, mnemonic) or not verify_predicate(step, step["predicate"]):
                    return False
                if mnemonic == "MVC":
                    args = step["operands"]
                    if len(args) != 2 or not all(is_register(insn.ops[index], register) for index, register in enumerate(args)):
                        return False
                    control |= bool(CONTROL_REGISTERS.intersection(args))
            return control and verify_registers_unchanged(window[1:], {"B3", "B15"})

        def verify_interior_reference(row, functions, references):
            address, owner, boundary = (row[key] for key in ("address", "owner", "next_entry"))
            body = functions.get(owner, {})
            ranges = body.get("ranges", ())
            if (address not in references or address in functions or boundary not in functions
                    or not owner < address < boundary or not any(start <= address < end for start, end in ranges)
                    or body.get("transfers") != [{"address": owner, "kind": "return", "target": None}]
                    or not ida_ua.decode_insn(insn, address)):
                return False
            size = ida_ua.decode_insn(insn, owner)
            return (size and insn.get_canon_mnem().upper() in {"B", "BNOP"}
                    and is_register(insn.ops[0], "B3") and verify_predicate({"address": owner, "size": size}, "")
                    and all(ranges[-1][1] <= op["address"] < boundary and decode(op, "NOP") for op in row["padding"]))

        def link_origin(value):
            if "alternatives" in value:
                origins = {link_origin(option) for option in value["alternatives"]}
                return next(iter(origins)) if len(origins) == 1 else None
            return value["register"]

        def verify_leaf_return(row, addresses):
            branch, register, value = row["branch"], row["target_register"], row["value"]
            return (branch["address"] in addresses and branch["mnemonic"] in {"B", "BNOP"}
                    and decode(branch, branch["mnemonic"]) and is_register(insn.ops[0], register)
                    and verify_wide_predicate(branch, branch["predicate"]) and value["kind"] == "entry_link"
                    and verify_registry_value(value, register) and link_origin(value) == "B3")

        def verify_startup_forwarding(row, entries, memory):
            guard = row.get("startup_guard")
            if not guard:
                return "startup_contexts" not in row
            load = first_pointer_load(row["value"])["site"]
            predicate = guard["predicate"]
            bounds = bounded_parameter(guard["value"], not predicate.startswith("!"))
            return (predicate and bounds is not None and all(guard[key] == value for key, value in bounds.items())
                    and verify_wide_predicate(load, predicate) and verify_registry_value(guard["value"], predicate.lstrip("!"))
                    and startup_targets(row["value"], bounds, memory, entries) == row["startup_contexts"])

        def verify_returned_callback(row, context, call, returns, entries, initial):
            caller, load = row["caller"], row["load"]
            target, returned = context["target"], context["return"]
            pointer = number(returned["result"])
            return (call and pointer and target in entries
                    and decodes_call(caller, "CALLP", row["callee"], "B3")
                    and verify_load_operand({**load, "base_register": "A4", "displacement": row["offset"]},
                                            call["target_register"]) and verify_predicate(load, load["predicate"])
                    and verify_leaf_return(returned, returns)
                    and verify_registry_value(returned["result"], "A4")
                    and all(verify_preserved_leaf(leaf) for leaf in returned["preserved_by_leaves"])
                    and all(verify_preserved_leaf(leaf) for leaf in row.get("preserved_by_leaves", ()))
                    and startup_word((pointer + row["offset"]) & WORD_MASK, initial) == context["startup"]
                    and context["startup"]["word"] == target and ida_ua.decode_insn(insn, target))

        def verify_startup_call(row, call, entries, memory):
            branch, value, guard = row["branch"], row["value"], row["guard"]
            if (not call or branch["address"] != row["address"] or value["kind"] != "load"
                    or value["base"]["kind"] != "load" or not decode(branch, call["mnemonic"])
                    or not is_register(insn.ops[0], call["target_register"])
                    or not verify_predicate(branch, branch["predicate"])
                    or not verify_registry_value(value, call["target_register"])
                    or not all(verify_preserved_leaf(leaf) for leaf in row.get("preserved_by_leaves", ()))):
                return False
            redirect, operation = guard["redirect"], guard["value"]["operation"]
            predicate, source = redirect["predicate"], guard["value_predicate"]
            if (not predicate or redirect["mnemonic"] not in {"B", "BNOP"}
                    or not operation["address"] < redirect["address"] < first_pointer_load(value)["site"]["address"]
                    or not decodes_call(redirect, redirect["mnemonic"], redirect["target"])
                    or not verify_predicate(redirect, predicate)
                    or not verify_registry_value(guard["value"], predicate.lstrip("!"))
                    or not decode(operation, operation["mnemonic"]) or not verify_predicate(operation, source)
                    or (source and not verify_registry_value(guard["selector"], source.lstrip("!")))):
                return False
            bounds = branch_guard_bounds(guard)
            return (bounds is not None and all(guard[key] == word for key, word in bounds.items())
                    and bool(row["contexts"]) and startup_targets(value, bounds, memory, entries) == row["contexts"])

        def verify_forward_slot_guard(row, initial, functions):
            if not (guard := row.get("zero_slot_guard")):
                return True
            value, gate = row["value"], guard["gate"]
            slot = fixed_slot(value)
            load = value["site"]
            snapshot = guard["startup"]
            return (slot == snapshot["slot"] and snapshot["word"] == 0 and startup_word(slot, initial) == snapshot
                    and verify_predicate(load, "") and load["address"] < gate["address"] < row["branch"]["address"]
                    and gate["predicate"] and gate["mnemonic"] in {"B", "BNOP"}
                    and decodes_call(gate, gate["mnemonic"], gate["target"]) and verify_predicate(gate, gate["predicate"])
                    and isinstance(guard["taken_when_zero"], bool)
                    and any(op["address"] == load["address"] for op in guard["window"])
                    and verify_guard_window(guard["window"])
                    and all(write["address_written"] == slot and number(write["path_value"]) == 0
                            and any(start <= write["address"] < end
                                    for start, end in functions.get(write["entry"], {}).get("ranges", ()))
                            and verify_slot_write(write) for write in guard["clears"]))

        def verify_initializer_operand(native, expected):
            if ":" in expected:
                return native.type == ida_ua.o_idpspec0 and expected == ":".join(
                    ida_idp.get_reg_name(reg, 4).upper() for reg in (native.reg + 1, native.reg))
            if expected.startswith(("A", "B")) or expected == "ILC":
                return is_register(native, expected)
            return native.type == ida_ua.o_imm and native.value & WORD_MASK == int(expected, 0) & WORD_MASK

        def verify_initializer_store(step, args):
            mnemonic = step["mnemonic"]
            address, size = step["address"], step["size"]
            memory = insn.ops[1]
            sign, base, post, scaled, byte = MEMORY.fullmatch(args[1]).groups()
            if (not verify_initializer_operand(insn.ops[0], args[0])
                    or ida_idp.get_reg_name(memory.reg, 4).upper() != base):
                return False
            mode = {None: 1, "+": 1, "-": 0, "++": 11, "--": 10}[post or sign]
            if size == 2 and mnemonic == "STNDW" and post == "++":
                # DincDW encodes a scaled displacement of one plus bit 13.
                word = ida_bytes.get_word(address)
                return (memory.type == ida_ua.o_displ and memory.specflag2 == mode
                        and word & 0xcc1e == 0x0c14 and scaled == str(1 + ((word >> 13) & 1)))
            offset = scaled or byte or "0"
            if offset.startswith(("A", "B")):
                return (memory.type == ida_ua.o_phrase and memory.specflag2 == mode + 4
                        and ida_idp.get_reg_name(memory.specflag1, 4).upper() == offset
                        and (mnemonic != "STNDW" or bool(ida_bytes.get_dword(address) & (1 << 23)) == bool(scaled)))
            displacement = int(offset, 0) * (STORE_WIDTHS[mnemonic] if scaled else 1)
            return (memory.type == ida_ua.o_displ and memory.specflag2 == mode and memory.addr == displacement)

        def verify_initializer_step(step, loop):
            mnemonic = step["mnemonic"]
            if mnemonic in STARTS | {"SPKERNEL"}:
                marker = loop["kernel" if mnemonic == "SPKERNEL" else "start"]
                return (all(step[key] == marker[key] for key in ("address", "mnemonic", "size"))
                        and not marker["predicate"] and verify_loop_marker(marker)
                        and (mnemonic != "SPKERNEL" or marker["field"] == stage_field(
                            loop["start"]["ii"], marker["stage"], marker["cycle"]))
                        and step["operands"] == (f"{marker['stage']},{marker['cycle']}" if mnemonic == "SPKERNEL"
                                                 else str(marker["ii"])))
            if not decode(step, mnemonic) or not verify_predicate(step, ""):
                return False
            args = [arg.strip().upper() for arg in step["operands"].split(",") if arg.strip()]
            if mnemonic in STORE_WIDTHS:
                return len(args) == 2 and MEMORY.fullmatch(args[1]) and verify_initializer_store(step, args)
            if mnemonic == "NOP":
                if insn.ops[0].type == ida_ua.o_void:
                    return not args or args == ["1"]
            native = [operand for operand in insn.ops if operand.type != ida_ua.o_void]
            if len(native) != len(args):
                return False

            def matches(ordered):
                return all(verify_initializer_operand(operand, text) for operand, text in zip(native, ordered))

            return matches(args) or (mnemonic == "ADD" and matches([args[1], args[0], args[2]]))

        def verify_table_initializer(row, context, functions, loops, writable):
            loop = loops.get(context["loop"])
            if (not loop or loop.get("count", {}).get("entry") != context["entry"]
                    or not context["callers"] or not context["targets"]
                    or not all(verify_context_call(caller["call"], caller["entry"], context["entry"], functions)
                               for caller in context["callers"])):
                return False
            packets = []
            pc = context["entry"]
            for packet in context["packets"]:
                parsed = []
                for index, step in enumerate(packet):
                    if step["address"] != pc or not verify_initializer_step(step, loop):
                        return False
                    pc, parallel = packet_successor(step)
                    if parallel is not (index < len(packet) - 1):
                        return False
                    parsed.append(Instruction(step["address"], step["size"], step["mnemonic"], step["operands"], bool(index), ""))
                packets.append(parsed)
            terms = slot_expression(row["value"])
            load = row["value"]["site"]
            replay = replay_initializer(packets, loop, writable)
            return (terms and terms[2] == 4 and terms[1] and terms[1]["kind"] == "argument"
                    and decode(load, load["mnemonic"]) and insn.ops[0].type == ida_ua.o_phrase
                    and insn.ops[0].specflag2 == 5
                    and replay and replay["packet_count"] == len(packets) and replay["return"] == context["return"]
                    and replay["writes"] == context["writes"]
                    and table_targets(replay["writes"], terms[0], functions) == context["targets"]
                    and all(ida_ua.decode_insn(insn, target["target"]) for target in context["targets"]))

        def verify_register_branch(row, entries, b3_entries, initial, functions):
            branch, value, target = row["branch"], row["value"], row["target"]
            if (not decode(branch, branch["mnemonic"]) or not is_register(insn.ops[0], row["target_register"])
                    or not verify_wide_predicate(branch, branch["predicate"])
                    or not verify_registry_value(value, row["target_register"])
                    or not all(verify_preserved_leaf(leaf) for leaf in row.get("preserved_by_leaves", ()))):
                return False
            if row["kind"] == "copied_link_return":
                return (row["entry"] in b3_entries and target is None and value["kind"] == "entry_link"
                        and link_origin(value) == "B3")
            if row["kind"] == "incoming_b3_transfer":
                body = functions.get(row["entry"])
                return (body and ADDRESS_ENTRY_SOURCES.intersection(body["sources"]) and target is None
                        and value["kind"] == "entry_link" and link_origin(value) == "B3")
            if row["kind"] == "preserved_link_transfer":
                sites = row["forwarding_sites"]
                return (target is None and value["kind"] in {"argument", "load"}
                        and any(site["address"] == branch["address"] for site in sites)
                        and verify_registers_unchanged(sites, {"B3", "B15"})
                        and verify_startup_forwarding(row, entries, initial)
                        and verify_forward_slot_guard(row, initial, functions))
            return (row["kind"] == "register_entry_jump" and target in entries and target == number(value)
                    and ida_ua.decode_insn(insn, target))

        def verify_startup_guard(row, call, initial):
            branch = row["branch"]
            predicate = branch["predicate"]
            if (not call or not predicate or branch["address"] != row["address"]
                    or not decode(branch, call["mnemonic"]) or not is_register(insn.ops[0], call["target_register"])
                    or not verify_wide_predicate(branch, predicate)):
                return False
            if row["kind"] == "null_target_guard":
                word = row["startup"]
                return (predicate == call["target_register"] and word["word"] == 0
                        and word == startup_word(word["slot"], initial)
                        and verify_path_slot_loads(row, word["slot"], predicate))
            data_page = row["data_page"]
            if (row["kind"] != "data_page_guard" or data_page != report.get("data_page") or data_page["register"] != "B14"
                    or "B14" in row["entry_pending"] or verify_address_pair(data_page, executable=False) is not None
                    or not verify_registers_unchanged(row["window"], {"B14"})):
                return False
            window_addresses = {step["address"] for step in row["window"]}
            if not all(redirect["address"] in window_addresses and redirect["mnemonic"] in {"B", "BNOP"}
                       and decodes_call(redirect, redirect["mnemonic"], redirect["target"])
                       and verify_wide_predicate(redirect, redirect["predicate"]) for redirect in row.get("redirects", ())):
                return False
            for read in row["reads"]:
                if (read["load"] not in row["window"]
                        or not verify_snapshot_read(read, "B14", data_page["address"], initial)):
                    return False
            return bool(row["reads"]) and any(read["word"] == 0 for read in row["reads"])

        def verify_snapshot_read(read, base_register, base, initial):
            word = startup_word(read["slot"], initial)
            if (word != {key: read[key] for key in ("slot", "word", "record")}
                    or (base + read["displacement"]) & WORD_MASK != read["slot"]
                    or not decode(read["load"], "LDW") or not is_register(insn.ops[1], read["register"])):
                return False
            source = insn.ops[0]
            return (source.type == ida_ua.o_displ and ida_idp.get_reg_name(source.reg, 4).upper() == base_register
                    and source.addr == read["displacement"] & WORD_MASK)

        def verify_startup_path(row, functions, register_sites, initial):
            body, sink = functions.get(row["entry"]), row["sink"]
            destination = functions.get(sink["entry"])
            window = {step["address"] for step in row["window"]}
            if (not body or not destination or destination["issues"] or row["entry"] not in window
                    or not row["redirects"] or row["redirects"][-1]["target"] != sink["entry"]
                    or not all(decode(step, step["mnemonic"]) and verify_wide_predicate(step, step["predicate"])
                               for step in row["window"])):
                return False
            expected = {edge["address"] for edge in body["transfers"]
                        if edge["kind"] in {"call", "unreachable_call"} and edge["target"] is None}
            if not expected or set(row["skipped_calls"]) != expected & register_sites.keys():
                return False
            if not all(redirect["address"] in window and decodes_call(redirect, redirect["mnemonic"], redirect["target"])
                       and verify_wide_predicate(redirect, redirect["predicate"]) for redirect in row["redirects"]):
                return False
            for read in row["reads"]:
                base = read["base"]
                if (read["load"]["address"] not in window or not verify_constant(base, base["register"])
                        or not all(step["address"] in window and verify_wide_predicate(step, step["predicate"])
                                   for step in base["definition"])
                        or not verify_snapshot_read(read, base["register"], base["value"], initial)):
                    return False
            if not row["reads"]:
                return False
            for value in row["comparisons"]:
                operation = value["operation"]
                definitions = [step for operand in operation["values"] if isinstance(operand, dict)
                               for step in operand["definition"]["definition"]]
                if (operation["mnemonic"] != "CMPEQ" or operation["address"] not in window
                        or not all(step["address"] in window and verify_wide_predicate(step, step["predicate"])
                                   for step in definitions)
                        or not verify_registry_value(value, value["register"])):
                    return False
            heads = {step["address"] for step in sink["instructions"]}
            branches = {(branch["address"], branch["target"]) for branch in sink["branches"]}
            return (sink["entry"] in heads and branches == {(edge["address"], edge["target"])
                                                            for edge in destination["transfers"] if edge["kind"] == "branch"}
                    and all(edge["kind"] == "branch" for edge in destination["transfers"])
                    and any(target <= source for source, target in branches)
                    and all(step["mnemonic"] in {"B", "BNOP", "NOP"} and decode(step, step["mnemonic"])
                            and verify_wide_predicate(step, "") for step in sink["instructions"])
                    and all(branch["target"] in heads and decodes_call(branch, branch["mnemonic"], branch["target"])
                            for branch in sink["branches"]))

        def verify_callback_table_context(row, registration, context):
            caller, target = context["caller"], context["target"]
            index = context.get("selector")
            register = registration.get("selector_register")
            client = number(index) if register else 0
            return (client is not None and 0 <= client < row["count"]
                    and (not register or verify_registry_value(index, register))
                    and context["slot"] == row["base"] + client * row["stride"]
                    and decodes_call(caller, "CALLP", registration["entry"], caller["link"])
                    and verify_registry_value(target, registration["value"]["register"])
                    and number(target) is not None and ida_ua.decode_insn(insn, target["value"]))

        def verify_stack_argument(argument):
            mnemonic = argument["mnemonic"]
            constructed = argument.get("constructed_register", argument["register"])
            if (mnemonic not in {"ADD", "ADDAW"} or not decode(argument, mnemonic)
                    or not is_register(insn.ops[2], constructed)):
                return False
            scale = 4 if mnemonic == "ADDAW" else 1
            return (any(is_register(insn.ops[base], "B15") and insn.ops[disp].type == ida_ua.o_imm
                        and insn.ops[disp].value * scale == argument["offset"] for base, disp in ((0, 1), (1, 0)))
                    and verify_copy_chain(constructed, argument["register"], argument.get("copies", ())))

        def verify_stored_selector(origin, register):
            load, store, memory = origin["load"], origin["store"], origin["memory"]
            width = load["width"]
            value, src = origin["value"], origin["source_register"]
            if (load["site"]["mnemonic"] not in {"LDBU", "LDHU", "LDW"} or load["base"]["kind"] != "constant"
                    or memory["base"]["kind"] != "constant" or memory["width"] != width
                    or field_offset(load) is None or field_offset(memory) is None
                    or (load["base"]["value"] + field_offset(load)) & WORD_MASK != origin["address"]
                    or (memory["base"]["value"] + field_offset(memory)) & WORD_MASK != origin["address"]
                    or not verify_registry_value(load, register) or not verify_registry_value(value, src)
                    or not verify_registry_memory(memory, store, src, False)
                    or origin["word"] != value["value"] & ((1 << (8 * width)) - 1)):
                return False
            leaf = origin["stack_leaf"]
            if not leaf:
                return True
            call, argument, ret = leaf["call"], leaf["argument"], leaf["return"]
            if (not any(candidate["address"] == call["target"] and any(
                    site["address"] == call["address"] and site["return_address"] == call["resume"]
                    and site.get("predicate", "") == call["predicate"] and site["link"] == "B3"
                    for site in candidate["call_sites"] if site["mnemonic"] in {"B", "BNOP"})
                    for candidate in report["candidates"])
                    or not decodes_call(call, call["mnemonic"], call["target"])
                    or argument["register"] != "A4" or not verify_stack_argument(argument)
                    or not decode(ret, ret["mnemonic"]) or not is_register(insn.ops[0], "B3")):
                return False
            for write in leaf["stores"]:
                site = write["store"]
                if (STORE_WIDTHS.get(site["mnemonic"]) != write["width"]
                        or write["sp_offset"] != argument["offset"] + write["offset"]
                        or not decode(site, site["mnemonic"])
                        or not is_register(insn.ops[0], write["source_register"])):
                    return False
                dest = insn.ops[1]
                if (dest.type != ida_ua.o_displ or dest.addr != write["offset"]
                        or ida_idp.get_reg_name(dest.reg, 4).upper() != argument["register"]):
                    return False
            return True

        def verify_stack_field_operand(field):
            store = field["store"]
            if field["width"] != STORE_WIDTHS.get(store["mnemonic"]) or not decode(store, store["mnemonic"]):
                return False
            source, dest = insn.ops[0], insn.ops[1]
            return (is_register(source, field["source_register"]) and dest.type == ida_ua.o_displ
                    and ida_idp.get_reg_name(dest.reg, 4).upper() == "B15" and dest.addr == field["offset"])

        def verify_stack_field(field):
            if not verify_stack_field_operand(field):
                return False
            store = field["store"]
            if "value" in field:
                value = field["value"]
                return (verify_constant(value, field["source_register"])
                        and value["value"] & ((1 << (8 * field["width"])) - 1) == field["word"])
            if "provenance" in field or "stored_selector" in field:
                value = field.get("provenance")
                if value:
                    matches = verify_registry_value(value, field["source_register"])
                    word = value["value"]
                else:
                    origin = field["stored_selector"]
                    matches = verify_stored_selector(origin, field["source_register"])
                    word = origin["word"]
                return matches and word & ((1 << (8 * field["width"])) - 1) == field["word"]
            reference = field["scheduled_reference"]
            return (reference["address"] == field["word"]
                    and reference["store"]["address"] == store["address"]
                    and reference["store"]["value_register"] == field["source_register"]
                    and verify_scheduled_reference(reference) is None)

        def no_amr_write(ranges):
            for start, end in ranges:
                address = start
                while address < end:
                    size = ida_ua.decode_insn(insn, address)
                    if not size or address + size > end:
                        return False
                    if (insn.get_canon_mnem().upper() == "MVC"
                            and (insn.ops[1].type != ida_ua.o_reg or is_register(insn.ops[1], "AMR"))):
                        return False
                    address += size
            return bool(ranges)

        def verify_indexed_null_guard(row, call, functions, initial):
            branch, test, target = row["branch"], row["test"], row["target"]
            predicate = branch["predicate"]
            if (not call or not predicate or predicate.startswith("!") or row["address"] != branch["address"]
                    or not decode(branch, call["mnemonic"]) or not is_register(insn.ops[0], call["target_register"])
                    or not verify_predicate(branch, predicate)):
                return False
            index, table = test["index_register"], test["table_register"]
            if any(test[key] != target[key] for key in ("index_register", "table_register", "table_field", "offset")):
                return False
            for read, register in ((test, predicate), (target, call["target_register"])):
                calc, load = read["address"], read["load"]
                if (table in CIRCULAR_BASES or row["stride"] != ADDRESS_SCALES.get(calc["mnemonic"])
                        or not verify_registry_operation(calc, [table, index], read["base_register"])
                        or not verify_predicate(calc, calc["predicate"])
                        or not verify_load_operand({**load, "base_register": read["base_register"],
                                                    "displacement": read["offset"]}, register)
                        or not verify_predicate(load, load["predicate"])):
                    return False
            if not verify_registry_value(test["table_field"], table) or number(row["seed"]) != 0 or not verify_registry_value(row["seed"], index):
                return False
            step, bound = row["increment"], row["bound"]
            compare, merge, redirect = bound["compare"], bound["merge"], bound["branch"]
            reg = bound["comparison_register"]
            pred = redirect["predicate"].lstrip("!")
            args = compare["operands"][:2]
            if compare["mnemonic"] == "CMPLTU":
                args = args[::-1]
            elif compare["mnemonic"] != "CMPGTU":
                return False
            literal, limit = bound["limit_value"], bound["limit"]
            if isinstance(literal, int):
                cmp_inputs = [int(arg, 0) if arg == args[1] else arg for arg in compare["operands"][:2]]
                if literal != limit or int(args[1], 0) != limit:
                    return False
            else:
                cmp_inputs = compare["operands"][:2]
                if number(literal) != limit or not verify_registry_value(literal, args[1]):
                    return False
            indices = row["indices"]
            if (args[0] != index or not indices or indices != sorted(set(indices)) or not 0 <= indices[0] <= indices[-1] <= limit < 256
                    or step["mnemonic"] != "ADD" or not verify_registry_operation(step, [1, index], index)
                    or not verify_predicate(step, step["predicate"]) or compare["operands"][-1] != reg
                    or not verify_registry_operation(compare, cmp_inputs, reg) or not verify_predicate(compare, compare["predicate"])
                    or redirect["mnemonic"] not in {"B", "BNOP"} or not decode(redirect, redirect["mnemonic"])
                    or not verify_predicate(redirect, redirect["predicate"])):
                return False
            if merge:
                operands = merge["operands"]
                if (merge["mnemonic"] != "OR" or operands[-1] != pred or reg not in operands[:2]
                        or not verify_registry_operation(merge, operands[:2], pred) or not verify_predicate(merge, merge["predicate"])):
                    return False
            elif pred != reg:
                return False
            for candidate in row.get("published_zero_tables", ()):
                base = candidate["base"]
                owner = functions.get(candidate["entry"], {})
                value, memory, store, source = (candidate[key] for key in ("value", "memory", "store", "source_register"))
                ref = candidate["reference"]
                if (not any(entry["kind"] in {"address_reference", "scheduled_address_reference"}
                            and entry["address"] == row["entry"] and entry["sequence"][0]["address"] == ref
                            for entry in report.get("entry_evidence", ()))
                        or not any(start <= ref < end for start, end in owner.get("ranges", ()))
                        or not any(start <= store["address"] < end for start, end in owner.get("ranges", ()))
                        or not no_amr_write(owner.get("ranges", ())) or number(value) != base
                        or field_offset(memory) != field_offset(test["table_field"])
                        or not verify_registry_value(value, source) or not verify_registry_memory(memory, store, source, False)
                        or not verify_predicate(store, store["predicate"])
                        or zero_table(row, base, initial) != {key: candidate[key] for key in ("base", "record", "words")}):
                    return False
            return True

        def verify_guarded_parameter_store(row, stubs, call_sites):
            branch, condition, entry = row["branch"], row["condition"], row["entry"]
            predicate = branch["predicate"]
            field = predicate_field(condition)
            if (not field or not predicate or branch["mnemonic"] not in {"B", "BNOP"}
                    or not decodes_call(branch, branch["mnemonic"], branch["target"])
                    or not verify_predicate(branch, predicate) or not verify_registry_value(condition, predicate.lstrip("!"))):
                return False
            param, offset, width = field
            for store in row["stores"]:
                memory, value, source = (store[key] for key in ("memory", "value", "source_register"))
                if (not branch["address"] < store["address"] < branch["target"] or not indexed_object_store(memory, value)
                        or value["base"]["register"] != param or not verify_registry_value(value, source)
                        or not verify_registry_memory(memory, store, source, False) or not verify_predicate(store, store["predicate"])):
                    return False
            if row["known_callers"] != sum(stubs.get(dst, dst) == entry for dst in call_sites.values()):
                return False
            for context in row["contexts"]:
                caller, dst, params, word = (context[key] for key in ("caller", "destination", "params", "word"))
                if (stubs.get(dst, dst) != entry or call_sites.get(caller["address"]) != dst
                        or not decodes_call(caller, "CALLP", dst, "B3") or params["register"] != param
                        or not verify_stack_argument(params) or word["offset"] != params["offset"] + offset
                        or word["width"] != width or not verify_stack_field(word)
                        or bool(predicate_word(condition, word["word"])) == predicate.startswith("!")):
                    return False
            return bool(row["stores"] and row["contexts"])

        def verify_cursor_callback(row, context, call, functions, entries):
            register, base, span, parameter = (row[key] for key in ("register", "base", "span", "parameter"))
            step, registration = row["increment"], context["registration"]
            memory, value, store = (registration[key] for key in ("memory", "value", "store"))
            shape = registration_shape(memory, value, base)
            if (not call or not shape or cursor_group(row["seed"]) != (base, parameter, span)
                    or not verify_registry_value(row["seed"], register) or step["mnemonic"] != "ADD"
                    or not verify_registry_operation(step, [4, register], register)
                    or not verify_predicate(step, step["predicate"])
                    or not no_amr_write(functions.get(registration["entry"], {}).get("ranges", ()))):
                return False
            params, index, target, caller = (registration[key] for key in ("params", "index", "target", "caller"))
            source = registration["source_register"]
            if (params["register"] != shape[0] or index["offset"] != params["offset"] + shape[1]
                    or target["offset"] != params["offset"] + shape[2] or index["width"] != 4 or target["width"] != 4
                    or registration["slot"] != base + index["word"] * 4 or target["word"] not in entries
                    or caller["link"] != "B3" or not decodes_call(caller, "CALLP", registration["entry"], "B3")
                    or not verify_stack_argument(params) or not verify_stack_field(index) or not verify_stack_field(target)
                    or not verify_registry_value(value, source, eabi_linear=True)
                    or not verify_registry_memory(memory, store, source, False, eabi_linear=True)
                    or not verify_predicate(store, store["predicate"])):
                return False
            for dispatch in context["dispatches"]:
                caller, selector, local = (dispatch[key] for key in ("caller", "selector", "index"))
                group = number(selector)
                if (group is None or not 0 <= local < span // 4 or group * (span // 4) + local != index["word"]
                        or caller["link"] != "B3" or not decodes_call(caller, "CALLP", row["entry"], "B3")
                        or not verify_registry_value(selector, parameter) or not dispatch["loads"]
                        or not all(verify_load_operand({**load, "base_register": register, "displacement": 0},
                                                       call["target_register"]) and verify_predicate(load, load["predicate"])
                                   for load in dispatch["loads"])):
                    return False
            return bool(context["dispatches"]) and ida_ua.decode_insn(insn, target["word"])

        def verify_argument_table(row, call):
            table = row["argument_table"]
            offset, base = table["offset_register"], table["base_register"]
            address, step, load = table["address"], table["offset_step"], table["load"]
            seed = row["seed"].get("operation", {})
            return (call and offset != row["register"] and seed.get("mnemonic") == "ADD" and offset in seed["inputs"]
                    and number(table["base_value"]) == table["base"] and verify_registry_value(table["base_value"], base)
                    and address["mnemonic"] == step["mnemonic"] == "ADD"
                    and verify_registry_operation(address, [base, offset], address["register"])
                    and verify_predicate(address, address["predicate"])
                    and verify_registry_operation(step, [4, offset], offset) and verify_predicate(step, step["predicate"])
                    and verify_load_operand({**load, "base_register": address["register"], "displacement": 0}, "A4")
                    and verify_predicate(load, load["predicate"]) and bool(table["callback_loads"])
                    and all(verify_load_operand({**source, "base_register": row["register"], "displacement": 0},
                                                call["target_register"]) and verify_predicate(source, source["predicate"])
                            for source in table["callback_loads"]))

        def verify_callback_binding(target, binding, cursors, owner, eabi_linear=False):
            cursor = cursors.get(binding["dispatcher"], {})
            pair, caller = binding["registration"], binding["caller"]
            entry = pair["entry"]
            registration = next((row for ctx in cursor.get("contexts", ()) if (row := ctx["registration"])["entry"] == entry
                                 and row["store"]["address"] == pair["callback_store"]), None)
            if not registration or not cursor.get("argument_table"):
                return False
            memory, value, store = pair["memory"], pair["value"], pair["argument_store"]
            callback_shape = registration_shape(registration["memory"], registration["value"], cursor["base"])
            argument_shape = registration_shape(memory, value, cursor["argument_table"]["base"])
            end = pair["callback_store"] + registration["store"]["size"]
            adjacent = (end == store["address"] or (end + 4 == store["address"] and end % 32 == 28
                                                     and ida_bytes.get_dword(end) >> 28 == 0xe))
            if (not adjacent or not callback_shape or not argument_shape or callback_shape[:2] != argument_shape[:2]
                    or callback_shape[2] == argument_shape[2] or memory["base"] != registration["memory"]["base"]
                    or not verify_registry_value(value, pair["source_register"], eabi_linear=True)
                    or not verify_registry_memory(memory, store, pair["source_register"], False, eabi_linear=True)
                    or not verify_predicate(store, "")):
                return False
            params, callback, handle = (binding[key] for key in ("params", "callback", "handle"))
            return (any(edge["address"] == caller["address"] and edge["kind"] == "call" and edge["target"] == entry
                        for edge in owner.get("transfers", ()))
                    and decodes_call(caller, "CALLP", entry, "B3") and params["register"] == callback_shape[0]
                    and verify_stack_argument(params) and callback["offset"] == params["offset"] + callback_shape[2]
                    and handle["offset"] == params["offset"] + argument_shape[2] and callback["width"] == handle["width"] == 4
                    and callback["word"] == target and verify_stack_field(callback)
                    and verify_stack_field_operand(handle)
                    and verify_registry_value(handle["provenance"], handle["source_register"], eabi_linear=eabi_linear))

        def verify_handle_binding(guard, binding, cursors, functions):
            publication = next((table for table in guard.get("published_zero_tables", ())
                                if table["store"]["address"] == binding["publication"]), None)
            if not publication or guard["test"]["table_field"]["base"]["register"] != "A4":
                return False
            slot = object_slot(publication["memory"]["base"])
            return (bool(slot) and object_slot(binding["handle"].get("provenance")) == slot
                    and verify_callback_binding(guard["entry"], binding, cursors, functions.get(publication["entry"], {})))

        def verify_list_handle_binding(guard, binding, cursors, functions):
            owner = functions.get(binding["entry"], {})
            parameter, object_offset, head_offset = head_shape(guard["head"]["memory"])
            handle = binding["handle"]["provenance"]
            shape = config_object(handle["base"])
            if (parameter != "A4" or not shape or shape[-1] != object_offset
                    or not no_amr_write(owner.get("ranges", ()))
                    or not verify_callback_binding(guard["entry"], binding, cursors, owner, eabi_linear=True)):
                return False
            publication, clear = binding["publication"], binding["clear"]
            if (field_offset(publication["memory"]) != field_offset(handle)
                    or config_address(publication["value"]) != shape[:3]
                    or field_offset(clear["memory"]) != head_offset or number(clear["value"]) != 0
                    or not publication["store"]["address"] < handle["site"]["address"] < binding["caller"]["address"] < clear["store"]["address"]):
                return False
            for write in (publication, clear):
                store, memory, value, source = (write[key] for key in ("store", "memory", "value", "source_register"))
                if (store["mnemonic"] != "STW" or config_object(memory["base"]) != shape
                        or not any(start <= store["address"] < end for start, end in owner["ranges"])
                        or not verify_registry_value(value, source, eabi_linear=True)
                        or not verify_registry_memory(memory, store, source, False, eabi_linear=True)
                        or not verify_predicate(store, "")):
                    return False
            return True

        def verify_queue_initialization(row, initialization, functions, initial):
            data_page, obj = row["data_page"], initialization["object"]
            field = obj + row["receiver"]["count"]["offset"]
            if initialization["field"] != field:
                return False
            publication = initialization["publication"]
            memory, store, source = (publication[key] for key in ("memory", "store", "source"))
            if (memory["base"] != {"kind": "argument", "register": "B14"}
                    or field_offset(memory) != row["slot"] - data_page["address"] or memory["width"] != 4
                    or not verify_registry_memory(memory, store, source, False) or not verify_predicate(store, "")
                    or not verify_copy_chain("A4", source, [initialization["move"]])):
                return False

            def word_write(write, bindings):
                store = write["store"]
                if write["width"] != STORE_WIDTHS.get(store["mnemonic"]):
                    return False
                if "stack" in write:
                    return (decode(store, store["mnemonic"]) and insn.ops[1].type in {ida_ua.o_displ, ida_ua.o_phrase}
                            and ida_idp.get_reg_name(insn.ops[1].reg, 4).upper() == "B15")
                memory = write["memory"]
                base, offset = bound_word(memory["base"], bindings), bound_offset(memory, bindings)
                return (base is not None and offset is not None and memory["width"] == write["width"]
                        and (base + offset) & WORD_MASK == write["address"]
                        and verify_registry_memory(memory, store, write["source"], False, eabi_linear=True))

            def visit(call_context, effect, parent, bindings, clears, root=False):
                call = call_context["call"]
                entry = effect["entry"]
                if (call["target"] != entry or not decodes_call(call, "CALLP", entry, "B3")
                        or not any(edge["address"] == call["address"] and edge["kind"] == "call" and edge["target"] == entry
                                   for edge in functions.get(parent, {}).get("transfers", ()))):
                    return False
                inputs = call_context["inputs"]
                if any(bound_word(arg["value"], bindings) != arg["word"]
                       or not verify_registry_value(arg["value"], register, eabi_linear=True) for register, arg in inputs.items()):
                    return False
                known = {reg: arg["word"] for reg, arg in inputs.items()} | {"B14": data_page["address"]}
                for test in effect["tests"]:
                    branch, value = test["branch"], test["value"]
                    if "startup" in test:
                        slot = queue_slot(value, data_page)
                        snapshot = startup_word(slot, initial) if slot is not None else None
                        word = snapshot["word"] if snapshot and snapshot == test["startup"] else None
                    else:
                        word = bound_word(value, known)
                    if (word is None or word != test["word"] or (bool(word) != branch["predicate"].startswith("!")) != test["taken"]
                            or not verify_registry_value(value, branch["predicate"].lstrip("!"), eabi_linear=True)
                            or not decodes_call(branch, branch["mnemonic"], branch["target"])
                            or not verify_predicate(branch, branch["predicate"])):
                        return False
                returns = effect["returns"]
                addresses = {edge["address"] for edge in functions.get(entry, {}).get("transfers", ())
                             if edge["kind"] == "return"}
                if (not returns or not all(verify_leaf_return({**row, "value": row["link"]}, addresses) for row in returns)
                        or not all(verify_preserved_leaf(leaf) for leaf in effect["preserved_by_leaves"])):
                    return False
                if root and not all(bound_word(row["value"], known) == obj
                                    and verify_registry_value(row["value"], "A4", eabi_linear=True) for row in returns):
                    return False
                clear = effect["clear"]
                if clears != bool(clear):
                    return False
                if clear and "write" in clear:
                    write = clear["write"]
                    if (write["address"] != field or write["width"] != 4 or bound_word(write["value"], known) != 0
                            or not verify_registry_value(write["value"], write["source"], eabi_linear=True)
                            or not word_write(write, known) or not verify_predicate(write["store"], "")):
                        return False
                elif clear and not visit(clear["call"], clear["effect"], entry, known, True):
                    return False
                for write in effect["writes"]:
                    address = write.get("address")
                    if (not word_write(write, known) or address is not None
                            and (address + write["width"] > 1 << 32 or address < field + 4 and field < address + write["width"])):
                        return False
                return all(visit(row["call"], row["effect"], entry, known, False) for row in effect["calls"])

            return visit(initialization["creator"], initialization["effect"], initialization["entry"],
                         {"B14": data_page["address"]}, True, root=True)

        def verify_queue_guard(row, functions, register_sites, initial):
            caller = functions.get(row["entry"], {})
            call, gate, move = (row[key] for key in ("call", "gate", "move"))
            receiver = row["receiver"]
            data_page = row["data_page"]
            register = gate["predicate"].lstrip("!")
            calls = {edge["address"] for edge in caller.get("transfers", ()) if edge["kind"] == "call" and edge["target"] is None}

            def conditional_branch(branch):
                return (branch["predicate"] and branch["mnemonic"] in {"B", "BNOP"}
                        and decodes_call(branch, branch["mnemonic"], branch["target"])
                        and verify_predicate(branch, branch["predicate"]))

            if (not row["skipped_calls"] or not set(row["skipped_calls"]) <= calls & register_sites.keys()
                    or data_page != report.get("data_page") or data_page["register"] != "B14"
                    or verify_address_pair(data_page, executable=False) is not None
                    or queue_slot(row["queue"], data_page) != row["slot"] or not verify_registry_value(row["queue"], "A4")
                    or number(row["timeout"]) != 0 or not verify_registry_value(row["timeout"], "A6")
                    or call["target"] != receiver["entry"] or not decodes_call(call, "CALLP", call["target"], "B3")
                    or move["destination"] != register or not verify_copy_chain("A4", register, [move])
                    or not verify_predicate(move, "") or not conditional_branch(gate)):
                return False
            count, timeout = receiver["count"], receiver["timeout"]
            value = count["value"]
            if (value["kind"] != "load" or value["width"] != 4 or field_offset(value) != count["offset"]
                    or value["base"]["kind"] != "argument" or value["base"]["register"] != "A4"
                    or not verify_registry_value(value, count["branch"]["predicate"].lstrip("!"))
                    or not conditional_branch(count["branch"]) or not conditional_branch(timeout["branch"])):
                return False
            value = timeout["value"]
            timeout_register = timeout["branch"]["predicate"].lstrip("!")
            if value["kind"] != "argument" or value["register"] != "A6":
                return False
            if "load" in timeout:
                stack = {"base_register": "B15", "base": {"kind": "argument", "register": "B15"},
                         "width": 4, "displacement": timeout["offset"]}
                if (not verify_registry_value(value, timeout["source"])
                        or not verify_registry_memory(stack, timeout["store"], timeout["source"], False)
                        or not verify_predicate(timeout["store"], "")
                        or not verify_registry_memory(stack, timeout["load"], timeout_register, True)
                        or not verify_predicate(timeout["load"], "")):
                    return False
            elif not verify_registry_value(value, timeout_register):
                return False
            addresses = {edge["address"] for edge in functions.get(receiver["entry"], {}).get("transfers", ())
                         if edge["kind"] == "return"}
            return (bool(receiver["returns"]) and all(
                verify_leaf_return({**result, "value": result["link"]}, addresses)
                and number(result["value"]) == 0 and verify_registry_value(result["value"], "A4")
                for result in receiver["returns"])
                and all(verify_preserved_leaf(leaf) for leaf in receiver["preserved_by_leaves"])
                and all(verify_queue_initialization(row, item, functions, initial) for item in row.get("initializations", ())))

        def verify_list_flag(row, flag, functions):
            producer, consumer, dispatch = (flag[key] for key in ("call", "consumer", "dispatch"))
            output, argument, load = (flag[key] for key in ("output", "stack_argument", "load"))
            predicate = flag["predicate_value"]
            dest = row["gate"]["predicate"].lstrip("!")

            def direct_call(call, entry):
                return (any(edge["address"] == call["address"] and edge["kind"] == "call" and edge["target"] == call["target"]
                            for edge in functions.get(entry, {}).get("transfers", ()))
                        and decodes_call(call, "CALLP", call["target"], "B3"))

            def parallel(call, other):
                raw = ida_bytes.get_bytes(call["address"], 4)
                return raw is not None and raw[0] & 1 and other["address"] == call["address"] + 4

            if (not direct_call(producer, flag["entry"]) or not direct_call(consumer, flag["entry"])
                    or not direct_call(dispatch, consumer["target"]) or dispatch["target"] != row["entry"]
                    or not parallel(producer, argument) or not parallel(consumer, load)
                    or argument["register"] != "A4" or not verify_stack_argument(argument)
                    or empty_list_operand(output["value"]) != row["field"]):
                return False
            memory = output["memory"]
            offset = field_offset(memory)
            source = output["source_register"]
            stack = {"base_register": "B15", "base": {"kind": "argument", "register": "B15"},
                     "width": 4, "displacement": flag["offset"]}
            value = predicate["value"]
            register = predicate["register"]
            if (offset is None or offset + argument["offset"] != flag["offset"] or memory["width"] != 4
                    or memory["base"]["kind"] != "argument" or memory["base"]["register"] != "A4"
                    or not verify_registry_value(output["value"], source)
                    or not verify_predicate(output["value"]["operation"], "")
                    or not verify_registry_memory(memory, output["store"], source, False)
                    or not verify_predicate(output["store"], "")
                    or not verify_registry_memory(stack, load, consumer["argument"], True) or not verify_predicate(load, "")
                    or value["kind"] != "argument" or value["register"] != consumer["argument"]
                    or not verify_registry_value(value, register)
                    or not all(verify_preserved_leaf(leaf) for leaf in flag["preserved_by_leaves"])):
                return False
            if "or" not in predicate:
                return register == dest
            left, right, result = predicate["operands"]
            return (result == dest and register in {left, right}
                    and verify_registry_operation(predicate["or"], [left, right], dest)
                    and verify_predicate(predicate["or"], ""))

        def verify_global_list_guard(row, functions, register_sites):
            body = functions.get(row["entry"], {})
            field, gate = row["field"], row["gate"]
            calls = {edge["address"] for edge in body.get("transfers", ()) if edge["kind"] == "call" and edge["target"] is None}
            data_page = row["data_page"]
            shape = data_page_list_shape(field)
            if (not shape or data_page != report.get("data_page") or data_page["register"] != "B14"
                    or verify_address_pair(data_page, executable=False) is not None
                    or row["slot"] != data_page["address"] + shape[0]
                    or not row["skipped_calls"] or not set(row["skipped_calls"]) <= calls & register_sites.keys()
                    or not gate["predicate"] or gate["mnemonic"] not in {"B", "BNOP"}
                    or not decodes_call(gate, gate["mnemonic"], gate["target"]) or not verify_predicate(gate, gate["predicate"])
                    or any(not decode(item["site"], "LDW") or not verify_predicate(item["site"], "")
                           for item in (field, field["base"]))):
                return False
            if "flag" in row:
                if not verify_list_flag(row, row["flag"], functions):
                    return False
            elif not verify_registry_value(field, gate["predicate"].lstrip("!")):
                return False

            def write_matches(row):
                return verify_registry_memory(row["memory"], row["store"], row["source_register"], False)

            for context in row.get("initializations", ()):
                call, clear, publish = (context[key] for key in ("call", "clear", "publication"))
                obj = number(context["argument"])
                if (obj is None or obj != number(publish["value"])
                        or not decodes_call(call, "CALLP", context["target"], "B3")
                        or not verify_registry_value(context["argument"], "A4")
                        or field_offset(clear["memory"]) != shape[1] or clear["memory"]["width"] != 4
                        or clear["memory"]["base"]["kind"] != "argument" or clear["memory"]["base"]["register"] != "A4"
                        or number(clear["value"]) != 0 or not verify_registry_value(clear["value"], clear["source_register"])
                        or not write_matches(clear) or not verify_predicate(clear["store"], "")
                        or field_offset(publish["memory"]) != shape[0] or publish["memory"]["width"] != 4
                        or publish["memory"]["base"] != {"kind": "argument", "register": "B14"}
                        or not write_matches(publish) or not verify_predicate(publish["store"], "")
                        or not verify_registry_value(publish["value"], publish["source_register"])):
                    return False
                for other in context["intervening_calls"]:
                    base = number(other["argument"])
                    if (base is None or not decodes_call(other["call"], "CALLP", other["target"], "B3")
                            or not verify_registry_value(other["argument"], "A4")):
                        return False
                    for write in other["writes"]:
                        memory = write["memory"]
                        offset = field_offset(memory)
                        if (offset is None or memory["base"]["kind"] != "argument" or memory["base"]["register"] != "A4"
                                or (base + offset < obj + shape[1] + 4 and obj + shape[1] < base + offset + memory["width"])
                                or not write_matches(write)):
                            return False
            return True

        def verify_guard_window(window):
            for op in window:
                if not decode(op, op["mnemonic"]) or not verify_predicate(op, op["predicate"]):
                    return False
                args = op["operands"]
                if op["mnemonic"] == "MV" and not (is_register(insn.ops[0], args[0]) and is_register(insn.ops[1], args[1])):
                    return False
                if op["mnemonic"] in {"MVK", "MVKL", "MVKH"} and not (
                        insn.ops[0].type == ida_ua.o_imm and insn.ops[0].value & WORD_MASK == int(args[0], 0) & WORD_MASK
                        and is_register(insn.ops[1], args[1])):
                    return False
                if op["mnemonic"] in {"OR", "AND", "XOR", "CMPEQ"}:
                    inputs = [int(arg, 0) if arg[0] not in "AB" else arg for arg in args[:-1]]
                    if not verify_registry_operation(op, inputs, args[-1]):
                        return False
                if op["mnemonic"] == "NOP":
                    operand = insn.ops[0]
                    cycles = 1 if operand.type == ida_ua.o_void else operand.value if operand.type == ida_ua.o_imm else None
                    if cycles != int(args[0] or "1", 0):
                        return False
            return True

        def verify_list_guard(row, functions, register_sites, cursors):
            body = functions.get(row["entry"], {})
            head, gate = row["head"], row["gate"]
            calls = {edge["address"] for edge in body.get("transfers", ()) if edge["kind"] == "call" and edge["target"] is None}
            return (row["skipped_calls"] and set(row["skipped_calls"]) <= calls & register_sites.keys()
                    and head_shape(head["memory"]) and head["mnemonic"] == "LDW"
                    and verify_registry_memory(head["memory"], head, head["register"], True) and verify_predicate(head, "")
                    and gate["mnemonic"] in {"B", "BNOP"} and gate["predicate"]
                    and decodes_call(gate, gate["mnemonic"], gate["target"]) and verify_predicate(gate, gate["predicate"])
                    and any(op["address"] == head["address"] for op in row["window"])
                    and verify_guard_window(row["window"])
                    and all(verify_list_handle_binding(row, binding, cursors, functions) for binding in row.get("handle_bindings", ())))

        def verify_handle_return(proof, driver, constructor, binding):
            load = proof["load"]
            source = load["site"]
            if (source["address"] <= binding["caller"]["address"] or source["mnemonic"] != "LDW"
                    or not any(start <= source["address"] < end for start, end in constructor.get("ranges", ()))
                    or object_slot(load) != driver or not verify_registry_value(load, load["register"], eabi_linear=True)
                    or not verify_predicate(source, "")):
                return False
            status, tests = proof["status_at_load"], proof["tests"]
            if bool(status) != bool(tests) or (status and (status["value"] != 0 or status["register"] not in SAVED)):
                return False
            for test in tests:
                step, value = test["site"], test["value"]
                predicate = step["predicate"]
                if (not predicate or value["kind"] != "argument" or value["register"] != status["register"]
                        or predicate.startswith("!") != test["active"]
                        or not verify_registry_value(value, predicate.lstrip("!"))
                        or not decode(step, step["mnemonic"]) or not verify_predicate(step, predicate)):
                    return False
            addresses = {edge["address"] for edge in constructor.get("transfers", ()) if edge["kind"] == "return"}
            for returned in proof["returns"]:
                if not verify_leaf_return(returned, addresses) or not returned["copies"]:
                    return False
                for copies in returned["copies"]:
                    if not verify_copy_chain(load["register"], "A4", copies) or not all(
                            decode(step, "MV") and verify_predicate(step, step["predicate"]) for step in copies):
                        return False
            return bool(proof["returns"]) and all(verify_preserved_leaf(leaf) for leaf in proof["preserved_by_leaves"])

        def verify_object_fill(row, fill, publication, constructor, binding, driver, index, initial):
            call = fill["call"]
            publish = fill["publication"]
            store, memory, value = (publish[key] for key in ("store", "memory", "value"))
            test = fill["slot_test"]
            branch, pointer = test["branch"], test["value"]
            initial_slot = startup_word(publication["driver_slot"], initial)
            if (not initial_slot or initial_slot["word"] != 0 or initial_slot != test["startup"]
                    or not branch["predicate"] or branch["predicate"].startswith("!")
                    or not branch["address"] < store["address"] < branch["target"]
                    or object_slot(pointer) != driver or not verify_registry_value(pointer, branch["predicate"], eabi_linear=True)
                    or not decodes_call(branch, branch["mnemonic"], branch["target"]) or not verify_predicate(branch, branch["predicate"])
                    or store["address"] >= binding["caller"]["address"] or object_slot({**memory, "kind": "load"}) != driver
                    or not verify_registry_memory(memory, store, "A4", False, eabi_linear=True) or not verify_predicate(store, "")
                    or call["size"] != 4 or store["size"] != 4 or abs(call["address"] - store["address"]) != 4
                    or not ida_bytes.get_dword(min(call["address"], store["address"])) & 1
                    or not decodes_call(call, "CALLP", call["target"], "B3")
                    or not any(edge["address"] == call["address"] and edge["kind"] == "call" and edge["target"] == call["target"]
                               for edge in constructor.get("transfers", ()))):
                return False
            arguments = fill["arguments"]
            if arguments.keys() != {"A4", "B4", "A6"} or not all(
                    verify_registry_value(arg, register, eabi_linear=True) for register, arg in arguments.items()):
                return False
            known = {driver[1]: index}
            obj, size = bound_word(value, known), bound_word(arguments["A6"], known)
            if (obj is None or obj != fill["object"] or bound_word(arguments["A4"], known) != obj
                    or bound_word(arguments["B4"], known) != 0 or not verify_registry_value(value, "A4", eabi_linear=True)
                    or size is None or "zero_enable_guard" not in row):
                return False
            offset = row["zero_enable_guard"]["field"]["offset"]
            byte = obj + offset
            initial_flag = startup_word(byte & ~3, initial)
            return (0 <= offset < size and byte == fill["flag_address"] and initial_flag is not None
                    and initial_flag == fill["initial_flag"] and not (initial_flag["word"] >> (8 * (byte & 3))) & 255)

        def verify_tail_contexts(row, functions, cursors, initial):
            def edge_matches(caller, entry, target):
                return any(edge["address"] == caller["address"] and edge["kind"] == "call" and edge["target"] == target
                           for edge in functions.get(entry, {}).get("transfers", ()))

            def direct_call(caller, entry, target):
                return edge_matches(caller, entry, target) and decodes_call(caller, "CALLP", target, "B3")

            def conditional_branch(branch):
                return (branch["predicate"] and branch["mnemonic"] in {"B", "BNOP"}
                        and decodes_call(branch, branch["mnemonic"], branch["target"])
                        and verify_predicate(branch, branch["predicate"]))

            if guard := row.get("zero_enable_guard"):
                load = guard["load"]
                if (load["mnemonic"] != "LDBU" or argument_field(guard["memory"]) != guard["field"]
                        or guard["field"]["parameter"] != row["target_field"]["parameter"]
                        or not verify_registry_memory(guard["memory"], load, guard["register"], True)
                        or not verify_predicate(load, load["predicate"]) or not conditional_branch(guard["gate"])
                        or not any(op["address"] == load["address"] for op in guard["window"])
                        or not verify_guard_window(guard["window"])):
                    return False
            bindings = {binding["caller"]["address"]: binding for binding in row.get("interrupt_bindings", ())}
            if not all(verify_callback_binding(row["entry"], binding, cursors, functions.get(binding["entry"], {}),
                                               eabi_linear=True) for binding in bindings.values()):
                return False
            for context in row.get("field_registrations", ()):
                entry, caller, store = (context[key] for key in ("entry", "caller", "store"))
                value, field, callback = (context[key] for key in ("value", "field", "callback"))
                slot = context["handle_slot"]
                if (not direct_call(caller, context["caller_entry"], entry)
                        or not any(start <= store["address"] < end for start, end in functions[entry]["ranges"])
                        or argument_field(context["memory"]) != field or field["offset"] != row["target_field"]["offset"]
                        or object_slot(context["handle"]) != (slot, None)
                        or not verify_registry_value(context["handle"], field["parameter"], eabi_linear=True)
                        or value["kind"] != "argument" or not verify_registry_value(value, context["source_register"])
                        or not verify_registry_value(callback, value["register"]) or not ida_ua.decode_insn(insn, number(callback))
                        or not verify_registry_memory(context["memory"], store, context["source_register"], False, eabi_linear=True)
                        or not verify_predicate(store, store["predicate"])):
                    return False
                bypassed = False
                for decision in context["decisions"]:
                    test, value, selector = (decision[key] for key in ("test", "value", "selector"))
                    required = decision["required_taken"]
                    if (not test["predicate"] or value["kind"] != "argument" or number(selector) is None
                            or not verify_registry_value(selector, value["register"])
                            or not verify_registry_value(value, test["predicate"].lstrip("!"))
                            or decision["taken"] != (bool(number(selector)) != test["predicate"].startswith("!"))
                            or (required and test != store)
                            or (not required and (not conditional_branch(test) or not test["address"] < store["address"] < test["target"]))):
                        return False
                    bypassed |= decision["taken"] != required
                if bypassed != context["bypassed"]:
                    return False
                for direct in context["direct_receivers"]:
                    if (not direct_call(direct["caller"], direct["entry"], row["entry"])
                            or object_slot(direct["handle"]) != (slot, None)
                            or not verify_registry_value(direct["handle"], row["target_field"]["parameter"], eabi_linear=True)):
                        return False
                for publication in context["handle_publications"]:
                    binding = bindings.get(publication["interrupt_caller"])
                    if not binding:
                        return False
                    driver = object_slot(binding["handle"]["provenance"])
                    call, store, field = (publication[key] for key in ("call", "store", "field"))
                    base, index = number(publication["base"]), number(publication["index"])
                    if (not driver or driver[1] is None or base is None or index is None
                            or publication["driver_slot"] != (driver[0] + 4 * index) & WORD_MASK
                            or not verify_registry_value(publication["index"], driver[1])
                            or call["target"] != binding["entry"]
                            or not edge_matches(call, publication["entry"], call["target"])
                            or not direct_call(publication["entry_call"], publication["parent"], publication["entry"])
                            or not verify_registry_value(publication["base"], field["parameter"])
                            or argument_field(publication["memory"]) != field or base + field["offset"] != slot
                            or not verify_registry_memory(publication["memory"], store, "A4", False, eabi_linear=True)
                            or not verify_predicate(store, "")):
                        return False
                    if call["mnemonic"] == "CALLP":
                        if not decodes_call(call, "CALLP", call["target"], "B3"):
                            return False
                    elif (call["mnemonic"] not in {"B", "BNOP"} or call["return_address"] != store["address"]
                          or not decodes_call(call, call["mnemonic"], call["target"])
                          or not verify_evidence_link(call, call)):
                        return False
                    constructor = functions.get(call["target"], {})
                    returned = publication.get("return_pointer")
                    if returned and not verify_handle_return(returned, driver, constructor, binding):
                        return False
                    if (fill := publication.get("initial_fill_call")) and (
                            not returned or not verify_object_fill(row, fill, publication, constructor, binding, driver, index, initial)):
                        return False
            return True

        def verify_registration_context(row, registration, context):
            caller, params = context["caller"], context["params"]
            index = registration["publish"]["memory"]["index"]
            field = registration["field"]["value"]
            index_offset, callback_offset = field_offset(index), field_offset(field)
            obj, register = context["object"], registration["publish"]["object"]["register"]
            provenance = obj.get("provenance")
            object_ok = (provenance["value"] == obj["value"] and verify_registry_value(provenance, register)
                         if provenance else verify_constant(obj, register))
            if (index_offset is None or callback_offset is None or params["register"] != index["base"]["register"]
                    or context["selector"]["offset"] != params["offset"] + index_offset
                    or context["selector"]["width"] != index["width"]
                    or context["callback"]["offset"] != params["offset"] + callback_offset
                    or context["callback"]["width"] != 4
                    or not decodes_call(caller, "CALLP", registration["entry"], caller["link"])
                    or not object_ok or not verify_stack_argument(params)):
                return False
            return (verify_stack_field(context["selector"]) and verify_stack_field(context["callback"])
                    and context["table_slot"] == row["table"] + context["selector"]["word"] * 4
                    and context["field_slot"] == context["object"]["value"] + row["field_offset"]
                    and ida_ua.decode_insn(insn, context["callback"]["word"]))

        def verify_slot_write(write):
            source = write["source_register"]
            if "path_memory" in write:
                memory, value = write["path_memory"], write["path_value"]
                terms = slot_expression(memory)
                address = write["address_written"]
                return (write["mnemonic"] == "STW" and write["width"] == memory["width"] == 4
                        and terms and terms[:2] == (address, None) and write["overlap"] == [address, address + 4]
                        and verify_registry_memory(memory, write, source, False)
                        and verify_predicate(write, write["predicate"])
                        and number(value) is not None and verify_registry_value(value, source)
                        and all(verify_preserved_leaf(leaf) for leaf in write.get("preserved_by_leaves", ()))
                        and verify_written_target(write, number(value)))
            base, source = write["base_register"], write["source_register"]
            if (not verify_constant(write["base"], base)
                    or (write["base"]["value"] + write["displacement"]) & 0xffffffff != write["address_written"]
                    or not decode(write, write["mnemonic"])):
                return False
            memory = insn.ops[1]
            if (memory.type != ida_ua.o_displ or ida_idp.get_reg_name(memory.reg, 4).upper() != base
                    or memory.addr != write["displacement"]):
                return False
            operand = insn.ops[0]
            if ":" in source:
                if operand.type != ida_ua.o_idpspec0:
                    return False
                pair = ":".join(ida_idp.get_reg_name(reg, 4).upper() for reg in (operand.reg + 1, operand.reg))
                return pair == source
            return (is_register(operand, source) and ("value" not in write or verify_constant(write["value"], source))
                    and verify_written_target(write, write.get("value", {}).get("value")))

        def verify_written_target(write, word):
            target = write.get("code_target")
            return target is None or (word == target and ida_ua.decode_insn(insn, target))

        def verify_path_slot_loads(proof, slot, register):
            loads = (proof["load"], *proof.get("alternate_loads", ()))
            return (all(fixed_slot(load) == slot and verify_registry_value(load, register) for load in loads)
                    and all(verify_preserved_leaf(leaf) for leaf in proof.get("preserved_by_leaves", ())))

        def verify_predicate(site, expected):
            raw = ida_bytes.get_bytes(site["address"], site["size"])
            if not raw:
                return False
            # IDALib normalizes compact predicates to the full-width creg/z field.
            word = int.from_bytes(raw, "little")
            if site["size"] == 4 and site.get("mnemonic") in ADDRESS_SCALES and word & 0xf000000c == 0x1000000c:
                return not expected  # The long-immediate ADDA format has no creg/z field.
            field = word >> 28 if site["size"] == 4 else insn.auxpref & 15
            return predicate_text(field) == (f"[{expected}]" if expected else "")

        def verify_argument_copy(recipe):
            copy = recipe["copy"]
            return (decode(copy, "MV") and is_register(insn.ops[0], recipe["parameter"])
                    and is_register(insn.ops[1], recipe["register"]) and verify_predicate(copy, "")
                    and all(decodes_call(helper, "CALLP", helper["target"], "A3")
                            and decode(helper["return"], helper["return"]["mnemonic"])
                            and is_register(insn.ops[0], "A3")
                            for helper in recipe["preserving_helpers"]))

        def verify_stack_callback(row, call):
            frame, store, offset = row["frame"], row["store"], row["offset"]
            size = frame["size_bytes"]
            if (not 0 < offset <= size - 4 or offset % 4 or not decode(frame, "ADDK")
                    or insn.ops[0].type != ida_ua.o_imm or insn.ops[0].value & 0xffff != -size & 0xffff
                    or not is_register(insn.ops[1], "B15") or not verify_predicate(frame, "")
                    or not decode(store, "STW") or not is_register(insn.ops[0], store["source_register"])
                    or not verify_predicate(store, store["predicate"])):
                return False
            dest = insn.ops[1]
            return (dest.type == ida_ua.o_displ and dest.addr == offset
                    and ida_idp.get_reg_name(dest.reg, 4).upper() == "B15" and bool(row["loads"])
                    and all(verify_load_operand({**load, "base_register": "B15", "displacement": offset},
                                                call["target_register"]) and verify_predicate(load, load["predicate"])
                            for load in row["loads"]))

        def verify_callback_step(step, previous, target, caller_sites, call_edges):
            caller = caller_sites.get(step["caller"])
            if not caller or not decodes_call(caller, "CALLP", step["entry"], caller["link"]):
                return False
            if not verify_argument_copy(step):
                return False
            default = step.get("default")
            selection = step.get("selection")
            if (default is None) != (selection is None):
                return False
            if default:
                constant = default["constant"]
                if (not verify_argument_copy(default) or not verify_constant(constant, step["register"])
                        or selection["zero"] != (default["predicate"].startswith("!") == selection["default"])):
                    return False
                for literal, mnemonic in zip(constant["definition"], ("MVK", "MVKH")):
                    if not decode(literal, mnemonic) or not verify_predicate(literal, default["predicate"]):
                        return False
                guard = selection.get("guard_value")
                if guard and (not verify_constant(guard, default["parameter"])
                              or (guard["value"] == 0) != selection["zero"]):
                    return False
                if selection["default"]:
                    return previous is None and constant["value"] == target
            argument = step.get("argument")
            if argument:
                return (previous is None and argument["value"] == target
                        and verify_constant(argument, step["parameter"]))
            forward = step.get("forward")
            return (forward and previous and previous["register"] == forward["source"]
                    and (previous["entry"], step["caller"], step["entry"]) in call_edges
                    and forward["destination"] == step["parameter"] and decode(forward, "MV")
                    and is_register(insn.ops[0], forward["source"])
                    and is_register(insn.ops[1], forward["destination"]) and verify_predicate(forward, ""))

        def verify_jump(evidence):
            mismatch = verify_address_pair(evidence)
            if mismatch is not None:
                return mismatch
            _, _, branch, delay = evidence["sequence"]
            if not decode(branch, "B") or not is_register(insn.ops[0], evidence["register"]):
                return branch["address"]
            if not decode(delay, "NOP") or insn.ops[0].type != ida_ua.o_imm or insn.ops[0].value != 5:
                return delay["address"]
            return None

        def verify_branch(site, mnemonic, target):
            register = site.get("target_register")
            if register is None:
                return decodes_call(site, mnemonic, target, site["link"] if mnemonic == "CALLP" else None)
            if not decode(site, mnemonic) or not is_register(insn.ops[0], register):
                return False
            if site.get("target_load"):
                raw = ida_bytes.get_bytes(site["target_load"]["slot"], 4)
                return bool(raw and int.from_bytes(raw, "little") == target and verify_pointer_load(site))
            return verify_address_pair({"sequence": site["target_definition"], "register": register,
                                        "address": target}) is None

        def verify_site_link(site):
            link = {"address": site["link_site"], "size": site["link_size"]}
            resume = site["return_address"]
            if not (sequence := site.get("link_definition")):
                return decodes_call(link, "ADDKPC", resume, site["link"])
            if (len(sequence) != 2 or sequence[-1] != link or site["link"] != "B3"
                    or not decode(site, site["mnemonic"]) or not verify_predicate(site, site.get("predicate", ""))
                    or verify_address_pair({"sequence": sequence, "register": "B3", "address": resume}) is not None):
                return False
            pc = site["address"]
            delay, extra, elapsed = 6, 0, 0
            slots = {}
            while elapsed < delay and pc < resume:
                size = ida_ua.decode_insn(insn, pc)
                if size not in {2, 4}:
                    return False
                mnemonic = insn.get_canon_mnem().upper()
                if mnemonic in FLOW and pc != site["address"]:
                    return False
                if any(step["address"] == pc for step in sequence) and not (
                        verify_predicate({"address": pc, "size": size}, "")
                        or verify_predicate({"address": pc, "size": size}, site.get("predicate", ""))):
                    return False
                if mnemonic == "BNOP":
                    extra = max(extra, insn.ops[1].value)
                if mnemonic == "NOP" and insn.ops[0].type == ida_ua.o_imm:
                    extra = max(extra, insn.ops[0].value - 1)
                slots[pc] = elapsed
                pc, parallel = packet_successor({"address": pc, "size": size})
                if pc is None:
                    return False
                if not parallel:
                    elapsed += 1 + extra
                    extra = 0
            low, high = (slots.get(part["address"], -1) for part in sequence)
            return elapsed == delay and pc == resume and 0 < low < high < delay

        def verify_evidence_link(call, evidence):
            link = evidence["link_site"]
            return verify_site_link({**call, "link": "B3", "link_site": link["address"], "link_size": link["size"],
                                     "return_address": evidence["return_address"],
                                     "link_definition": evidence.get("link_definition"), "predicate": evidence.get("predicate", "")})

        def verify_interrupt_vector(vector, base):
            index, address = vector["index"], vector["address"]
            if index not in (1, *range(4, 16)) or address != base + 32 * index:
                return False
            sequence = vector["sequence"]
            steps = {step["address"]: Instruction(step["address"], step["size"], step["mnemonic"],
                                                 step["operands"], False, "") for step in sequence}
            recovered = interrupt_vector_stub(address, steps, {vector["target"]})
            if not recovered or {"index": index, **recovered} != vector:
                return False
            for step in sequence:
                pc = step["address"]
                if packet_successor(step) != (pc + 4, False):
                    return False
                if step["mnemonic"] == "LDW":
                    register = step["operands"].split(",")[-1].upper()
                    if (not decode(step, "LDW") or not verify_predicate(step, "")
                            or not is_register(insn.ops[1], register) or insn.ops[0].type != ida_ua.o_displ
                            or ida_idp.get_reg_name(insn.ops[0].reg, 4).upper() != "B15"
                            or insn.ops[0].addr != 8 or insn.ops[0].specflag2 != 9):
                        return False
                elif not verify_initializer_step(step, {}):
                    return False
            return bool(ida_ua.decode_insn(insn, vector["target"]))

        def verify_interrupt_origin(origin, prefix, parameter):
            push, load, move, clear = (origin[key] for key in ("push", "load", "move", "amr_clear"))
            write, register, value = (clear[key] for key in ("write", "register", "value"))
            # Dstk uses an implicit B15 base and a positive scaled displacement.
            compact_stack = load["size"] == 2 and ida_bytes.get_word(load["address"]) & 0x8c0f == 0x8c0d
            if (origin["offset"] != -4 or push != prefix[0] or load["address"] != prefix[1]["address"]
                    or packet_successor(push) != (load["address"], False)
                    or not decode(push, "STW") or not verify_predicate(push, "")
                    or insn.ops[1].type != ida_ua.o_displ or insn.ops[1].addr != 8 or insn.ops[1].specflag2 != 10
                    or ida_idp.get_reg_name(insn.ops[1].reg, 4).upper() != "B15"
                    or not verify_load_operand({**load, "base_register": "B15", "displacement": 4}, load["register"])
                    or insn.ops[0].specflag2 != (255 if compact_stack else 1) or not verify_predicate(load, "")
                    or not load["address"] < move["address"] or move not in prefix or write not in prefix
                    or not decode(move, "MV") or not verify_predicate(move, "")
                    or not is_register(insn.ops[0], load["register"]) or not is_register(insn.ops[1], parameter)
                    or number(value) != 0 or value.get("copies") or not verify_registry_value(value, register)
                    or not decode(write, "MVC") or not verify_predicate(write, "")
                    or not is_register(insn.ops[0], register) or not is_register(insn.ops[1], "AMR")):
                return False
            definition, = value["definition"]["definition"]
            return (definition in prefix and definition["address"] < write["address"]
                    and verify_registers_unchanged([step for step in prefix if step != write], {"AMR"})
                    and verify_registers_unchanged([step for step in prefix
                                                   if definition["address"] < step["address"] < write["address"]], {register})
                    and verify_registers_unchanged([step for step in prefix
                                                   if load["address"] < step["address"] < move["address"]], {load["register"]})
                    and verify_registers_unchanged([step for step in prefix if step["address"] > move["address"]], {parameter}))

        def verify_interrupt_dispatch(row, forwards, functions, call_sites, vectors):
            forward = forwards.get(row["forward"])
            parameter = row["parameter"]
            stages = row["calls"]
            if (not forward or not stages or forward["entry"] != stages[-1]["target"]
                    or forward["value"].get("index") != {"kind": "argument", "register": parameter}
                    or not verify_registers_unchanged(forward["forwarding_sites"], {"AMR"})):
                return False
            for index, stage in enumerate(stages):
                entry, target, prefix = (stage[key] for key in ("entry", "target", "prefix"))
                call = call_sites.get(stage["call"])
                if (not prefix or (index and stages[index - 1]["target"] != entry)
                        or not call or call["target"] != target or call.get("predicate") or call["link"] != "B3"
                        or not any(edge["address"] == call["address"] and edge["kind"] == "call" and edge["target"] == target
                                   for edge in functions.get(entry, {}).get("transfers", ()))
                        or [step["address"] for step in prefix if step["mnemonic"] in FLOW] != [call["address"]]):
                    return False
                pc = entry
                for step in prefix:
                    if step["address"] != pc or not decode(step, step["mnemonic"]):
                        return False
                    pc, parallel = packet_successor(step)
                    if pc is None:
                        return False
                if parallel or pc != stage["resume"]:
                    return False
                if call["mnemonic"] == "CALLP":
                    # The first instruction of the following packet is the return address.
                    branch = next(i for i, step in enumerate(prefix) if step["address"] == call["address"])
                    if any(not packet_successor(step)[1] for step in prefix[branch:-1]):
                        return False
                elif call["return_address"] != stage["resume"]:
                    return False
                if index == 0:
                    if not verify_interrupt_origin(row["origin"], prefix, parameter):
                        return False
                elif not verify_registers_unchanged(prefix, {parameter, "AMR"}):
                    return False
            context = next((item for item in forward.get("table_initializers", ()) if item["entry"] == row["initializer"]), None)
            table = next((table for table in report.get("interrupt_vectors", ()) if table["base"] == row["istp"]), None)
            if not context or not table or not row["vectors"]:
                return False
            group = [vector for vector in table["vectors"]
                     if vector["target"] == stages[0]["entry"] and vector["address"] in vectors]
            writes = {item["write"]["address"] for item in table["installations"]}
            for order in row.get("installation_order", ()):
                fill, install, caller = (order[key] for key in ("fill", "install", "caller"))
                installer = functions.get(order["installer"], {})
                edges = installer.get("transfers", ())
                if (order["write"] not in writes or len(edges) != 1 or edges[0]["kind"] != "return" or installer["issues"]
                        or not any(start <= order["write"] < end for start, end in installer["ranges"])
                        or not verify_context_call(fill, caller, context["entry"], functions)
                        or not verify_context_call(install, caller, order["installer"], functions)):
                    return False
                head = next_packet(fill)
                size = ida_ua.decode_insn(insn, head) if head is not None else 0
                end = next_packet({"address": head, "size": size}) if size in {2, 4} else None
                if end is None or not head <= install["address"] < end:
                    return False
            return row["vectors"] == bind_vectors(group, context["targets"])

        checks = {"input_sha256": actual_hash, "sites": {}, "entry_evidence": {}, "mismatches": [],
                  "unresolved_pointer_loads": {"checked": 0, "matched": 0},
                  "unresolved_register_calls": {"checked": 0, "matched": 0}}
        vectors = set()
        installations = checks["interrupt_installations"] = {"checked": 0, "matched": 0}
        for table in report.get("interrupt_vectors", ()):
            base = table["base"]
            installed = False
            for item in table["installations"]:
                write, definition = item["write"], item["definition"]
                installations["checked"] += 1
                if (base == definition["address"] and not base % 1024
                        and verify_address_pair(definition) is None and decode(write, "MVC")
                        and is_register(insn.ops[0], definition["register"]) and is_register(insn.ops[1], "ISTP")
                        and verify_predicate(write, "")):
                    installations["matched"] += 1
                    installed = True
                else:
                    checks["mismatches"].append({"address": write["address"], "expected": "ISTP installation", "target": base})
            for vector in table["vectors"]:
                if installed and verify_interrupt_vector(vector, base):
                    vectors.add(vector["address"])
        for candidate in report["candidates"]:
            target = candidate["address"]
            for site in candidate["call_sites"]:
                mnemonic = site.get("mnemonic", "CALLP")
                totals = checks["sites"].setdefault(mnemonic, {"checked": 0, "matched": 0})
                totals["checked"] += 1
                if not verify_branch(site, mnemonic, target):
                    checks["mismatches"].append({"address": site["address"], "expected": mnemonic,
                                                 "target": target})
                elif mnemonic != "CALLP" and not verify_site_link(site):
                    checks["mismatches"].append({"address": site["link_site"], "expected": "B3 return link",
                                                 "target": site["return_address"]})
                else:
                    totals["matched"] += 1
        for site in report.get("unresolved_register_calls", ()):
            totals = checks["unresolved_register_calls"]
            totals["checked"] += 1
            branch_ok = decode(site, site["mnemonic"]) and is_register(insn.ops[0], site["target_register"])
            origin = site.get("target_origin")
            if site.get("target_load"):
                loads = checks["unresolved_pointer_loads"]
                loads["checked"] += 1
                origin_ok = verify_pointer_load(site)
            else:
                origin_ok = ((not origin or verify_load_operand(origin, site["target_register"]))
                             and verify_target_copies(site, origin))
            if branch_ok and origin_ok and verify_site_link(site):
                totals["matched"] += 1
                if site.get("target_load"):
                    loads["matched"] += 1
            else:
                checks["mismatches"].append({"address": site["address"], "expected": "register call provenance",
                                             "target": site.get("target_load", {}).get("slot", site["return_address"])})
        if bodies is not None:
            register_sites = register_call_sites(report, bodies["functions"])
            entries = {body["entry"] for body in bodies["functions"]}
            initial = ()
            if (any("startup_contexts" in row or "zero_slot_guard" in row for row in bodies.get("register_branches", ()))
                    or any("startup" in row for row in bodies.get("pointer_slots", ()))
                    or bodies.get("startup_guards") or bodies.get("startup_paths") or bodies.get("startup_calls")
                    or bodies.get("returned_callback_calls") or bodies.get("indexed_null_guards")
                    or any(row.get("initializations") for row in bodies.get("queue_receive_guards", ()))
                    or any("initial_fill_call" in publication for row in bodies.get("indirect_tails", ())
                           for context in row.get("field_registrations", ()) for publication in context["handle_publications"])):
                heads = {row["address"] for row in (report.get("rom_init") or {}).get("handlers", ())}
                with elf_path.open("rb") as stream:
                    initial = startup_memory(read_layout(ELFFile(stream)), report, bodies.get("rom_dispatches", ()), heads)
            if "constant_calls" in bodies:
                constants = bodies["constant_calls"]
                totals = checks["constant_calls"] = {"checked": len(constants), "matched": 0}
                resolved = {(body["entry"], edge["address"], edge["target"]) for body in bodies["functions"]
                            for edge in body["transfers"] if edge.get("source") == "register_constant"}
                for row in constants:
                    address, target = row["address"], row["target"]
                    call = register_sites.get(address)
                    if (call and (row["entry"], address, target) in resolved and target in entries
                            and target == number(row["value"]) and verify_registry_value(row["value"], call["target_register"])
                            and all(verify_preserved_leaf(leaf) for leaf in row.get("preserved_by_leaves", ()))
                            and ida_ua.decode_insn(insn, target)):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": address, "expected": "constant register call", "target": target})
            if "startup_guards" in bodies:
                guards = bodies["startup_guards"]
                totals = checks["startup_guards"] = {"checked": len(guards), "matched": 0}
                for row in guards:
                    if verify_startup_guard(row, register_sites.get(row["address"]), initial):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": row["address"], "expected": "startup guard evidence",
                                                     "target": row["entry"]})
            if "unreachable_calls" in bodies:
                unreachable = bodies["unreachable_calls"]
                totals = checks["unreachable_calls"] = {"checked": len(unreachable), "matched": 0}
                edges = {(body["entry"], edge["address"]) for body in bodies["functions"]
                         for edge in body["transfers"] if edge.get("source") == "constant_predicate"}
                for row in unreachable:
                    key = row["entry"], row["address"]
                    call = register_sites.get(row["address"])
                    if (key in edges and call and decode(call, call["mnemonic"])
                            and is_register(insn.ops[0], call["target_register"]) and row["cuts"]
                            and all(decode(cut["packet"], cut["packet"]["mnemonic"])
                                    and number(cut["value"]) is not None
                                    and bool(number(cut["value"])) != cut["assumed"]
                                    and verify_registry_value(cut["value"], cut["register"]) for cut in row["cuts"])):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": row["address"], "expected": "constant predicate cut",
                                                     "target": row["entry"]})
            if "loaded_call_slots" in bodies:
                slots = bodies["loaded_call_slots"]
                totals = checks["loaded_call_slots"] = {"checked": len(slots), "matched": 0}
                for row in slots:
                    slot, target = row["slot"], row["target"]
                    call = register_sites.get(row["address"])
                    raw = ida_bytes.get_bytes(slot, 4)
                    if (call and row["loads"] and raw == row["word"].to_bytes(4, "little")
                            and all(fixed_slot(load) == slot and verify_registry_value(load, call["target_register"])
                                    for load in row["loads"])
                            and (target is None or (target == row["word"] and target in entries
                                                   and ida_ua.decode_insn(insn, target)))):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": row["address"], "expected": "loaded pointer word",
                                                     "target": slot})
            if "startup_paths" in bodies:
                paths = bodies["startup_paths"]
                totals = checks["startup_paths"] = {"checked": len(paths), "matched": 0}
                functions = {body["entry"]: body for body in bodies["functions"]}
                for row in paths:
                    if verify_startup_path(row, functions, register_sites, initial):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": row["entry"], "expected": "closed startup path",
                                                     "target": row["sink"]["entry"]})
            if "startup_calls" in bodies:
                rows = bodies["startup_calls"]
                totals = checks["startup_calls"] = {"checked": len(rows), "matched": 0}
                sites = {(body["entry"], edge["address"]) for body in bodies["functions"]
                         for edge in body["transfers"] if edge["kind"] == "call" and edge["target"] is None}
                for row in rows:
                    address = row["address"]
                    if ((row["entry"], address) in sites
                            and verify_startup_call(row, register_sites.get(address), entries, initial)):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": address, "expected": "bounded startup pointer chain",
                                                     "target": row["entry"]})
            if "returned_callback_calls" in bodies:
                totals = checks["returned_callback_calls"] = {"checked": 0, "matched": 0}
                transfers = {body["entry"]: {(edge["address"], edge["kind"], edge["target"]) for edge in body["transfers"]}
                             for body in bodies["functions"]}
                for row in bodies["returned_callback_calls"]:
                    address, callee = row["address"], row["callee"]
                    owner = transfers.get(row["entry"], ())
                    returns = {addr for addr, kind, _ in transfers.get(callee, ()) if kind == "return"}
                    for context in row["contexts"]:
                        totals["checked"] += 1
                        if ((address, "call", None) in owner and (row["caller"]["address"], "call", callee) in owner
                                and verify_returned_callback(row, context, register_sites.get(address), returns, entries, initial)):
                            totals["matched"] += 1
                        else:
                            checks["mismatches"].append({"address": address, "expected": "callback from returned pointer",
                                                         "target": context["target"]})
            if "cursor_callback_calls" in bodies:
                totals = checks["cursor_callback_calls"] = {"checked": 0, "matched": 0}
                functions = {body["entry"]: body for body in bodies["functions"]}
                for row in bodies["cursor_callback_calls"]:
                    call = register_sites.get(row["address"])
                    paired = "argument_table" not in row or verify_argument_table(row, call)
                    for context in row["contexts"]:
                        totals["checked"] += 1
                        if paired and verify_cursor_callback(row, context, call, functions, entries):
                            totals["matched"] += 1
                        else:
                            checks["mismatches"].append({"address": row["address"], "expected": "callback from table cursor",
                                                         "target": context["registration"]["target"]["word"]})
            if "guarded_parameter_stores" in bodies:
                rows = bodies["guarded_parameter_stores"]
                totals = checks["guarded_parameter_stores"] = {"checked": len(rows), "matched": 0}
                stubs = {row["sequence"][0]["address"]: row["address"] for row in report.get("entry_evidence", ())
                         if row["kind"] == "register_jump" and row["register"] != "B3"}
                call_sites = {call["address"]: candidate["address"] for candidate in report["candidates"]
                              for call in candidate["call_sites"] if call["mnemonic"] == "CALLP" and call["link"] == "B3"}
                for row in rows:
                    if verify_guarded_parameter_store(row, stubs, call_sites):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": row["branch"]["address"], "expected": "guarded parameter stores",
                                                     "target": row["entry"]})
            if "indexed_null_guards" in bodies:
                rows = bodies["indexed_null_guards"]
                totals = checks["indexed_null_guards"] = {"checked": len(rows), "matched": 0}
                functions = {body["entry"]: body for body in bodies["functions"]}
                cursors = {row["address"]: row for row in bodies.get("cursor_callback_calls", ())}
                for row in rows:
                    if (verify_indexed_null_guard(row, register_sites.get(row["address"]), functions, initial)
                            and all(verify_handle_binding(row, binding, cursors, functions)
                                    for binding in row.get("handle_bindings", ()))):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": row["address"], "expected": "bounded indexed null guard",
                                                     "target": row["entry"]})
            if "list_null_guards" in bodies:
                rows = bodies["list_null_guards"]
                totals = checks["list_null_guards"] = {"checked": len(rows), "matched": 0}
                functions = {body["entry"]: body for body in bodies["functions"]}
                cursors = {row["address"]: row for row in bodies.get("cursor_callback_calls", ())}
                for row in rows:
                    if verify_list_guard(row, functions, register_sites, cursors):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": row["gate"]["address"], "expected": "empty callback list guard",
                                                     "target": row["entry"]})
            if "global_list_guards" in bodies:
                rows = bodies["global_list_guards"]
                totals = checks["global_list_guards"] = {"checked": len(rows), "matched": 0}
                functions = {body["entry"]: body for body in bodies["functions"]}
                for row in rows:
                    if verify_global_list_guard(row, functions, register_sites):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": row["gate"]["address"], "expected": "published empty list guard",
                                                     "target": row["entry"]})
            if "queue_receive_guards" in bodies:
                rows = bodies["queue_receive_guards"]
                totals = checks["queue_receive_guards"] = {"checked": len(rows), "matched": 0}
                functions = {body["entry"]: body for body in bodies["functions"]}
                for row in rows:
                    if verify_queue_guard(row, functions, register_sites, initial):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": row["gate"]["address"], "expected": "empty queue return guard",
                                                     "target": row["entry"]})
            if "stack_contexts" in bodies:
                contexts = bodies["stack_contexts"]
                totals = {"checked": len(contexts), "matched": 0}
                checks["stack_contexts"] = totals
                for row in contexts:
                    if verify_stack_context(row):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": row["branch"]["address"],
                                                     "expected": "stack context transfer", "target": row["entry"]})
            if "stack_builders" in bodies:
                builders = bodies["stack_builders"]
                transfers = {row["branch"]["address"]: row for row in bodies["stack_contexts"]}
                totals = {"checked": len(builders), "matched": 0}
                checks["stack_builders"] = totals
                for row in builders:
                    if verify_stack_builder(row, transfers):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": row["entry"], "expected": "initial stack frame",
                                                     "target": row["glue_transfer"]})
            if "stack_task_entries" in bodies:
                tasks = bodies["stack_task_entries"]
                totals = checks["stack_task_entries"] = {"checked": len(tasks), "matched": 0}
                functions = {row["entry"]: row for row in bodies["functions"]}
                builders = {row["entry"]: row for row in bodies.get("stack_builders", ())}
                forwards = {row["branch"]["address"]: row for row in bodies.get("register_branches", ())}
                for row in tasks:
                    if verify_task_entry(row, builders, forwards, functions):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": row["forward"], "expected": "task entry from initial frame",
                                                     "target": row["target"]})
            if "saved_stack_frames" in bodies:
                saved = bodies["saved_stack_frames"]
                totals = checks["saved_stack_frames"] = {"checked": len(saved), "matched": 0}
                functions = {row["entry"]: row for row in bodies["functions"]}
                transfers = {row["branch"]["address"]: row for row in bodies.get("stack_contexts", ())}
                for row in saved:
                    if verify_saved_frame(row, transfers, functions):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": row["entry"], "expected": "saved task continuation frame"})
            if "register_branches" in bodies:
                branches = bodies["register_branches"]
                totals = {"checked": len(branches), "matched": 0}
                checks["register_branches"] = totals
                b3_entries = entry_links(report, bodies["functions"])
                functions = {body["entry"]: body for body in bodies["functions"]}
                tables = checks["table_initializers"] = {"checked": 0, "matched": 0}
                loops = {loop["start"]["address"]: loop for loop in bodies.get("software_loops", {}).get("loops", ())}
                with elf_path.open("rb") as stream:
                    writable = writable_ranges(ELFFile(stream))
                for row in branches:
                    if verify_register_branch(row, entries, b3_entries, initial, functions):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": row["branch"]["address"],
                                                     "expected": row["kind"], "target": row["target"] or row["entry"]})
                    for context in row.get("table_initializers", ()):
                        tables["checked"] += 1
                        if verify_table_initializer(row, context, functions, loops, writable):
                            tables["matched"] += 1
                        else:
                            checks["mismatches"].append({"address": row["branch"]["address"],
                                                         "expected": "callback table initializer", "target": context["entry"]})
                dispatches = bodies.get("interrupt_dispatches", ())
                if dispatches:
                    totals = checks["interrupt_dispatches"] = {"checked": len(dispatches), "matched": 0}
                    forwards = {row["branch"]["address"]: row for row in branches if row.get("table_initializers")}
                    call_sites = {call["address"]: {**call, "target": item["address"]}
                                  for item in report["candidates"] for call in item["call_sites"]}
                    for row in dispatches:
                        if verify_interrupt_dispatch(row, forwards, functions, call_sites, vectors):
                            totals["matched"] += 1
                        else:
                            checks["mismatches"].append({"address": row["forward"], "expected": "interrupt selector route",
                                                         "target": row["istp"]})
            if "indirect_tails" in bodies:
                tails = bodies["indirect_tails"]
                totals = {"checked": len(tails), "matched": 0}
                checks["indirect_tails"] = totals
                functions = {body["entry"]: body for body in bodies["functions"]}
                cursors = {row["address"]: row for row in bodies.get("cursor_callback_calls", ())}
                for row in tails:
                    if verify_indirect_tail(row) and verify_tail_contexts(row, functions, cursors, initial):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": row["branch"]["address"],
                                                     "expected": "indirect tail restore", "target": row["entry"]})
            if "callback_tables" in bodies:
                totals = {"checked": 0, "matched": 0}
                checks["callback_tables"] = totals

                def check_table(ok, address, kind, target):
                    totals["checked"] += 1
                    if ok:
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": address, "expected": kind, "target": target})

                for row in bodies["callback_tables"]:
                    call = register_sites.get(row["address"])
                    load = row["load"]
                    check_table(call and load["kind"] == "load" and load["width"] == 4
                                and dispatch_extent(load) == (row["base"], row["count"], row["stride"])
                                and verify_registry_value(load, call["target_register"]),
                                row["address"], "callback slot load", row["base"])
                    for registration in row["registrations"]:
                        check_table(verify_callback_table_registration(row, registration),
                                    registration["store"]["address"], "callback slot store", row["base"])
                        for context in registration["contexts"]:
                            check_table(verify_callback_table_context(row, registration, context),
                                        context["caller"]["address"], "callback slot context", context["slot"])
            if "registry_callbacks" in bodies:
                totals = {"checked": 0, "matched": 0}
                checks["registry_callbacks"] = totals
                for row in bodies["registry_callbacks"]:
                    call = register_sites.get(row["address"])
                    load = row["load"]
                    totals["checked"] += 1
                    if (call and load["kind"] == load["base"]["kind"] == "load"
                            and field_offset(load) == row["field_offset"] and fixed_table(load["base"]) == row["table"]
                            and verify_registry_value(load, call["target_register"])):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": row["address"], "expected": "registry callback load",
                                                     "target": row["table"]})
                    for registration in row["registrations"]:
                        field, publish = registration["field"], registration["publish"]
                        totals["checked"] += 1
                        memory = publish["memory"]
                        if (field_offset(field["memory"]) == row["field_offset"] and fixed_table(memory) == row["table"]
                                and field["memory"]["base"]["register"] == publish["object"]["register"]
                                and field["value"]["base"]["register"] == memory["index"]["base"]["register"]
                                and verify_registry_value(field["value"], field["source_register"])
                                and verify_registry_memory(field["memory"], field["store"], field["source_register"], False)
                                and verify_registry_value(publish["object"], publish["source_register"])
                                and verify_registry_memory(publish["memory"], publish["store"],
                                                           publish["source_register"], False)):
                            totals["matched"] += 1
                        else:
                            checks["mismatches"].append({"address": field["store"]["address"],
                                                         "expected": "registry constructor stores", "target": row["table"]})
                        for context in registration["contexts"]:
                            totals["checked"] += 1
                            if verify_registration_context(row, registration, context):
                                totals["matched"] += 1
                            else:
                                checks["mismatches"].append({"address": context["caller"]["address"],
                                                             "expected": "registry caller context",
                                                             "target": context["callback"]["word"]})
            if "pointer_slots" in bodies:
                writes = {(write["address"], write["address_written"]): write for slot in bodies["pointer_slots"]
                          for write in slot["writes"]}
                totals = {"checked": len(writes), "matched": 0}
                checks["pointer_slot_writes"] = totals
                for write in writes.values():
                    if verify_slot_write(write):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": write["address"], "expected": "fixed slot store",
                                                     "target": write["address_written"]})
                loads = checks["pointer_slot_path_loads"] = {"checked": 0, "matched": 0}
                snapshots = checks["pointer_slot_startup"] = {"checked": 0, "matched": 0}
                calls = {(body["entry"], edge["address"]) for body in bodies["functions"]
                         for edge in body["transfers"] if edge["kind"] == "call" and edge["target"] is None}
                for row in bodies["pointer_slots"]:
                    slot = row["slot"]
                    for proof in row.get("path_loads", ()):
                        address = proof["address"]
                        call = register_sites.get(address)
                        loads["checked"] += 1
                        if (call and "target_load" not in call and address in row["call_sites"]
                                and (proof["entry"], address) in calls and proof["slot"] == slot
                                and verify_path_slot_loads(proof, slot, call["target_register"])):
                            loads["matched"] += 1
                        else:
                            checks["mismatches"].append({"address": address, "expected": "fixed slot path load", "target": slot})
                    if "startup" in row:
                        snapshots["checked"] += 1
                        word = startup_word(slot, initial)
                        if word and word["word"] in entries and ida_ua.decode_insn(insn, word["word"]):
                            word["target"] = word["word"]
                        if word == row["startup"]:
                            snapshots["matched"] += 1
                        else:
                            checks["mismatches"].append({"address": slot, "expected": "executed ROM slot value",
                                                         "target": row["startup"]["word"]})
            if "callback_contexts" in bodies or "stack_callback_calls" in bodies:
                caller_sites = {site["address"]: site for candidate in report["candidates"]
                                for site in candidate["call_sites"] if site["mnemonic"] == "CALLP"}
                call_edges = {(body["entry"], edge["address"], edge["target"]) for body in bodies["functions"]
                              for edge in body["transfers"] if edge["kind"] == "call"}
                for key in ("callback_contexts", "stack_callback_calls"):
                    if key not in bodies:
                        continue
                    totals = checks[key] = {"checked": 0, "matched": 0}
                    for row in bodies[key]:
                        call = register_sites.get(row["address"])
                        stack = key == "stack_callback_calls"
                        register = row["store"]["source_register"] if stack else row["register"]
                        layout_ok = call and (verify_stack_callback(row, call) if stack else call["target_register"] == register)
                        for context in row["contexts"]:
                            totals["checked"] += 1
                            steps = context.get("steps", [{**row, **context}])
                            if (layout_ok and steps and register == steps[-1]["register"]
                                    and row["entry"] == steps[-1]["entry"]
                                    and all(verify_callback_step(step, previous, context["target"], caller_sites, call_edges)
                                            for previous, step in zip([None, *steps], steps))
                                    and ida_ua.decode_insn(insn, context["target"])):
                                totals["matched"] += 1
                            else:
                                checks["mismatches"].append({"address": row["address"], "expected": key,
                                                             "target": context["target"]})
            rom = bodies.get("rom_dispatches", ())
            if rom:
                indexed_calls = {row["address"]: row for row in report.get("unresolved_register_calls", ())}
                totals = {"checked": 0, "matched": 0}
                checks["rom_dispatch_evidence"] = totals
                for trace in rom:
                    if trace["status"] != "proved":
                        continue
                    for branch in trace["branches"]:
                        totals["checked"] += 1
                        if decodes_call(branch, branch["mnemonic"], branch["target"]):
                            totals["matched"] += 1
                        else:
                            checks["mismatches"].append({"address": branch["address"], "expected": "ROM trace branch",
                                                         "target": branch["target"]})
                    for call in trace["invocations"]:
                        totals["checked"] += 1
                        selector = call["selector_load"]
                        origin = indexed_calls.get(call["site"], {}).get("target_origin")
                        raw_index = ida_bytes.get_bytes(call["record"], 1)
                        raw_target = ida_bytes.get_bytes(call["slot"], 4)
                        if (origin and selector["mnemonic"] in {"LDB", "LDBU"}
                                and decode(selector, selector["mnemonic"])
                                and is_register(insn.ops[1], origin["index_register"])
                                and call["target_load"]["address"] == origin["address"]
                                and raw_index == bytes([call["handler_index"]])
                                and raw_target == call["target"].to_bytes(4, "little")):
                            totals["matched"] += 1
                        else:
                            checks["mismatches"].append({"address": call["site"], "expected": "ROM handler trace",
                                                         "target": call["target"]})
            sites = {(row["address"], row["target"], row["link_site"], row["return_address"]): row
                     for body in bodies["functions"] for row in body["path_calls"]}
            totals = {"checked": len(sites), "matched": 0}
            checks["path_calls"] = totals
            for site in sites.values():
                target = site["target"]
                if target is None:
                    branch_ok = (decode(site, site["mnemonic"])
                                 and is_register(insn.ops[0], site["target_register"]))
                else:
                    branch_ok = decodes_call(site, site["mnemonic"], target)
                link = {"address": site["link_site"], "size": site["link_size"]}
                if branch_ok and decodes_call(link, "ADDKPC", site["return_address"], "B3"):
                    totals["matched"] += 1
                else:
                    checks["mismatches"].append({"address": site["address"], "expected": "path call and B3 link",
                                                 "target": target if target is not None else site["return_address"]})
            if "adjacent_control_leaves" in bodies:
                rows = bodies["adjacent_control_leaves"]
                totals = checks["adjacent_control_leaves"] = {"checked": len(rows), "matched": 0}
                functions = {body["entry"]: body for body in bodies["functions"]}
                direct_targets = {candidate["address"] for candidate in report["candidates"]}
                for row in rows:
                    if verify_adjacent_control_leaf(row, functions, direct_targets):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": row["entry"], "expected": "adjacent control-register leaf"})
            if "interior_address_references" in bodies:
                rows = bodies["interior_address_references"]
                totals = checks["interior_address_references"] = {"checked": len(rows), "matched": 0}
                functions = {body["entry"]: body for body in bodies["functions"]}
                references = {ref["address"] for ref in report.get("entry_evidence", ()) if ref["kind"] == "address_reference"}
                for row in rows:
                    if verify_interior_reference(row, functions, references):
                        totals["matched"] += 1
                    else:
                        checks["mismatches"].append({"address": row["address"], "expected": "interior return-delay reference",
                                                     "target": row["owner"]})
            skips = {(row["branch"], row["size"]) for body in bodies["functions"]
                     for row in body.get("skipped_layout", ())}
            totals = {"checked": len(skips), "matched": 0}
            checks["skip_branches"] = totals
            for address, size in sorted(skips):
                if (decode({"address": address, "size": size}, "BNOP")
                        and insn.ops[1].type == ida_ua.o_imm and insn.ops[1].value >= 5):
                    totals["matched"] += 1
                else:
                    checks["mismatches"].append({"address": address, "expected": "full-delay BNOP",
                                                 "target": address})
            loops = bodies.get("software_loops")
            if loops is not None:
                controls, timing = [], []
                counts = checks["software_loop_counts"] = {"checked": 0, "matched": 0}
                for loop in loops["loops"]:
                    controls.append(loop["start"])
                    if count := loop.get("count"):
                        counts["checked"] += 1
                        start, write, value = loop["start"], count["write"], count["value"]
                        if (count["iterations"] == counted_iterations(start["mnemonic"], start["ii"], value["value"])
                                and verify_constant(value, value["register"])
                                and decode(write, "MVC") and is_register(insn.ops[0], value["register"])
                                and is_register(insn.ops[1], "ILC") and verify_predicate(write, "")):
                            counts["matched"] += 1
                        else:
                            checks["mismatches"].append({"address": start["address"], "expected": "software loop count",
                                                         "target": write["address"]})
                    if "kernel" in loop:
                        controls.append(loop["kernel"])
                    controls.extend(loop["post_masks"])
                    for packet in loop["packets"]:
                        if "mask" in packet:
                            controls.append(packet["mask"])
                        timing.extend(packet.get("timing", ()))
                for name, sites, verify in (("software_loop_controls", controls, verify_loop_marker),
                                            ("software_loop_timing", timing, verify_loop_timing)):
                    checked = {"checked": len(sites), "matched": 0}
                    checks[name] = checked
                    for site in sites:
                        if verify(site):
                            checked["matched"] += 1
                        else:
                            checks["mismatches"].append({"address": site["address"], "expected": name,
                                                         "target": site["address"]})
        switches = report.get("switch")
        if switches is not None:
            raw = b"".join(value.to_bytes(4, "little") for value in switches["words"])
            raw += bytes.fromhex(switches["trailing_bytes"])
            same_section = ida_bytes.get_bytes(switches["address"], len(raw)) == raw
            totals = {"section_matches": same_section, "dispatches": len(switches["dispatches"]), "matched": 0}
            checks["switch"] = totals
            if not same_section:
                checks["mismatches"].append({"address": switches["address"], "expected": ".switch bytes",
                                             "target": switches["address"]})
            for row in switches["dispatches"]:
                guard, load, jump = (row[key] for key in ("guard", "load", "jump"))
                add = row.get("address_add")
                if add:
                    valid_add = (decode(add, "ADD") and is_register(insn.ops[2], add["pointer_register"])
                                 and ((is_register(insn.ops[0], row["base_register"])
                                       and is_register(insn.ops[1], add["offset_register"]))
                                      or (is_register(insn.ops[1], row["base_register"])
                                          and is_register(insn.ops[0], add["offset_register"]))))
                    valid_load = (decode(load, "LDW") and insn.ops[0].type == ida_ua.o_displ
                                  and insn.ops[0].addr == 0
                                  and ida_idp.get_reg_name(insn.ops[0].reg, 4).upper() == add["pointer_register"]
                                  and is_register(insn.ops[1], row["target_register"]))
                else:
                    valid_add = True
                    valid_load = (decode(load, "LDW") and insn.ops[0].type == ida_ua.o_phrase
                                  and ida_idp.get_reg_name(insn.ops[0].reg, 4).upper() == row["base_register"]
                                  and ida_idp.get_reg_name(insn.ops[0].specflag1, 4).upper() == row["index_register"]
                                  and is_register(insn.ops[1], row["target_register"]))
                path = row.get("path")
                if path:
                    valid_range = (verify_switch_extract(path)
                                   and all(decodes_call(branch, branch["mnemonic"], branch["target"])
                                           for branch in path["branches"]))
                else:
                    compare = row["compare"]
                    valid_range = decode(compare, compare["mnemonic"])
                matches = (
                    valid_add and valid_load
                    and verify_address_pair({"sequence": row["base_definition"], "address": row["table"],
                                         "register": row["base_register"]}, executable=False) is None
                    and valid_range
                    and decodes_call(guard, guard["mnemonic"], guard.get("target", row["default"]))
                    and decode(jump, jump["mnemonic"]) and is_register(insn.ops[0], row["target_register"])
                    and ida_bytes.get_bytes(row["table"], 4 * len(row["targets"]))
                    == b"".join(target.to_bytes(4, "little") for target in row["targets"])
                )
                if matches:
                    totals["matched"] += 1
                else:
                    checks["mismatches"].append({"address": jump["address"], "expected": "switch dispatch",
                                                 "target": row["table"]})
        for evidence in (*report.get("entry_evidence", ()), *(bodies or {}).get("traversed_tail_wrappers", ())):
            kind, target = evidence["kind"], evidence["address"]
            totals = checks["entry_evidence"].setdefault(kind, {"checked": 0, "matched": 0})
            totals["checked"] += 1
            if kind == "register_jump":
                mismatch = verify_jump(evidence)
            elif kind == "address_reference":
                mismatch = verify_address_pair(evidence)
            elif kind == "scheduled_address_reference":
                mismatch = verify_scheduled_reference(evidence)
            elif kind == "cinit_handler":
                pointer = evidence["pointer"]
                raw = ida_bytes.get_bytes(pointer, 4)
                mismatch = (None if raw and int.from_bytes(raw, "little") == target
                            and ida_ua.decode_insn(insn, target) else pointer)
            elif kind == "tail_wrapper":
                branch = evidence["branch"]
                mismatch = None if decodes_call(branch, branch["mnemonic"], target) else branch["address"]
                if mismatch is None:
                    for site in evidence["delay_sites"]:
                        if (not decode(site, site["mnemonic"])
                                or (site["mnemonic"] != "NOP" and is_register(insn.ops[1], "B3"))):
                            mismatch = site["address"]
                            break
            elif kind == "tail_stack_restore":
                branch = evidence["branch"]
                restore = evidence["restore"]
                delay = evidence["delay"]
                mismatch = None
                if not decodes_call(branch, branch["mnemonic"], target):
                    mismatch = branch["address"]
                elif branch["mnemonic"] == "BNOP" and (insn.ops[1].type != ida_ua.o_imm or insn.ops[1].value):
                    mismatch = branch["address"]
                elif (not decode(restore, "LDW") or not is_register(insn.ops[1], "B3")
                      or insn.ops[0].type != ida_ua.o_displ or insn.ops[0].addr != restore["displacement"]
                      or ida_idp.get_reg_name(insn.ops[0].reg, 4).upper() != "B15"):
                    mismatch = restore["address"]
                elif not decode(delay, "NOP") or insn.ops[0].type != ida_ua.o_imm or insn.ops[0].value != 4:
                    mismatch = delay["address"]
            elif kind == "elf_entry":
                mismatch = (None if ida_ida.inf_get_start_ea() == target
                            and ida_ua.decode_insn(insn, target) else target)
            elif kind == "interrupt_vector":
                mismatch = None if target in vectors else target
            else:
                raise ValueError(f"unknown entry evidence: {kind}")
            if mismatch is None:
                totals["matched"] += 1
            else:
                checks["mismatches"].append({"address": mismatch, "expected": kind, "target": target})
        return checks


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("candidates", type=Path)
    parser.add_argument("--ida-dir", type=Path, required=True, help="IDA directory containing the IDALib library")
    parser.add_argument("--bodies", type=Path, help="also verify call/link instructions found during body traversal")
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args()
    elf_path = args.elf.resolve()
    output = args.output.resolve() if args.output else None
    configure_idalib(args.ida_dir)

    try:
        report = json.loads(args.candidates.read_text(encoding="utf-8"))
        if sha256(elf_path) != report["input_sha256"]:
            raise ValueError("candidate report belongs to a different input ELF")
        bodies = json.loads(args.bodies.read_text(encoding="utf-8")) if args.bodies else None
        checks = check_sites(report, elf_path, bodies)
        if output:
            output.write_text(json.dumps(checks, indent=2) + "\n", encoding="utf-8")
    except (ImportError, OSError, ValueError, RuntimeError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    for mnemonic, totals in sorted(checks["sites"].items()):
        print(f"IDA {mnemonic}: {totals['matched']}/{totals['checked']} sites matched")
    for kind, totals in sorted(checks["entry_evidence"].items()):
        print(f"IDA {kind}: {totals['matched']}/{totals['checked']} records matched")
    loads = checks["unresolved_pointer_loads"]
    if loads["checked"]:
        print(f"IDA unresolved pointer-load instructions: {loads['matched']}/{loads['checked']} matched")
    register_calls = checks["unresolved_register_calls"]
    if register_calls["checked"]:
        print(f"IDA unresolved register calls: {register_calls['matched']}/{register_calls['checked']} matched")
    if "path_calls" in checks:
        paths = checks["path_calls"]
        print(f"IDA calls found during body traversal: {paths['matched']}/{paths['checked']} matched")
        skips = checks["skip_branches"]
        print(f"IDA branches with explained layout skips: {skips['matched']}/{skips['checked']} matched")
    for name in ("software_loop_controls", "software_loop_timing"):
        if name in checks:
            totals = checks[name]
            print(f"IDA {name.replace('_', ' ')}: {totals['matched']}/{totals['checked']} matched")
    if "rom_dispatch_evidence" in checks:
        totals = checks["rom_dispatch_evidence"]
        print(f"IDA ROM dispatch evidence: {totals['matched']}/{totals['checked']} matched")
    for name in ("pointer_slot_writes", "pointer_slot_path_loads", "pointer_slot_startup",
                 "callback_contexts", "stack_callback_calls", "registry_callbacks", "callback_tables", "indirect_tails",
                 "register_branches", "stack_contexts", "stack_builders", "stack_task_entries", "saved_stack_frames",
                 "software_loop_counts", "table_initializers", "interrupt_installations", "interrupt_dispatches",
                 "constant_calls", "unreachable_calls", "loaded_call_slots", "startup_guards", "startup_paths",
                 "startup_calls", "returned_callback_calls", "cursor_callback_calls", "guarded_parameter_stores",
                 "indexed_null_guards", "list_null_guards", "global_list_guards", "queue_receive_guards",
                 "adjacent_control_leaves", "interior_address_references"):
        if name in checks:
            totals = checks[name]
            print(f"IDA {name.replace('_', ' ')}: {totals['matched']}/{totals['checked']} matched")
    switch = checks.get("switch")
    if switch:
        print(f"IDA switch: {switch['matched']}/{switch['dispatches']} dispatches, "
              f"section bytes match={switch['section_matches']}")
    for mismatch in checks["mismatches"][:10]:
        print(f"Mismatch at {mismatch['address']:#x}: expected {mismatch['expected']} {mismatch['target']:#x}")
    return 1 if checks["mismatches"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
