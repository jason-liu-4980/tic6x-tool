#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Account for executable ELF bytes and compare TI and IDALib instruction decoding."""

import argparse
import csv
import json
import re
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from tic6x_tool.analysis.candidates import INSTRUCTION, disassemble, executable_sections, sha256
from tic6x_tool.disasm.checks import (compact_dx2op, compact_predicated_bnop, compact_s3i, equivalent_alias,
                           compact_slot, native_operands, packet_continues, wide_alu_roundtrip)
from tic6x_tool.disasm.operands import ida_functional_unit, ida_operands, listing_operands, match_operands, predicate_text
from tic6x_tool.backends.ida_verify import configure_idalib, temporary_database
from tic6x_tool.analysis.software_loops import KERNELS, STARTS

SECTION = re.compile(r'^\s*\.sect\s+"([^"]+)"\s*$')


def check_packet_bits(instructions, headers, issues):
    previous_end = previous_p = None
    checked = Counter()
    for address, raw, _, _, parallel, _, _, _ in instructions:
        header = headers.get((address & ~31) + 28, 0)
        compact = compact_slot(header, address)
        if compact != (len(raw) == 2):
            issues.append({"kind": "packet_instruction_width", "address": address, "size": len(raw)})
        follows = previous_end == address or (previous_end in headers and previous_end + 4 == address)
        expected = bool(previous_p) if follows else False
        if previous_p and not follows:
            issues.append({"kind": "unterminated_execute_packet", "address": previous_end})
        if bool(parallel) != expected:
            issues.append({"kind": "execute_packet_bit", "address": address, "listing_parallel": parallel,
                           "encoding_parallel": expected})
        elif compact == (len(raw) == 2):
            checked["compact" if compact else "wide"] += 1
        previous_p = packet_continues(raw[0], len(raw), header, address)
        previous_end = address + len(raw)
    if previous_p:
        issues.append({"kind": "unterminated_execute_packet", "address": previous_end})
    return checked


def audit(elf_path, dis6x, listing=None, cl6x=None, *, use_ida=True):
    with elf_path.open("rb") as stream:
        sections = executable_sections(ELFFile(stream))
    output = disassemble(elf_path, dis6x)
    by_name = defaultdict(list)
    stats = {}
    cursors = {}
    for (name, start), raw in sections.items():
        by_name[name].append((start, raw))
        stats[name, start] = Counter(elf_bytes=len(raw))
        cursors[name, start] = start

    issues = []
    verified = []
    instructions = []
    headers = {}
    ii = None
    if listing:
        listing.writerow(("section", "address", "kind", "bytes", "mnemonic", "unit",
                          "parallel", "predicate", "operands"))
    name = None
    for line in output.splitlines():
        section = SECTION.fullmatch(line)
        if section:
            name = section[1]
            ii = None
            continue
        if name not in by_name:
            continue
        match = INSTRUCTION.fullmatch(line)
        if not match:
            continue
        address = int(match[1], 16)
        size = len(match[2]) // 2
        entry = next(((start, raw) for start, raw in by_name[name]
                      if start <= address < start + len(raw)), None)
        if entry is None:
            issues.append({"kind": "outside_section", "section": name, "address": address, "size": size})
            continue
        start, raw = entry
        key = name, start
        cursor = cursors[key]
        if address < cursor:
            issues.append({"kind": "overlap", "section": name, "address": address, "size": size})
            continue
        if address > cursor:
            issues.append({"kind": "gap", "section": name, "address": cursor, "size": address - cursor})
        cursors[key] = address + size

        shown = int(match[2], 16).to_bytes(size, "little")
        if raw[address - start:address - start + size] != shown:
            issues.append({"kind": "elf_bytes", "section": name, "address": address, "size": size})
        mnemonic = match[5].upper()
        unit = (match[6] or "").upper()
        parallel = (match[3] or "").strip()
        predicate = (match[4] or "").strip()
        operands = (match[7] or "").strip()
        if mnemonic == ".FPHEAD":
            kind = "header"
            word = int.from_bytes(shown, "little")
            if len(shown) != 4 or address % 32 != 28 or word >> 28 != 0xe:
                issues.append({"kind": "invalid_fetch_header", "section": name, "address": address})
            if any(word & (3 << (2 * slot)) and not word & (1 << (21 + slot)) for slot in range(7)):
                issues.append({"kind": "unused_header_parallel_bit", "section": name, "address": address})
            headers[address] = word
        elif mnemonic.startswith("."):
            kind = "data"
        else:
            kind = "instruction"
            if mnemonic in STARTS:
                ii = int(operands, 0)
            instructions.append((address, shown, mnemonic, unit, parallel, predicate, operands, ii))
            if mnemonic in KERNELS:
                ii = None
        stats[key][kind + "_rows"] += 1
        stats[key][kind + "_bytes"] += size
        if listing:
            listing.writerow((name, f"{address:#010x}", kind, shown.hex(), mnemonic,
                              unit, parallel, predicate, operands))

    for (name, start), raw in sections.items():
        end = start + len(raw)
        cursor = cursors[name, start]
        if cursor < end:
            issues.append({"kind": "gap", "section": name, "address": cursor, "size": end - cursor})

    by_mnemonic = defaultdict(Counter)
    packets = check_packet_bits(instructions, headers, issues)
    operand_checks = Counter()
    if use_ida:
        with temporary_database(elf_path):
            import ida_bytes
            import ida_idp
            import ida_ua

            insn = ida_ua.insn_t()
            for address, raw, mnemonic, unit, _, predicate, operands, ii in instructions:
                totals = by_mnemonic[mnemonic]
                totals["ti_rows"] += 1
                row = {"address": address, "size": len(raw), "bytes": raw.hex(),
                       "ti_mnemonic": mnemonic, "ti_unit": unit, "ti_predicate": predicate, "ti_operands": operands}
                if ida_bytes.get_bytes(address, len(raw)) != raw:
                    kind = "ida_bytes"
                else:
                    length = ida_ua.decode_insn(insn, address)
                    actual = insn.get_canon_mnem().upper() if length else None
                    row.update(ida_size=length, ida_mnemonic=actual)
                    packet = headers.get((address & ~31) + 28)
                    word = int.from_bytes(raw, "little")
                    if len(raw) == 2 and length in (0, 2) and actual != mnemonic:
                        decoded = None
                        if packet is not None:
                            if predicate:
                                decoded = compact_predicated_bnop(word, packet, address)
                            else:
                                alu = compact_dx2op(word, packet, address) or compact_s3i(word, packet, address)
                                decoded = (*alu, "") if alu else None
                        if decoded and (decoded[0], decoded[1], decoded[2].upper(), decoded[3]) == (
                                mnemonic, unit, operands.upper().replace(" ", ""), "".join(predicate.split())):
                            totals["compact_fields"] += 1
                            operand_checks["opcode_fields"] += 1
                            verified.append({"kind": "compact_fields", **row, "header": packet.to_bytes(4, "little").hex()})
                            continue
                    if length == 0:
                        kind = "ida_undecoded"
                    elif length != len(raw):
                        kind = "ida_width"
                    elif predicate_text(insn.auxpref & 15) != "".join(predicate.upper().split()):
                        kind = "ida_predicate"
                        row["ida_predicate"] = predicate_text(insn.auxpref & 15)
                    elif (native_unit := ida_functional_unit(insn, ida_idp.get_reg_name, mnemonic, word, length == 2)) != unit:
                        kind = "ida_functional_unit"
                        row["ida_unit"] = native_unit
                    elif actual != mnemonic:
                        kind = "ida_mnemonic"
                        operands_ida = native_operands(insn, ida_ua, ida_idp.get_reg_name)
                        row["ida_operands"] = operands_ida
                        if equivalent_alias(mnemonic, operands, actual, operands_ida):
                            totals["operand_alias"] += 1
                            operand_checks["operand_alias"] += 1
                            verified.append({"kind": "operand_alias", **row})
                            continue
                    else:
                        totals["exact"] += 1
                        expected = listing_operands(mnemonic, operands)
                        native = ida_operands(insn, ida_ua, ida_idp.get_reg_name, mnemonic, word, length == 2)
                        if method := match_operands(mnemonic, expected, native, raw, packet, address, ii):
                            operand_checks[method] += 1
                            totals["operand_" + method] += 1
                            continue
                        kind = "ida_operands"
                        row.update(normalized_ti=expected, normalized_ida=native)
                totals[kind] += 1
                issues.append({"kind": kind, **row})
    else:
        for _, _, mnemonic, _, _, _, _, _ in instructions:
            by_mnemonic[mnemonic]["ti_rows"] += 1

    if cl6x and use_ida:
        eligible = {"ida_undecoded", "ida_operands"}
        matched = wide_alu_roundtrip([row for row in issues if row["kind"] in eligible], cl6x)
        unresolved = []
        for row in issues:
            if row["kind"] in eligible and row["address"] in matched:
                totals = by_mnemonic[row["ti_mnemonic"]]
                totals[row["kind"]] -= 1
                totals["assembler_roundtrip"] += 1
                operand_checks["assembler_roundtrip"] += 1
                verified.append({**row, "kind": "assembler_roundtrip"})
            else:
                unresolved.append(row)
        issues = unresolved

    return {
        "input_sha256": sha256(elf_path),
        "sections": [{"name": name, "address": start, **counts} for (name, start), counts in stats.items()],
        "instructions": len(instructions),
        "exact": sum(totals["exact"] for totals in by_mnemonic.values()),
        "operand_checks": dict(operand_checks),
        "packet_checks": dict(packets),
        "verified_differences": verified,
        "mnemonics": dict(sorted(by_mnemonic.items())),
        "issues": issues,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("--backend", default="auto", choices=["auto", "dis6x", "c6xdis"])
    parser.add_argument("--dis6x", default=None)
    parser.add_argument("--c6xdis", default=None)
    parser.add_argument("--isa", default=None, choices=["c66x", "c674x", "c64x+"])
    parser.add_argument("--ida-dir", type=Path, default=None,
                        help="optional IDA directory for IDALib instruction cross-check")
    parser.add_argument("--strict", action="store_true", help="fail on data rows or unresolved decoder differences")
    parser.add_argument("--cl6x", type=Path, help="reassemble full-width ALU instructions with decoder differences")
    parser.add_argument("--listing-out", type=Path, help="write executable-section rows as TSV")
    parser.add_argument("-o", "--output", type=Path, required=True)
    args = parser.parse_args()
    elf_path, output = args.elf.resolve(), args.output.resolve()
    cl6x = str(args.cl6x.resolve()) if args.cl6x else None
    use_ida = args.ida_dir is not None
    if use_ida:
        configure_idalib(args.ida_dir)

    from tic6x_tool.disasm.base import resolve_backend
    try:
        impl = resolve_backend(args.backend, dis6x=args.dis6x, c6xdis=args.c6xdis, isa=args.isa)
        if args.listing_out:
            with args.listing_out.open("w", encoding="utf-8", newline="") as stream:
                report = audit(elf_path, impl, csv.writer(stream, delimiter="\t"), cl6x, use_ida=use_ida)
        else:
            report = audit(elf_path, impl, cl6x=cl6x, use_ida=use_ida)
        output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    except (ImportError, OSError, ValueError, ELFError, RuntimeError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    for section in report["sections"]:
        print(f"{section['name']} {section['address']:#010x}: {section['elf_bytes']} bytes, "
              f"{section.get('instruction_rows', 0)} instructions, "
              f"{section.get('header_rows', 0)} headers, {section.get('data_rows', 0)} data rows")
    if use_ida:
        print(f"IDA exact mnemonic and width: {report['exact']}/{report['instructions']}")
        print(f"Operands, predicates and units verified: {sum(report['operand_checks'].values())}/{report['instructions']}")
    print(f"Execute-packet bits verified: {sum(report['packet_checks'].values())}/{report['instructions']}")
    for kind, count in sorted(Counter(row["kind"] for row in report["verified_differences"]).items()):
        print(f"{kind}: {count} verified")
    issues = Counter(item["kind"] for item in report["issues"])
    for kind, count in sorted(issues.items()):
        print(f"{kind}: {count}")
    structural = {"outside_section", "overlap", "gap", "elf_bytes", "invalid_fetch_header",
                  "packet_instruction_width", "execute_packet_bit", "unterminated_execute_packet", "unused_header_parallel_bit"}
    data_rows = sum(section.get("data_rows", 0) for section in report["sections"])
    return int(bool(structural & issues.keys()) or (args.strict and bool(issues or data_rows)))


if __name__ == "__main__":
    raise SystemExit(main())
