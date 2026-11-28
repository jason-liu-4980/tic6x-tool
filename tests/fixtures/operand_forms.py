#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Build C66x assembly specimens for operand forms absent from the base fixtures."""

import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tic6x_tool.backends.ida_verify import configure_idalib
from tic6x_tool.disasm.audit import audit
from tic6x_tool.disasm.operands import listing_operands, word_or_name


REGISTER_GROUP = re.compile(r"[AB]\d+(?::[AB]\d+)*")
RELOCATED_OPERANDS = {"B", "BNOP", "CALLP", "BDEC", "BPOS", "ADDKPC"}


def operand_role(value):
    if isinstance(value, int):
        return "immediate"
    if isinstance(value, str):
        if REGISTER_GROUP.fullmatch(value):
            return "/".join(register[0] + (".high" if int(register[1:]) >= 16 else ".low")
                            for register in value.split(":"))
        return value
    mode, base, offset = value
    prefix = f"memory.{mode}." + ("stack" if base == "B15" else base[0]) + "."
    if isinstance(offset, int):
        return prefix + "immediate"
    index, scale = offset
    return prefix + index[0] + f".scale{scale}"


def instruction_form(row):
    mnemonic = row["mnemonic"].upper()
    operands = listing_operands(mnemonic, row["operands"])
    if operands is None:
        raise ValueError(f"cannot classify operands of {mnemonic} {row['operands']}")
    width = int(row["width"]) if "width" in row else len(row["bytes"]) * 4
    return mnemonic, width, row["unit"].upper(), tuple(map(operand_role, operands))


def read_forms(path):
    forms = {}
    with path.open(newline="", encoding="utf-8") as stream:
        rows = csv.DictReader((line for line in stream if not line.startswith("#")), delimiter="\t")
        for row in rows:
            if row.get("kind", "instruction") == "instruction":
                forms.setdefault(instruction_form(row), row)
    if not forms:
        raise ValueError(f"no operand forms in {path}")
    return forms


def relative_operand(mnemonic, operands):
    return mnemonic in RELOCATED_OPERANDS and bool(operands) and isinstance(operands[0], int)


def specimen_source(index, form, row):
    label = f"operand_form_{index}"
    mnemonic, width, unit, _ = form
    operands = row["operands"]
    parts = [part.strip() for part in operands.split(",")]
    if relative_operand(mnemonic, [word_or_name(parts[0].upper())]):
        parts[0] = f"{label}_target"
        operands = ",".join(parts)
    predicate = "".join(row["predicate"].split())
    lines = [f'    .sect ".text:{label}"', "    .align 32", f"    .global {label},{label}_end", f"{label}:"]
    if width == 32:
        lines.append("    .nocmp")
    lines.append(f"{label}_target:")
    for _ in range(8 if width == 16 else 1):
        lines.extend((f"    {predicate} {mnemonic} {unit} {operands}", "    NOP 4" if width == 16 else "    NOP 8"))
    lines.append(f"{label}_end:")
    return lines


def build_specimens(cgt, output, missing):
    source = output / "operand_forms.asm"
    lines = [line for index, (form, row) in enumerate(missing) for line in specimen_source(index, form, row)]
    source.write_text("\n".join(lines) + "\n", encoding="utf-8")
    compiler = str(cgt / "bin/cl6x")
    layout = str(Path(__file__).with_name("layout.cmd"))
    commands = [
        [compiler, "-mv6600", "--abi=eabi", "-O3", "-c", source.name],
        [compiler, "-mv6600", "-z", "--entry_point=operand_form_0", "--unused_section_elimination=off",
         "--output_file=operand_forms.elf", "operand_forms.obj", layout],
        [str(cgt / "bin/strip6x"), "-p", "operand_forms.elf", "-o", "operand_forms.strip.elf"],
    ]
    log_path = output / "build.log"
    with log_path.open("w", encoding="utf-8") as log:
        for command in commands:
            try:
                subprocess.run(command, cwd=output, stdout=log, stderr=subprocess.STDOUT, check=True)
            except subprocess.CalledProcessError as error:
                raise ValueError(f"{Path(command[0]).name} failed, see {log_path}") from error


def specimen_coverage(output, missing):
    with (output / "operand_forms.elf").open("rb") as stream:
        elf = ELFFile(stream)
        symbols = {symbol.name: symbol["st_value"] for symbol in elf.get_section_by_name(".symtab").iter_symbols()}
    with (output / "listing.tsv").open(newline="", encoding="utf-8") as stream:
        rows = [row for row in csv.DictReader(stream, delimiter="\t") if row["kind"] == "instruction"]
    by_address = {int(row["address"], 16): row for row in rows}
    covered = []
    for index, (form, source) in enumerate(missing):
        label = f"operand_form_{index}"
        start, end = symbols[label], symbols[f"{label}_end"]
        mnemonic = form[0]
        expected = listing_operands(mnemonic, source["operands"])
        target = symbols[f"{label}_target"] if relative_operand(mnemonic, expected) else None
        if target is not None:
            expected[0] = target
        predicate = "".join(source["predicate"].upper().split())
        matches = []
        for address in range(start, end, 2):
            if (row := by_address.get(address)) and instruction_form(row) == form:
                if (listing_operands(mnemonic, row["operands"]) == expected
                        and "".join(row["predicate"].upper().split()) == predicate):
                    matches.append(address)
        covered.append({"label": label, "start": start, "end": end, "form": form, "matching_sites": matches,
                        **({"relocated_target": target} if target is not None else {})})
    return covered


def run(manifest, references, covered_paths, cgt, ida, output):
    required = read_forms(manifest)
    for path in references:
        for form, row in read_forms(path).items():
            required.setdefault(form, row)
    covered = {form for path in covered_paths for form in read_forms(path)}
    missing = [(form, required[form]) for form in sorted(required.keys() - covered)]
    output.mkdir(parents=True, exist_ok=True)
    revision = subprocess.check_output([str(cgt / "bin/cl6x"), "--compiler_revision"], text=True).strip()
    probes = []
    instructions = 0
    elf_sha256 = None
    if missing:
        build_specimens(cgt, output, missing)
        configure_idalib(ida)
        with (output / "listing.tsv").open("w", newline="", encoding="utf-8") as stream:
            decoded = audit(output / "operand_forms.strip.elf", str(cgt / "bin/dis6x"),
                            csv.writer(stream, delimiter="\t"), str(cgt / "bin/cl6x"))
        (output / "decode.json").write_text(json.dumps(decoded, indent=2) + "\n", encoding="utf-8")
        if decoded["issues"] or any(section.get("data_rows", 0) for section in decoded["sections"]):
            raise ValueError(f"generated specimens have unverified instructions, see {output / 'decode.json'}")
        instructions = decoded["instructions"]
        elf_sha256 = decoded["input_sha256"]
        probes = specimen_coverage(output, missing)
    gaps = [row for row in probes if not row["matching_sites"]]
    result = {"compiler_version": revision,
              "manifest": str(manifest), "manifest_sha256": hashlib.sha256(manifest.read_bytes()).hexdigest(),
              "references": [{"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}
                             for path in references],
              "form_fields": ["mnemonic", "width", "unit", "operand_roles"],
              "required": len(required), "base_matched": len(required.keys() & covered),
              "generated": len(probes), "generated_matched": len(probes) - len(gaps), "instructions": instructions,
              "generated_elf_sha256": elf_sha256,
              "matched": len(required) - len(gaps), "missing": gaps, "specimens": probes}
    (output / "coverage.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if gaps:
        raise ValueError(f"{len(gaps)} operand forms missing from their generated specimens, see {output / 'coverage.json'}")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path, help="TSV of required assembly forms")
    parser.add_argument("--reference", type=Path, action="append", default=[], help="also cover forms from a firmware listing")
    parser.add_argument("--covered", type=Path, action="append", default=[], help="forms already covered by a base fixture listing")
    parser.add_argument("--cgt", type=Path, required=True)
    parser.add_argument("--ida-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="write source, ELF, listing, and coverage report here")
    args = parser.parse_args()
    try:
        result = run(args.manifest.resolve(), [path.resolve() for path in args.reference],
                     [path.resolve() for path in args.covered], args.cgt.resolve(), args.ida_dir.resolve(), args.output.resolve())
    except (ELFError, ImportError, OSError, RuntimeError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"{parser.prog}: {error}\n")
    print(f"Operand forms: {result['matched']}/{result['required']} covered, "
          f"{result['generated_matched']}/{result['generated']} generated specimens matched within their own ranges; "
          f"CGT {result['compiler_version']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
