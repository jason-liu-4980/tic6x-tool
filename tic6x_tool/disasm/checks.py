# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Operand equivalence and independent checks for IDALib decode gaps."""

import re
import subprocess
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

WIDE_LOGIC = {"AND", "ANDN", "OR", "XOR"}
OPERAND = r"(?:[AB]\d+(?::[AB]\d+)?|-?(?:0x[0-9a-f]+|\d+))"
OPERANDS = re.compile(rf"{OPERAND}(?:\s*,\s*{OPERAND}){{2}}", re.IGNORECASE)
PAIR_OPERANDS = re.compile(r"[AB]\d+:[AB]\d+\s*,\s*[AB]\d+:[AB]\d+", re.IGNORECASE)
HALF_FLOAT_OPERANDS = re.compile(r"[AB]\d+\s*,\s*[AB]\d+:[AB]\d+", re.IGNORECASE)
COMPLEX_MULTIPLY_OPERANDS = re.compile(r"[AB]\d+:[AB]\d+(?:\s*,\s*[AB]\d+:[AB]\d+){2}", re.IGNORECASE)
PREDICATE = re.compile(r"\[\s*!?[AB][012]\s*\]", re.IGNORECASE)


def native_operands(insn, ua, get_reg_name):
    operands = []
    for index in range(3):
        op = insn.ops[index]
        if op.type == ua.o_imm:
            value = op.value & 0xffffffff
            operands.append(value if value < 0x80000000 else value - 0x100000000)
        elif op.type == ua.o_reg:
            operands.append(get_reg_name(op.reg, 4).upper())
        elif op.type == ua.o_idpspec0 and op.dtype == ua.dt_qword:
            high, low = (get_reg_name(reg, 4).upper() for reg in (op.reg + 1, op.reg))
            operands.append(f"{high}:{low}")
        else:
            return None
    return operands if insn.ops[3].type == ua.o_void else None


def equivalent_alias(ti, operands, native, decoded):
    args = [argument.strip().upper() for argument in operands.split(",")]
    if decoded is None:
        return False
    if (ti, native) == ("SUB", "ADD") and len(args) == 3:
        try:
            amount = int(args[1], 0)
        except ValueError:
            return False
        return decoded == [-amount, args[0], args[2]]
    if (ti, native) == ("ZERO", "SUB") and len(args) == 1:
        return isinstance(decoded[0], str) and decoded[0] == decoded[1] and decoded[2] == args[0]
    return False


def compact_slot(header, address):
    word_index = (address & 31) // 4
    return word_index < 7 and header >> 28 == 0xe and bool(header & (1 << (21 + word_index)))


def packet_continues(word, size, header, address):
    if size == 4:
        return bool(word & 1)
    if size == 2 and compact_slot(header, address):
        return bool(header & (1 << ((address & 31) // 2)))
    return None


def compact_dx2op(word, header, address):
    """Decode Dx2op fields using the C66x ISA appendix and packet header."""
    if not compact_slot(header, address) or word & 0x47e != 0x036:
        return None
    side = word & 1
    cross = (word >> 12) & 1
    bank = 16 if header & (1 << 19) else 0
    local = "AB"[side]
    remote = "AB"[side ^ cross]
    first = bank + (word >> 13)
    second = bank + ((word >> 7) & 7)
    mnemonic = "SUB" if word & 0x800 else "ADD"
    unit = f".D{side + 1}" + ("X" if cross else "")
    operands = f"{local}{first},{remote}{second},{local}{first}"
    return mnemonic, unit, operands


def compact_s2ext(word, header, address):
    """Decode the source omitted by IDALib on C66x S2ext (SPRUGH7 Fig. F-23)."""
    if not compact_slot(header, address) or word & 0x47e != 0x062:
        return None
    opcode = (word >> 11) & 3
    side = "AB"[word & 1]
    bank = 16 if header & (1 << 19) else 0
    source = f"{side}{bank + ((word >> 7) & 7)}"
    destination = f"{side}{bank + (word >> 13)}"
    return ("EXTU" if opcode & 2 else "EXT", source, 24 if opcode & 1 else 16, destination)


def compact_s3i(word, header, address):
    """Decode compact immediate shifts from SPRUGH7 Figure F-18."""
    if not compact_slot(header, address) or header & 0x8000 or word & 0x40e != 0x40a:
        return None
    side = word & 1
    cross = (word >> 12) & 1
    bank = 16 if header & (1 << 19) else 0
    source = f"{'AB'[side ^ cross]}{bank + ((word >> 7) & 7)}"
    destination = f"{'AB'[side]}{bank + ((word >> 4) & 7)}"
    amount = (16, 1, 2, 3, 4, 5, 6, 8)[word >> 13]
    mnemonic = "SHR" if word & 0x800 else "SHL"
    unit = f".S{side + 1}" + ("X" if cross else "")
    return mnemonic, unit, f"{source},{amount:#x},{destination}"


def wide_extract(word):
    """Decode unpredicated, immediate EXT/EXTU (SPRUGH7 §§4.149–150)."""
    fields = wide_extract_fields(word)
    if fields and fields[2] == fields[3]:
        mnemonic, source, shift, _, destination = fields
        return mnemonic, source, shift, destination
    return None


def wide_bitfield(word):
    mnemonic = {0x48: "EXT", 0x08: "EXTU", 0x88: "SET", 0xc8: "CLR"}.get(word & 0xfc)
    left, right = (word >> 13) & 31, (word >> 8) & 31
    if not mnemonic:
        return None
    side = "AB"[(word >> 1) & 1]
    return mnemonic, f"{side}{(word >> 18) & 31}", left, right, f"{side}{(word >> 23) & 31}"


def wide_extract_fields(word):
    fields = wide_bitfield(word) if not word >> 28 else None
    return fields if fields and fields[0] in {"EXT", "EXTU"} else None


def compact_bnop(word, header, address):
    """Decode the immediate Sbs7/Sbu8 and Sbs7c/Sbu8c branch formats."""
    if not compact_slot(header, address) or not header & 0x8000 or word & 0x0e != 0x0a:
        return None
    conditional = bool(word & 0x20)
    if not conditional and word & 0x10:
        return None
    side = word & 1
    if word & 0xc000 == 0xc000:
        offset, delay = (word >> 6) & 0xff, 5
    else:
        offset, delay = (word >> 6) & 0x7f, word >> 13
        if offset & 0x40:
            offset -= 0x80
    target = ((address & ~31) + offset * 2) & 0xffffffff
    predicate = f"[{'!' if word & 0x10 else ''}{'AB'[side]}0]" if conditional else ""
    return "BNOP", f".S{side + 1}", f"{target:#x},{delay}", predicate


def compact_predicated_bnop(word, header, address):
    decoded = compact_bnop(word, header, address)
    return decoded if decoded and decoded[3] else None


def wide_alu_roundtrip(rows, cl6x):
    eligible = [
        row for row in rows if row["size"] == 4
        and re.fullmatch(r"\.[LSM][12]X?", row["ti_unit"])
        and (not row["ti_predicate"] or PREDICATE.fullmatch(row["ti_predicate"]))
        and ((row["ti_mnemonic"] in WIDE_LOGIC | {"SUB", "SHL"} and OPERANDS.fullmatch(row["ti_operands"]))
             or (row["ti_mnemonic"] == "DINTSP" and PAIR_OPERANDS.fullmatch(row["ti_operands"]))
             or (row["ti_mnemonic"] == "DINTHSP" and HALF_FLOAT_OPERANDS.fullmatch(row["ti_operands"]))
             or (row["ti_mnemonic"] == "CMPY32R1" and COMPLEX_MULTIPLY_OPERANDS.fullmatch(row["ti_operands"])))
    ]
    if not eligible:
        return set()

    with tempfile.TemporaryDirectory(prefix="c6x-reassemble-") as directory:
        folder = Path(directory)
        lines = ["    .text"]
        for index, row in enumerate(eligible):
            label = f"probe_{index}"
            operands = " ".join((row["ti_predicate"], row["ti_mnemonic"], row["ti_unit"], row["ti_operands"]))
            lines.extend(("    .align 32", f"    .global {label}", f"{label}:", f"    {operands}"))
        (folder / "wide.asm").write_text("\n".join(lines) + "\n", encoding="utf-8")
        subprocess.run([cl6x, "-mv6600", "--abi=eabi", "-c", "wide.asm"], cwd=folder, check=True)
        with (folder / "wide.obj").open("rb") as stream:
            elf = ELFFile(stream)
            symbols = {sym.name: sym for sym in elf.get_section_by_name(".symtab").iter_symbols()}
            matched = set()
            for index, row in enumerate(eligible):
                symbol = symbols[f"probe_{index}"]
                offset = symbol["st_value"]
                actual = elf.get_section(symbol["st_shndx"]).data()[offset:offset + 4]
                # Bit 0 in the full-width encoding comes from the original execute packet.
                if (len(actual) == 4 and (int.from_bytes(actual, "little") & ~1)
                        == (int.from_bytes(bytes.fromhex(row["bytes"]), "little") & ~1)):
                    matched.add(row["address"])
            return matched
