# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Normalize TI listing and IDALib operands for C66x decode verification."""

import re

from tic6x_tool.analysis.candidates import WORD_MASK
from tic6x_tool.disasm.checks import compact_bnop, compact_s2ext, compact_s3i, compact_slot, wide_bitfield
from tic6x_tool.analysis.rom_dispatch import MEMORY
from tic6x_tool.analysis.software_loops import UNITS, stage_field


MEMORY_WIDTHS = {"B": 1, "BU": 1, "H": 2, "HU": 2, "W": 4, "NW": 4, "DW": 8, "NDW": 8}
MEMORY_MODES = {None: 1, "+": 1, "-": 0, "--": 8, "++": 9}
COMMUTATIVE = {"ADD", "ADDU", "ADD2", "DADD", "SADD", "AND", "OR", "XOR", "CMPEQ"}
SYMBOL_TARGET = re.compile(r"=\s*(0X[0-9A-F]+)\)\s*$")
IDA_UNITS = ("", ".L1", ".L2", ".S1", ".S2", ".M1", ".M2", ".D1", ".D2")


def predicate_text(field):
    register = ("", "B0", "B1", "B2", "A1", "A2", "A0", None)[field >> 1]
    if register is None or (not register and field):
        return None
    return f"[{'!' if field & 1 else ''}{register}]" if register else ""


def word_or_name(text):
    if target := SYMBOL_TARGET.search(text):
        text = target[1]
    try:
        return int(text, 0) & WORD_MASK
    except ValueError:
        return text


def listing_operands(mnemonic, text):
    parts = [part.strip().upper() for part in text.split(",") if part.strip()]
    if mnemonic == "NOP" and not parts:
        return [1]
    if mnemonic in {"SPMASK", "SPMASKR"}:
        if len(set(parts)) != len(parts) or any(unit not in UNITS for unit in parts):
            return None
        return [sum(1 << UNITS.index(unit) for unit in parts)]
    width = MEMORY_WIDTHS.get(mnemonic[2:])
    values = []
    for part in parts:
        if not (match := MEMORY.fullmatch(part)):
            values.append(word_or_name(part))
            continue
        if width is None:
            return None
        pre, base, post, scaled, byte = match.groups()
        if pre and post:
            return None
        mode = (11 if post == "++" else 10) if post else MEMORY_MODES[pre]
        offset = word_or_name(scaled or byte or ("1" if mode >= 8 else "0"))
        scale = width if scaled or (byte is None and mode >= 8) else 1
        values.append((mode, base, offset * scale if isinstance(offset, int) else (offset, scale)))
    return values


def ida_operands(insn, ua, get_reg_name, mnemonic, word, compact):
    width = MEMORY_WIDTHS.get(mnemonic[2:])
    values = []
    for op in insn.ops:
        if op.type == ua.o_void:
            break
        if op.type == ua.o_reg:
            values.append(get_reg_name(op.reg, 4).upper())
        elif op.type == ua.o_imm:
            values.append(op.value & WORD_MASK)
        elif op.type == ua.o_near:
            values.append(op.addr & WORD_MASK)
        elif op.type == ua.o_idpspec0:
            count = 4 if op.dtype == ua.dt_byte16 else 2
            values.append(":".join(get_reg_name(op.reg + index, 4).upper() for index in reversed(range(count))))
        elif op.type == ua.o_idpspec1 and mnemonic in {"SPMASK", "SPMASKR"}:
            values.append(op.reg)
        elif op.type == ua.o_idpspec2 and mnemonic == "SPKERNEL":
            values.append(op.value)
        elif op.type == ua.o_displ and width is not None:
            mode = 1 if op.specflag2 in {5, 255} else op.specflag2
            values.append((mode, get_reg_name(op.reg, 4).upper(), op.addr))
        elif op.type == ua.o_phrase and width is not None:
            scale = 1 if mnemonic in {"LDNDW", "STNDW"} and not compact and not word & (1 << 23) else width
            values.append((op.specflag2 & ~4, get_reg_name(op.reg, 4).upper(),
                           (get_reg_name(op.specflag1, 4).upper(), scale)))
        else:
            return None
    return values


def ida_functional_unit(insn, get_reg_name, mnemonic, word, compact):
    if not 0 <= insn.segpref < len(IDA_UNITS):
        return None
    unit = IDA_UNITS[insn.segpref]
    if mnemonic.startswith(("LD", "ST")) and mnemonic[2:] in MEMORY_WIDTHS:
        value = insn.ops[int(mnemonic.startswith("LD"))]
        register = get_reg_name(value.reg, 4)
        if register and register[0] in "AB":
            return unit + ("T1" if register[0] == "A" else "T2")
        return None
    # The full-width MVC x field survives even when IDALib clears the X flag.
    cross = word & (1 << 12) if mnemonic == "MVC" and not compact else insn.auxpref & 0x400
    return unit + "X" if cross else unit


def compact_unaligned_doubleword(mnemonic, word, header):
    # C66x figures C-9/C-11 use byte offsets. C-13/C-15 scale the update by eight.
    if not header & (1 << 18) or word & 0x216 != 0x14:
        return None
    load = bool(word & 8)
    if mnemonic != ("LDNDW" if load else "STNDW"):
        return None
    side = "AB"[word & 1]
    base = f"{side}{4 + ((word >> 7) & 3)}"
    high = word >> 13
    bank = 16 if header & (1 << 19) else 0
    if word & 0x400 == 0:
        mode, offset = 1, high | (((word >> 11) & 1) << 3)
    elif word & 0xc00 == 0x400:
        mode, offset = 1, (f"{side}{bank + high}", 1)
    elif word & 0xcc00 in {0xc00, 0x4c00}:
        mode, offset = (8 if word & 0x4000 else 11), (1 + ((word >> 13) & 1)) * 8
    else:
        return None
    data = "AB"[(word >> 12) & 1]
    register = bank + 2 * ((word >> 5) & 3)
    pair, memory = f"{data}{register + 1}:{data}{register}", (mode, base, offset)
    return [memory, pair] if load else [pair, memory]


def compact_operand_fields(mnemonic, word, header, address):
    if not compact_slot(header, address):
        return None
    side = word & 1
    bank = 16 if header & (1 << 19) else 0
    cross = (word >> 12) & 1
    high, middle, low = word >> 13, (word >> 7) & 7, (word >> 4) & 7
    immediate = high | (((word >> 11) & 3) << 3)

    def reg(index, file=side):
        return f"{'AB'[file]}{index}"

    opcode = word & 0x47e
    if mnemonic == "BNOP":
        decoded = compact_bnop(word, header, address)
        return listing_operands(mnemonic, decoded[2]) if decoded else None
    if mnemonic in {"EXT", "EXTU", "SET", "CLR"}:
        if decoded := compact_s2ext(word, header, address):
            op, source, shift, dest = decoded
            return [source, shift, shift, dest] if op == mnemonic else None
        op = {0x02: "EXTU", 0x22: "SET", 0x42: "CLR"}.get(opcode)
        if op == mnemonic:
            source = reg(bank + middle)
            return [source, immediate, 31, reg(0)] if op == "EXTU" else [source, immediate, immediate, source]
    if mnemonic == "MV" and word & 0x26 == 0x06 and (word >> 3) & 3 != 3:
        # LSDmvto and LSDmvfr each have one five-bit register and one banked register.
        extension = ((word >> 10) & 3) << 3
        source_bank, dest_bank = (bank, extension) if word & 0x40 else (extension, bank)
        return [reg(middle + source_bank, side ^ cross), reg(high + dest_bank)]
    if mnemonic == "MVK" and opcode == 0x426:
        return [((immediate ^ 16) - 16) & WORD_MASK, reg(bank + middle)]
    if mnemonic == "MVK" and word & 0x1e == 0x12:
        return [immediate | (((word >> 5) & 3) << 5) | (((word >> 10) & 1) << 7), reg(bank + middle)]
    if mnemonic == "MVK" and word & 0x1c66 == 0x0866:
        return [(word >> 13) & 1, reg(bank + middle)]  # LSDx1c
    if mnemonic == "MVK" and word & 0x1c66 == 0x1866 and high <= 1:
        return [high, reg(bank + middle)]  # LSDx1
    if mnemonic == "MVC" and word & 0xfc7f == 0xd86f:
        return [reg(bank + middle), "ILC"]  # Sx1
    if mnemonic == "SHL" and opcode == 0x402 and not header & (1 << 15):
        register = reg(bank + middle)
        return [register, immediate, register]  # Ssh5
    if mnemonic == "CMPEQ" and word & 0x147e == 0x26:
        return [high, reg(bank + middle), reg((word >> 11) & 1)]  # Lx3c
    if mnemonic == "ADD" and word & 0xc0e == 0 and not header & (1 << 14):
        return [reg(bank + high), reg(bank + middle, side ^ cross), reg(bank + low)]
    if mnemonic == "ADD" and word & 0xc0e == 0x00a and not header & 0xc000:  # S3
        return [reg(bank + high), reg(bank + middle, side ^ cross), reg(bank + low)]
    if mnemonic == "ADD" and word & 0x40e == 0x400:
        amount = high - 8 if word & 0x800 else high or 8
        return [reg(bank + middle, side ^ cross), amount & WORD_MASK, reg(bank + low)]
    if mnemonic == "ADDAW" and opcode == 0x436:
        return ["B15", immediate, reg(bank + middle)]
    if mnemonic == "ADDK" and opcode == 0x42e:
        return [immediate, reg(bank + middle)]
    if mnemonic == {5: "ADD", 7: "XOR"}.get(high) and word & 0x1c66 == 0x1866 and word & 0x18 != 0x18:
        register = reg(bank + middle)  # LSDx1
        return [register, 1, register]
    if mnemonic in {"SHL", "SHR"} and (decoded := compact_s3i(word, header, address)) and decoded[0] == mnemonic:
        return listing_operands(mnemonic, decoded[2])
    if mnemonic == "STB" and word & 0x60e == 0x204 and (header >> 16) & 7 in {0, 1, 5}:  # Doff4
        base = reg(4 + ((word >> 7) & 3))
        data = reg(bank + low, (word >> 12) & 1)
        offset = high | (((word >> 11) & 1) << 3)
        return [data, (1, base, offset)]
    if mnemonic == "LDHU" and (header >> 16) & 7 == 2 and word & 0xc1e == 0x40c:  # Dind
        base = reg(4 + ((word >> 7) & 3))
        data = reg(bank + low, (word >> 12) & 1)
        return [(1, base, (reg(bank + high), 2)), data]
    if word & 0xc0e == 0xc08 and mnemonic in {"CMPLTU", "CMPGTU"}:
        comparison = {2: "CMPLTU", 3: "CMPGTU"}.get((word >> 5) & 3)
        if comparison == mnemonic:
            return [reg(bank + high), reg(bank + middle, side ^ cross), reg((word >> 4) & 1)]
    if mnemonic in {"LDNDW", "STNDW"}:
        return compact_unaligned_doubleword(mnemonic, word, header)
    return None


def banked_memory_operands(mnemonic, header, native):
    if not header & (1 << 19) or len(native) != 2:
        return None
    if mnemonic not in {"LDBU", "LDW", "LDDW", "LDHU", "STW", "STDW"}:
        return None
    index = int(mnemonic.startswith("LD"))
    value = native[index]
    if not isinstance(value, str) or not isinstance(native[1 - index], tuple):
        return None
    regs = value.split(":")
    if any(not re.fullmatch(r"[AB][0-7]", reg) for reg in regs):
        return None
    result = native.copy()
    result[index] = ":".join(f"{reg[0]}{int(reg[1:]) + 16}" for reg in regs)
    return result


def match_operands(mnemonic, expected, native, raw, header, address, ii):
    if expected is None or native is None:
        return None
    if mnemonic == "SPKERNEL":
        if ii is not None and 1 <= ii <= 14 and len(expected) == 2 and all(isinstance(arg, int) for arg in expected):
            stage, cycle = expected
            if 0 <= stage < 64 and 0 <= cycle < ii and stage < 1 << (6 - (ii - 1).bit_length()):
                return "ida" if native == [stage_field(ii, stage, cycle)] else None
        return None
    if expected == native:
        return "ida"
    if mnemonic in COMMUTATIVE and len(expected) == 3 and [expected[1], expected[0], expected[2]] == native:
        return "commuted_sources"
    word = int.from_bytes(raw, "little")
    if len(raw) == 4 and mnemonic in {"EXT", "EXTU", "SET", "CLR"}:
        fields = wide_bitfield(word)
        if fields and fields[0] == mnemonic and list(fields[1:]) == expected:
            return "opcode_fields"
    if len(raw) == 2 and header is not None:
        if expected == compact_operand_fields(mnemonic, word, header, address):
            return "opcode_fields"
        if compact_slot(header, address) and expected == banked_memory_operands(mnemonic, header, native):
            return "compact_register_bank"
    return None
