# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Unit tests for pluggable disassembler backends and ELF ISA attribute detection."""
from __future__ import annotations

import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tic6x_tool.analysis.candidates import INSTRUCTION
from tic6x_tool.disasm.base import detect_elf_isa, resolve_backend
from tic6x_tool.disasm.c6xdis import C6xdisBackend, _format_fphead, _normalize_operands
from tic6x_tool.disasm.dis6x import Dis6xBackend


def _build_minimal_c6000_elf(tag_isa: int | None) -> bytes:
    """Build a minimal ELF32 little-endian EM_TI_C6000 file with optional Tag_ISA attribute."""
    shstrtab = b"\x00.shstrtab\x00.c6xabi.attributes\x00"
    if tag_isa is not None:
        # Format: 'A' + u32(sub_len) + "c6xabi\0" + u8(Tag_File=1) + u32(file_len) + Tag_ISA(4) + val
        file_payload = bytes([4, tag_isa])
        file_sub = struct.pack("<BI", 1, 5 + len(file_payload)) + file_payload
        vendor_body = b"c6xabi\x00" + file_sub
        attrs = b"A" + struct.pack("<I", 4 + len(vendor_body)) + vendor_body
    else:
        attrs = b""

    ehdr_size = 52
    shstr_off = ehdr_size
    attrs_off = shstr_off + len(shstrtab)
    shoff = (attrs_off + len(attrs) + 3) & ~3
    pad = b"\x00" * (shoff - (attrs_off + len(attrs)))

    shnum = 3 if tag_isa is not None else 2
    ehdr = struct.pack(
        "<16sHHIIIIIHHHHHH",
        b"\x7fELF\x01\x01\x01" + b"\x00" * 9,
        2,      # ET_EXEC
        140,    # EM_TI_C6000
        1,      # EV_CURRENT
        0,      # e_entry
        0,      # e_phoff
        shoff,  # e_shoff
        0,      # e_flags
        ehdr_size,
        0, 0,
        40,     # e_shentsize
        shnum,
        1,      # e_shstrndx = .shstrtab
    )
    sh_null = struct.pack("<10I", *([0] * 10))
    sh_shstr = struct.pack("<10I", 1, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)
    sections = [sh_null, sh_shstr]
    if tag_isa is not None:
        sh_attrs = struct.pack(
            "<10I", 11, 0x70000003, 0, 0, attrs_off, len(attrs), 0, 0, 1, 0
        )
        sections.append(sh_attrs)
    return ehdr + shstrtab + attrs + pad + b"".join(sections)


class DisasmBackendsTest(unittest.TestCase):
    def test_fphead_bit_decoding(self) -> None:
        # 0xe0100000: bit 20 (PROT)=1, RS=0(l), DSZ=0(W,BU), BR=0, SAT=0, layout=0000000b
        self.assertEqual(_format_fphead(0xE0100000), "p, l, W, BU, nobr, nosat, 0000000b")
        # 0xe8302002: PROT=1, RS=0(l), DSZ=2(W,HU)? wait: 0xe8302002 >> 16 & 7 = 0, bit20=1, layout=1000001b
        self.assertEqual(_format_fphead(0xE8302002), "p, l, W, BU, nobr, nosat, 1000001b")
        # 0xe0400000: PROT=0(n), layout=0000010b
        self.assertEqual(_format_fphead(0xE0400000), "n, l, W, BU, nobr, nosat, 0000010b")
        # 0xe00dc000: PROT=0, RS=1(h), DSZ=5(DW,B), BR=1(br), SAT=1(sat), layout=0000000b
        self.assertEqual(_format_fphead(0xE00DC000), "n, h, DW, B, br, sat, 0000000b")

    def test_operand_normalization(self) -> None:
        self.assertEqual(_normalize_operands("OR", "0,b4,b13"), ("MV", "B4,B13"))
        self.assertEqual(_normalize_operands("SUB", "a4,a4,a4"), ("ZERO", "A4"))
        self.assertEqual(_normalize_operands("SUB", "a5:a4,a5:a4,a5:a4"), ("SUB", "A5:A4,A5:A4,A5:A4"))
        self.assertEqual(_normalize_operands("MVKL", "-1,a4"), ("MVK", "0xffffffff,A4"))
        self.assertEqual(_normalize_operands("MVKLH", "0x800000,b5"), ("MVKH", "0x800000,B5"))
        self.assertEqual(_normalize_operands("NOP", "1"), ("NOP", ""))
        self.assertEqual(_normalize_operands("NOP", "4"), ("NOP", "4"))
        self.assertEqual(_normalize_operands("STW", "b3,*b15--(88)"), ("STW", "B3,*B15--[22]"))
        self.assertEqual(_normalize_operands("LDW", "*+a3(0),a3 || nop 5"), ("LDW", "*+A3[0],A3"))
        # Unaligned LDNW keeps unscaled byte-offset parens
        self.assertEqual(_normalize_operands("LDNW", "*+a4(4),a5"), ("LDNW", "*+A4(4),A5"))

    def test_convert_section_spmask_and_matching(self) -> None:
        raw = "\n".join([
            "00800000  e0100000          <fetch packet header 0xe0100000>",
            "00800004  00000012          spmask L1,D2",
            "00800008  02102058       || add .L1 1,a4,a4",
            "0080000c  020c0277       || stw .D2T1 a4,*+b3(4)",
            "00800010  00800028       || mvk .S1 0,a1",
            "00800014  c0000120    [a0]  bnop .S1 0x800040,5",
            "00800018  deadbeef          UNK <undefined instruction 0xdeadbeef>",
        ])
        lines = C6xdisBackend._convert_section(raw)
        self.assertEqual(len(lines), 7)
        # Every emitted line must parse cleanly with candidates.INSTRUCTION
        matches = [INSTRUCTION.fullmatch(line) for line in lines]
        self.assertTrue(all(m is not None for m in matches), lines)
        self.assertEqual(matches[0][5], ".fphead")
        self.assertTrue(matches[0][7].startswith("p, "))
        # L1 and D2 instructions in the SPMASK packet must be marked ||^; S1 stays ||
        self.assertEqual(matches[2][3].strip(), "||^")
        self.assertEqual(matches[3][3].strip(), "||^")
        self.assertEqual(matches[4][3].strip(), "||")
        self.assertEqual(matches[5][4].strip(), "[ A0]")
        self.assertEqual(matches[6][5], ".word")

    def test_detect_elf_isa(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            for tag, expected in ((9, "c66x"), (8, "c674x"), (7, "c64x+"), (None, "c66x")):
                p = Path(td) / f"isa_{tag}.elf"
                p.write_bytes(_build_minimal_c6000_elf(tag))
                self.assertEqual(detect_elf_isa(p), expected)

    def test_resolve_backend(self) -> None:
        b1 = resolve_backend("dis6x", dis6x="/opt/ti/bin/dis6x")
        self.assertIsInstance(b1, Dis6xBackend)
        self.assertEqual(b1.executable, "/opt/ti/bin/dis6x")

        b2 = resolve_backend("c6xdis", c6xdis="/usr/local/bin/c6xdis", isa="c674x")
        self.assertIsInstance(b2, C6xdisBackend)
        self.assertEqual(b2.isa, "c674x")

        self.assertIs(resolve_backend(b2), b2)
        self.assertIsInstance(resolve_backend(Path("/tmp/c6xdis")), C6xdisBackend)
        self.assertIsInstance(resolve_backend(Path("/tmp/dis6x")), Dis6xBackend)

        with patch.dict(os.environ, {}, clear=True), patch("shutil.which", return_value=None):
            with self.assertRaises(FileNotFoundError):
                resolve_backend("auto")


if __name__ == "__main__":
    unittest.main()
