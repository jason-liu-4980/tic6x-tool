# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
import unittest

from tic6x_tool.disasm.audit import check_packet_bits
from tic6x_tool.disasm.checks import compact_dx2op, compact_predicated_bnop, compact_s2ext, compact_s3i, equivalent_alias, wide_extract
from tic6x_tool.disasm.operands import listing_operands, match_operands


class DecodeChecksTest(unittest.TestCase):
    def test_alias_requires_matching_operand_effect(self):
        self.assertTrue(equivalent_alias("SUB", "B6,0x1,B4", "ADD", [-1, "B6", "B4"]))
        self.assertFalse(equivalent_alias("SUB", "B6,0x1,B4", "ADD", [-1, "B6", "B7"]))
        self.assertTrue(equivalent_alias("ZERO", "A5:A4", "SUB", ["A0", "A0", "A5:A4"]))
        self.assertFalse(equivalent_alias("ZERO", "A5:A4", "SUB", ["A0", "A1", "A5:A4"]))

    def test_dx2op_requires_packet_layout_and_decodes_register_bank(self):
        self.assertEqual(compact_dx2op(0x61b6, 0xe4000c00, 0x8125f6), ("ADD", ".D1", "A3,A3,A3"))
        self.assertEqual(compact_dx2op(0xe2b7, 0xea102200, 0x819a7a), ("ADD", ".D2", "B7,B5,B7"))
        self.assertEqual(compact_dx2op(0x6bb7, 0xe1c000b0, 0x81b6ec), ("SUB", ".D2", "B3,B7,B3"))
        self.assertEqual(compact_dx2op(0x71b6, 0xe4080c00, 0x8125f6), ("ADD", ".D1X", "A19,B19,A19"))
        self.assertIsNone(compact_dx2op(0x61b6, 0xe0000c00, 0x8125f6))
        self.assertIsNone(compact_dx2op(0x61b6, 0xf4000c00, 0x8125f6))

    def test_compact_branch_checks_context_and_predicate(self):
        self.assertEqual(compact_predicated_bnop(0x863a, 0xe8f0c000, 0x800568),
                         ("BNOP", ".S1", "0x800590,4", "[!A0]"))
        self.assertIsNone(compact_predicated_bnop(0x863a, 0xe8f04000, 0x800568))

    def test_s3i_shift_decodes_even_with_saturation_enabled(self):
        header = 0xefe14000
        address = 0x800134
        self.assertEqual(compact_s3i(0xfeca, header, address), ("SHR", ".S1X", "B5,0x8,A4"))
        self.assertEqual(compact_s3i(0xf6ca, header | 0x80000, address), ("SHL", ".S1X", "B21,0x8,A20"))
        self.assertEqual(compact_s3i(0xfeca, header & ~0x4000, address), ("SHR", ".S1X", "B5,0x8,A4"))
        self.assertIsNone(compact_s3i(0xfeca, header | 0x8000, address))
        self.assertIsNone(compact_s3i(0xfaca, header, address))
        self.assertIsNone(compact_s3i(0xfeca, header & ~(1 << 26), address))

    def test_extract_decodes_source_and_checks_context(self):
        self.assertEqual(compact_s2ext(0x6a63, 0xeb003000, 0x801610), ("EXT", "B4", 24, "B3"))
        self.assertEqual(compact_s2ext(0x7a63, 0xeb083000, 0x801610), ("EXTU", "B20", 24, "B19"))
        self.assertIsNone(compact_s2ext(0x6a63, 0xe9003000, 0x801610))
        self.assertEqual(wide_extract(0x01939c08), ("EXTU", "A4", 28, "A3"))
        self.assertIsNone(wide_extract(0x81939c08))
        self.assertIsNone(wide_extract(0x01939d08))

    def test_compact_register_bank_keeps_implicit_predicate_destination_low(self):
        raw = bytes.fromhex("e80c")
        header, address = 0xe0480000, 0x80a346
        native = ["A0", "A1", "A0"]
        self.assertEqual(match_operands("CMPGTU", ["A16", "A17", "A0"], native, raw, header, address, None),
                         "opcode_fields")
        self.assertIsNone(match_operands("CMPGTU", ["A16", "A17", "A16"], native, raw, header, address, None))

    def test_compact_indexed_halfword_banks_index_and_data_but_not_base(self):
        raw = bytes.fromhex("0cb6")
        native = [(1, "A4", ("A5", 2)), "B0"]
        expected = [(1, "A4", ("A21", 2)), "B16"]
        self.assertEqual(match_operands("LDHU", expected, native, raw, 0xe80a0000, 0x80f7ba, None), "opcode_fields")
        self.assertIsNone(match_operands("LDHU", [(1, "A20", ("A21", 2)), "B16"], native,
                                         raw, 0xe80a0000, 0x80f7ba, None))

    def test_compact_store_byte_uses_fetch_packet_bank_and_encoded_address(self):
        header = 0xe9082080
        for address, raw, base in [(0x81918e, bytes.fromhex("0513"), "B6"),
                                   (0x819198, bytes.fromhex("8513"), "B7")]:
            with self.subTest(address=address):
                native = ["B0", (1, base, 0)]
                expected = ["B16", (1, base, 0)]
                self.assertEqual(match_operands("STB", expected, native, raw, header, address, None), "opcode_fields")
                self.assertIsNone(match_operands("STB", expected, native, raw, header & ~(1 << 19), address, None))
                self.assertIsNone(match_operands("STB", expected, native, raw, header | (1 << 17), address, None))
                self.assertIsNone(match_operands("STB", ["B16", (1, base, 1)], native, raw, header, address, None))

    def test_bitfield_raw_source_is_required_when_ida_omits_it(self):
        raw = bytes.fromhex("093f1381")
        args = (raw, None, 0x800858, None)
        self.assertEqual(match_operands("EXTU", ["A4", 25, 31, "A2"], [25, 31, "A2"], *args), "opcode_fields")
        self.assertIsNone(match_operands("EXTU", ["A5", 25, 31, "A2"], [25, 31, "A2"], *args))

    def test_memory_scaling_and_address_update_are_separate(self):
        self.assertEqual(listing_operands("STNDW", "B5:B4,*B6++[1]"), ["B5:B4", (11, "B6", 8)])
        self.assertEqual(listing_operands("STNDW", "B5:B4,*+B6(B7)"), ["B5:B4", (1, "B6", ("B7", 1))])
        self.assertEqual(listing_operands("STNDW", "B5:B4,*+B6[B7]"), ["B5:B4", (1, "B6", ("B7", 8))])
        args = (bytes.fromhex("551d"), 0xe0240000, 0x8202c2, None)
        self.assertEqual(match_operands("STNDW", ["B5:B4", (11, "B6", 8)], ["B5:B4", (11, "B6", 2)], *args),
                         "opcode_fields")
        self.assertIsNone(match_operands("STNDW", ["B5:B4", (9, "B6", 8)], ["B5:B4", (11, "B6", 2)], *args))

    def test_compact_unaligned_doubleword_uses_byte_offsets(self):
        args = (bytes.fromhex("bc08"), 0xe7c40000, 0x802376, None)
        native = [(1, "A5", 16), "A3:A2"]
        self.assertEqual(match_operands("LDNDW", [(1, "A5", 8), "A3:A2"], native, *args), "opcode_fields")
        self.assertIsNone(match_operands("LDNDW", [(1, "A4", 8), "A3:A2"], native, *args))
        args = (bytes.fromhex("15d4"), 0xeee70000, 0x8024a2, None)
        native = ["B1:B0", (1, "B4", ("B6", 8))]
        self.assertEqual(match_operands("STNDW", ["B1:B0", (1, "B4", ("B6", 1))], native, *args), "opcode_fields")
        self.assertIsNone(match_operands("STNDW", ["B1:B0", (1, "B4", ("B5", 1))], native, *args))
        args = (bytes.fromhex("1db4"), 0xe7fc0000, 0x800000, None)
        native = [(1, "B4", ("B5", 8)), "B1:B0"]
        self.assertEqual(match_operands("LDNDW", [(1, "B4", ("B21", 1)), "B17:B16"], native, *args), "opcode_fields")
        self.assertIsNone(match_operands("LDNDW", [(1, "B4", ("B5", 1)), "B17:B16"], native, *args))

    def test_packet_bits_span_the_fetch_header(self):
        headers = {0x101c: 0xe8002000}
        instructions = [(0x1018, b"\0\0", "NOP", "", "", "", "", None),
                        (0x101a, b"\0\0", "NOP", "", "", "", "", None),
                        (0x1020, b"\0\0\0\0", "NOP", "", "||", "", "", None)]
        issues = []
        self.assertEqual(check_packet_bits(instructions, headers, issues), {"compact": 2, "wide": 1})
        self.assertEqual(issues, [])
        check_packet_bits(instructions, {0x101c: 0xe8000000}, issues)
        self.assertEqual([item["kind"] for item in issues], ["execute_packet_bit"])
