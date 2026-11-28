# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
import unittest

from tic6x_tool.analysis.rom_init import decode_lzss, decode_rle24, decode_zero


class RomInitTest(unittest.TestCase):
    def test_rle24_extended_run_and_terminator(self):
        raw = bytes.fromhex("00 fe fe 00 00 01 00 01 a5 fe 00 00 00")
        self.assertEqual(decode_rle24(raw, 65537, 0), (b"\xa5" * 65537, len(raw)))
        with self.assertRaisesRegex(ValueError, "expands past"):
            decode_rle24(raw, 65536, 0)
        with self.assertRaisesRegex(ValueError, "truncated"):
            decode_rle24(raw[:-1], 65537, 0)

    def test_lzss_overlapping_copy_and_invalid_distance(self):
        raw = bytes.fromhex("00 01 61 00 00 ff f0")
        self.assertEqual(decode_lzss(raw, 4, 0), (b"aaaa", len(raw)))
        with self.assertRaisesRegex(ValueError, "back-reference"):
            decode_lzss(bytes.fromhex("00 01 61 00 10 ff f0"), 4, 0)

    def test_zero_init_record(self):
        raw = bytes.fromhex("00 00 00 00 08 00 00 00")
        self.assertEqual(decode_zero(raw, 8, 0x800000), (bytes(8), 8))
