# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Regression for scaled and delayed guarded switch dispatches."""

import struct
import unittest

from tic6x_tool.analysis.candidates import address_references, branch_destinations, parse_listing, switch_dispatches

LISTING = """
00800100   0192c059           SUB.L1        A4,0xa,A3
00800104   02852e2a ||        MVK.S2        0x0a5c,B5
00800108   000cebd9           CMPLTU.L1     0x7,A3,A0
0080010c   0280406a ||        MVKH.S2       0x800000,B5
00800110   c0001d90    [ A0]  B.S1          0x8001ec
00800114   d1904ca0    [!A0]  SHL.S1        A4,0x2,A3
00800118   d1ffec50    [!A0]  ADDK.S1       -40,A3
0080011c   01947078           ADD.L1X       A3,B5,A3
00800120   d18c0264    [!A0]  LDW.D1T1      *+A3[0],A3
00800124       0c6e           NOP           1
00800126       4c6e           NOP           3
00800128   008cb362           BNOP.S2X      A3,5
0080012c   00000000           NOP
008001ec   00000000           NOP
"""

GUARDED = """
00800100   00106bd8           CMPLTU.L1      0x3,A4,A0
00800104   d2852e28    [!A0]  MVK.S1         0x0a5c,A5
00800108   c0001c90    [ A0]  B.S1           0x8001ec
0080010c   d2804068    [!A0]  MVKH.S1        0x800000,A5
00800110   01900fd8           MV.L1          A4,A3
00800114   00004000           NOP            3
00800118   02946a64           LDW.D1T1       *+A5[A3],A5
0080011c   00006000           NOP            4
00800120   0094a362           BNOP.S2X       A5,5
0080012c   00000000           NOP
008001ec   00000000           NOP
"""


def dispatches(text, table_words=8, entries=frozenset({0x800100})):
    packets, headers, protected = parse_listing(text, [(0x8000fc, 0x8001f0)])
    heads = {insn.address for packet in packets for insn in packet}
    destinations = branch_destinations(packets)
    values = address_references(packets, headers, {0x800a5c}, [], destinations)
    definitions = {row["sequence"][1]["address"]: row for row in values}
    table = (0x800a5c, struct.pack("<I", 0x80012c) * table_words)
    return list(switch_dispatches(packets, headers, protected, heads, definitions, destinations, table, entries))


class SwitchDispatchTest(unittest.TestCase):
    def test_scaled_selector_matches_range_check_and_table_extent(self):
        dispatch, = dispatches(LISTING)
        self.assertEqual(dispatch["targets"], [0x80012c] * 8)
        self.assertEqual(dispatch["default"], 0x8001ec)
        self.assertEqual(dispatches(LISTING.replace("-40,A3", "-36,A3")), [])
        self.assertEqual(dispatches(LISTING.replace("0x7,A3,A0", "0x8,A3,A0")), [])
        self.assertEqual(dispatches(LISTING, table_words=7), [])

    def test_base_pair_and_index_copy_in_default_branch_delay(self):
        dispatch, = dispatches(GUARDED)
        self.assertEqual(dispatch["targets"], [0x80012c] * 4)
        self.assertEqual(dispatch["index_register"], "A3")
        self.assertEqual([item["address"] for item in dispatch["base_definition"]], [0x800104, 0x80010c])
        self.assertEqual(dispatches(GUARDED.replace("A4,A3", "A2,A3")), [])
        self.assertEqual(dispatches(GUARDED.replace("NOP            3", "NOP            2")), [])
        self.assertEqual(dispatches(GUARDED.replace("[!A0]  MVKH", "[ A0]  MVKH")), [])
        self.assertEqual(dispatches(GUARDED, entries={0x800100, 0x800110}), [])

    def test_index_copy_before_compare_must_dominate_the_load(self):
        listing = "008000fc   01900fd8           MV.L1          A4,A3\n" + GUARDED.replace(
            "MV.L1          A4,A3\n00800114", "NOP            1\n00800114")
        dispatch, = dispatches(listing, entries={0x8000fc})
        self.assertEqual(dispatch["index_register"], "A3")
        self.assertEqual(dispatches(listing, entries={0x8000fc, 0x800100}), [])
