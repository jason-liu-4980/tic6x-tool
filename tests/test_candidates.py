# SPDX-License-Identifier: MIT
# Copyright (c) 2026 kojimako.
"""Regression for ADDKPC windows emitted by TI CGT 8.3.12."""

import unittest

from tic6x_tool.analysis.candidates import (address_references, call_load_source, delayed_link, parse_listing,
                            register_definition, register_jumps, stack_tail_transfers, tail_wrappers)
from tic6x_tool.analysis.registry_callbacks import operation_word

# Excerpt from an assembled fixture. The compact BNOP at 0x80000a has
# a return address one instruction past its continuation. The predicated B
# at 0x800018 has a valid return link.
LISTING = """
00800000   00144120           BNOP.S1       good (PC+40 = 0x00800028),2
00800004   01824162           ADDKPC.S2     resume (PC+8 = 0x00800008),B3,2
00800008       0c6e           NOP           1
0080000a       058a           BNOP.S1       wrong (PC+44 = 0x0080002c),0
0080000c   01858162           ADDKPC.S2     skipped (PC+20 = 0x00800014),B3,4
00800010   00000000           NOP
00800014   00000000           NOP
00800018   80000610    [ A1]  B.S1          conditional (PC+48 = 0x00800030)
0080001c   e0808000           .fphead       n, l, W, BU, br, nosat, 0000100b
00800020   01818162           ADDKPC.S2     exit (PC+4 = 0x00800024),B3,4
00800024   008ca362           BNOP.S2       B3,5
"""

TRAMPOLINE = """
0080cf40   0fbc0fdb           MV.L2         B15,B31
88001e00   0fe7a02a           MVK.S2        0xffffcf40,B31
88001e04   0f80406a           MVKH.S2       0x800000,B31
88001e08   007c0362           B.S2          B31
88001e0c   00008000           NOP           5
"""


class DelayWindowTest(unittest.TestCase):
    def test_mpyli_signed_low_half_and_both_result_words(self):
        self.assertEqual(operation_word("MPYLI", [0x7fff8000, 2]), 0xffff0000)
        self.assertEqual(operation_word("MPYLI", [0x7fff8000, 2], 32), 0xffffffff)
        self.assertEqual(operation_word("MPYLI", [0x1234fffe, 0xfffffffd]), 6)
        self.assertEqual(operation_word("MPYLI", [0x1234fffe, 0xfffffffd], 32), 0)

    def test_word_load_pointer_needs_result_delay_and_scales_word_offsets(self):
        listing = """
00822644   01a40028           MVK.S1        0x4800,A3
00822648   01804168           MVKH.S1       0x820000,A3
0082264c   020c2266           LDW.D1T2      *+A3[1],B4
00822650   00006000           NOP           4
00822654   00100362           B.S2          B4
"""

        def load(text, protected):
            packets, headers, _ = parse_listing(text, [(0x822644, 0x822658)])
            definition, = address_references(packets, headers, {0x824800}, [])
            definitions = {0x822648: definition}
            source, _ = call_load_source(packets[-1][0], "B4", packets, len(packets) - 1, headers,
                                         protected, definitions, set())
            return source

        self.assertEqual(load(listing, set())["slot"], 0x824804)
        short_delay = listing.replace("NOP           4", "NOP           3")
        self.assertIsNone(load(short_delay, set()))
        self.assertEqual(load(short_delay, {0x822640})["slot"], 0x824804)

    def test_call_load_crosses_only_a_stable_complementary_branch(self):
        listing = """
00822600   0200256e           LDW.D2T2      *+B14[37],B4
00822604   00006000           NOP           4
00822608   0004a358           CMPEQ.L1      0,A1,A0
0082260c   d0000010    [!A0]  B.S1          0x822640
00822610   00000000           NOP
00822614   c0100362    [ A0]  B.S2          B4
"""
        binding = {"address": 0x85b4b0, "register": "B14",
                   "sequence": [{"address": 0x822700, "size": 4}, {"address": 0x822704, "size": 4}]}

        def load(text, entries=frozenset()):
            packets, headers, protected = parse_listing(text, [(0x8225fc, 0x822618)])
            result, _ = call_load_source(packets[-1][0], "B4", packets, len(packets) - 1, headers,
                                         protected, {}, entries, binding)
            return result

        self.assertEqual(load(listing)["slot"], 0x85b544)
        self.assertIsNone(load(listing.replace("NOP\n", "MVK.S1 1,A0\n")))
        self.assertIsNone(load(listing, {0x822610}))
        self.assertIsNone(load(listing.replace("LDW.D2T2", "[!A0] LDW.D2T2")))
        rebound = load("008225fc   2700002a    [ B0]  MVK.S2 0,B14\n" + listing)
        self.assertNotIn("slot", rebound)

    def test_stack_tail_transfer_requires_four_nops_after_restore(self):
        listing = """
00821970   00070810           B.S1          0x8251a0
00821974       71f7           LDW.D2T2      *++B15[2],B3
00821976       6c6e           NOP           4
"""

        def tails(text):
            packets, headers, protected = parse_listing(text, [(0x821970, 0x821978)])
            return list(stack_tail_transfers(packets, headers, protected, {0x8251a0}))

        tail, = tails(listing)
        self.assertEqual(tail["restore"]["displacement"], 8)
        self.assertEqual(tails(listing.replace("NOP           4", "NOP           3")), [])

    def test_tail_wrapper_must_preserve_the_incoming_return_link(self):
        listing = """
008253e0   0ff5fc10           B.S1          0x8203c0
008253e4   024e5c28           MVK.S1        0xffff9cb8,A4
008253e8   020042e8           MVKH.S1       0x850000,A4
008253ec   0200a35a           MVK.L2        0,B4
008253f0   00002000           NOP           2
"""

        def wrappers(text, entries):
            packets, headers, _ = parse_listing(text, [(0x8253e0, 0x8253f4)])
            return list(tail_wrappers(packets, headers, {0x8203c0}, entries))

        wrapper, = wrappers(listing, {0x8253e0})
        self.assertEqual(wrapper["address"], 0x8203c0)
        self.assertEqual(wrappers(listing, set()), [])
        self.assertEqual(wrappers(listing.replace("0,B4", "0,B3"), {0x8253e0}), [])

    def test_code_address_reference_does_not_cross_a_register_write(self):
        listing = """
0080fc94   0f72802a           MVK.S2        0xffffe520,B30
0080fc98   00000000           NOP
0080fc9c   0f00406a           MVKH.S2       0x810000,B30
"""

        def references(text):
            packets, headers, _ = parse_listing(text, [(0x80fc94, 0x80fca0)])
            return list(address_references(packets, headers, {0x81e520}, []))

        reference, = references(listing)
        self.assertEqual(reference["address"], 0x81e520)
        self.assertEqual(reference["kind"], "address_reference")
        self.assertEqual(references(listing.replace("NOP", "MVK.S2 1,B30")), [])
        self.assertEqual(references(listing.replace("NOP", "B.S2 0x80fc9c")), [])

    def test_software_pipeline_parallel_marker(self):
        listing = """
0080140c   00830001           SPMASK        D2
00801410   028086ee ||^       LDW.D2T2      *+B15[134],B5
"""
        packets, _, _ = parse_listing(listing, [(0x80140c, 0x801414)])
        self.assertEqual([[insn.mnemonic for insn in packet] for packet in packets], [["SPMASK", "LDW"]])
        self.assertTrue(packets[0][1].parallel)
        self.assertTrue(packets[0][1].masked)
        self.assertEqual(packets[0][1].unit, "D2T2")

    def test_explicit_return_link_requires_exact_continuation(self):
        packets, headers, protected = parse_listing(LISTING, [(0x800000, 0x800040)])

        def link_at(address, nops):
            index = next(i for i, packet in enumerate(packets) if packet[0].address == address)
            return delayed_link(packets[index][0], nops, packets, index, headers, protected)

        writer, continuation = link_at(0x800000, 2)
        self.assertEqual((writer.address, continuation), (0x800004, 0x800008))
        self.assertIsNone(link_at(0x80000A, 0))
        self.assertEqual(link_at(0x800018, 0)[1], 0x800024)

    def test_only_complementary_branches_can_share_delay_window(self):
        listing = """
00822630   cff97810    [ A0]  B.S1          0x81f1e0
00822634   00000000           NOP
00822638   d00c1362    [!A0]  B.S2X         A3
0082263c   e0408000           .fphead       n, l, W, BU, br, nosat, 0000010b
00822640   01814162           ADDKPC.S2     0x822644,B3,2
00822644   01a40028           MVK.S1        0x4800,A3
"""

        def link(text):
            packets, headers, protected = parse_listing(text, [(0x822630, 0x822648)])
            return delayed_link(packets[0][0], 0, packets, 0, headers, protected)

        self.assertEqual(link(listing)[1], 0x822644)
        self.assertIsNone(link(listing.replace("[!A0]", "[ A0]")))
        self.assertIsNone(link(listing.replace("NOP\n", "MVK.S1 0,A0\n")))

    def test_indirect_call_cannot_skip_its_register_definition(self):
        listing = """
00822644   01a40028           MVK.S1        0x4800,A3
00822648   01804168           MVKH.S1       0x820000,A3
0082264c   00000000           NOP
00822650   000c1362           B.S2X         A3
"""
        packets, headers, _ = parse_listing(listing, [(0x822644, 0x822654)])
        definition, = address_references(packets, headers, {0x824800}, [])
        definitions = {0x822648: definition}
        branch = packets[3][0]
        self.assertEqual(register_definition(branch, "A3", packets, 3, headers, definitions, set()), definition)
        self.assertIsNone(register_definition(branch, "A3", packets, 3, headers, definitions, {0x82264c}))

    def test_register_jump_uses_both_halves_and_the_same_register(self):
        def jumps(text):
            packets, headers, _ = parse_listing(text, [(0x80cf40, 0x80cf44), (0x88001e00, 0x88001e10)])
            return list(register_jumps(packets, headers, {0x80cf40}))

        jump, = jumps(TRAMPOLINE)
        self.assertEqual(jump["address"], 0x80cf40)
        self.assertEqual(jump["sequence"][0]["address"], 0x88001e00)
        self.assertEqual(jumps(TRAMPOLINE.replace("0x800000,B31", "0x800000,B30")), [])
        self.assertEqual(jumps(TRAMPOLINE.replace("NOP           5", "NOP           4")), [])
