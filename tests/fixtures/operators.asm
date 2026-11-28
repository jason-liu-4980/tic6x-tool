    .text
    .nocmp
    .global fixture_operators
fixture_operators:
    ; Scalar, packed, and pair arithmetic on both register files.
    ABS .L1X B2,A8
    ADDU .L1 A3,A6,A5:A4
    SUBU .L2X A15,B31,B7:B6
    SUBC .L1X A4,B4,A4
    [B2] SAT .L2 B23:B22,B24
    SSUB .L2 B21,B24,B7
    PACKHL2 .L2X B0,A1,B8
    DMV .L1 A17,A16,A19:A18
    ZERO .L1 A9:A8
    BITR .M2 B0,B22
    CLR .S2 B0,3,7,B1
    EXT .S2 B4,21,24,B8
    LMBD .L2 1,B5,B6
    NORM .L1 A14,A3
    NOT .S1 A0,A2
    ROTL .M1 A8,7,A3
    NOP 4

    MPY .M1 7,A18,A3
    MPY32 .M1 A19,A16,A4
    MPY32U .M2 B4,B28,B5:B4
    MPY32US .M2 B7,B8,B11:B10
    MPYLI .M1 A0,A13,A21:A20
    MPYSU .M1 A3,A4,A12
    MPYU .M2 B13,B5,B4
    MPYUS .M1 A13,A3,A15
    MVD .M2 B20,B18
    NOP 8

    ; Keep legacy and C66 fast floating-point encodings in the same image.
    ABSSP .S1 A4,A12
    ABSDP .S1 A7:A6,A17:A16
    ADDSP .L1 A24,A31,A20
    SUBSP .L1 A25,A30,A21
    FADDSP .L2 B19,B22,B6
    FSUBSP .L1 A12,A3,A10
    DSUBSP .L1 A25:A24,A7:A6,A29:A28
    FADDDP .L2 B7:B6,B5:B4,B17:B16
    FSUBDP .L1 A11:A10,A7:A6,A23:A22
    FMPYDP .M1 A7:A6,A11:A10,A9:A8
    NOP 8

    CMPEQSP .S1X A5,B5,A0
    CMPGTSP .S1 A12,A6,A1
    CMPLTSP .S2X B4,A3,B1
    CMPEQDP .S1 A11:A10,A9:A8,A1
    CMPGTDP .S2X B5:B4,A5:A4,B4
    CMPLTDP .S1 A11:A10,A5:A4,A0
    RCPDP .S2 B5:B4,B19:B18
    RCPSP .S1 A4,A5
    RSQRSP .S2 B9,B8
    NOP 5

    DPSP .L1 A5:A4,A13
    DPTRUNC .L1 A11:A10,A15
    INTDP .L1 A15,A7:A6
    INTDPU .L1 A4,A9:A8
    INTSP .L2 B5,B6
    INTSPU .L1X B27,A5
    MPYSP2DP .M1 A4,A3,A19:A18
    MPYSPDP .M1 A3,A7:A6,A21:A20
    SPDP .S1 A12,A25:A24
    SPINT .L1 A4,A3
    SPTRUNC .L1 A10,A14
    NOP 8

    ADDAB .D2 B15,7,B8
    ADDAH .D2 B18,B4,B9
    SUBAH .D2 B28,B4,B10
    SUBAW .D1 A0,A13,A14
    LDH .D2T1 *+B15[2],A19
    MFENCE
    BNOP .S2 B3,5

    ; Exercise the counted redirect and the standalone system opcode.
    MVK .S2 2,B1
counted_branch:
    [B1] BDEC .S2 counted_branch,B1
    NOP 5
    IDLE
