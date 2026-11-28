    .sect ".text:compact_operators"
    .global fixture_compact_operators
fixture_compact_operators: .asmfunc
    ADDK .S2 1,B4
    AND .L1 A0,A1,A0
    OR .L1X A1,B1,A1
    XOR .L1 A0,1,A0
    NEG .L2 B0,B0
    CMPGT .L2 B4,B0,B1
    SET .S1 A6,8,8,A6
    CLR .S2 B1,20,20,B1
    EXT .S2 B1,24,24,B3
    EXTU .S2 B3,24,24,B3
    SHR .S1X B5,8,A4
    SSUB .L1 A6,A5,A6

    ADDAW .D2 B15,6,B6
    LDB .D2T2 *B6[0],B0
    BNOP .S2 B3,5
    .endasmfunc

    .sect ".text:compact_high_registers"
    .align 32
    .global fixture_compact_high_registers
fixture_compact_high_registers: .asmfunc
    MV .L1X B0,A17
    ADD .L2 B18,1,B16
    MVK .L1 -1,A18
    SET .S1 A22,8,8,A22
    CLR .S2 B17,20,20,B17
    ADDAW .D2 B15,8,B20
    LDDW .D2T1 *B6[1],A17:A16
    NOP 4
    CMPGTU .L1 A16,A17,A0
    ADDK .S1 1,A18
    BNOP .S2 B3,5
    .endasmfunc

    ; Each packet group uses compatible data-size settings.
    .sect ".text:compact_halfword"
    .global fixture_compact_halfword
fixture_compact_halfword: .asmfunc
    .loop 4
    LDH .D1T1 *A6[A7],A6
    NOP 4
    STH .D2T2 B4,*B5[2]
    NOP 4
    .endloop
    BNOP .S2 B3,5
    .endasmfunc

    .sect ".text:compact_halfword_unsigned"
    .global fixture_compact_halfword_unsigned
fixture_compact_halfword_unsigned: .asmfunc
    .loop 5
    LDHU .D1T2 *A5[5],B1
    NOP 4
    .endloop
    BNOP .S2 B3,5
    .endasmfunc

    .sect ".text:compact_unaligned_double"
    .global fixture_compact_unaligned_double
fixture_compact_unaligned_double: .asmfunc
    .loop 4
    LDNDW .D1T2 *A6(0),B5:B4
    NOP 4
    STNDW .D2T2 B5:B4,*B6++[1]
    NOP 4
    .endloop
    BNOP .S2 B3,5
    .endasmfunc

    .sect ".text:compact_stack"
    .global fixture_compact_stack
fixture_compact_stack: .asmfunc
    .loop 5
    SUBAW .D2 B15,6,B15
    NOP 4
    .endloop
    ADDK .S2 120,B15
    BNOP .S2 B3,5
    .endasmfunc

    .sect ".text:compact_reload"
    .global fixture_compact_reload
fixture_compact_reload: .asmfunc
    MV .L2 B4,B0
    MVC .S2 B4,RILC
    [B0] SPLOOPD 2
 || MVC .S2 B4,ILC
    ADD .D1 A4,1,A4
    NOP 4
    NOP
    NOP
    SPKERNEL 0,0
 || ADD .L1 1,A5,A5
compact_reload_post:
    ADD .L1 1,A4,A4
    SPMASKR
    [B0] BNOP .S1 compact_reload_post,4
    MVK .L2 0,B0
    BNOP .S2 B3,5
    .endasmfunc

    .sect ".text:cross_transfer_mask"
    .nocmp
    .global fixture_cross_transfer_mask
fixture_cross_transfer_mask:
    MVC .S2 B4,ILC
    NOP 3
    SPLOOP 2
    SPMASK D2
 || LDW .D2T1 *+B4[0],A0
 || LDBU .D1T2 *+A4[1],B0
    NOP 3
    NOP
    SPKERNEL 0,0
    BNOP .S2 B3,5
