    .sect ".text:guarded_switch"
    .nocmp
    .global guarded_switch
guarded_switch:
    CMPLTU .L1 3,A4,A0
    [!A0] MVKL .S1 guarded_table,A5
    [A0] B .S1 guarded_default
    [!A0] MVKH .S1 guarded_table,A5
    MV .L1 A4,A3
    NOP 3
    LDW .D1T1 *+A5[A3],A5
    NOP 4
    BNOP .S2X A5,5
guarded_default:
    MVK .S1 -1,A4
    BNOP .S2 B3,5
guarded_even:
    MVK .S1 10,A4
    BNOP .S2 B3,5
guarded_odd:
    MVK .S1 11,A4
    BNOP .S2 B3,5

    .sect ".switch:guarded_switch"
    .align 4
guarded_table:
    .word guarded_even, guarded_odd, guarded_even, guarded_odd
