    .sect ".text:split_switch"
    .nocmp
    .global split_switch
split_switch:
    EXTU .S1 A4,28,28,A3
    CMPLTU .L1 1,A3,A0
    MV .L1 A0,A1
 || MV .D1 A0,A2
 || [!A0] B .S1 split_first_dispatch
 || MVK .S2 4,B1
    SUB .L1X A3,B1,A0
 || [!A2] MVKL .S1 split_table,A5
    CMPLTU .L1 2,A0,A0
 || [!A2] MVKH .S1 split_table,A5
    [!A1] MVK .L1 1,A0
    SHL .S1 A3,2,A4
 || [!A0] B .S2 split_second_dispatch
    NOP
    MVKL .S1 split_second_table,A5
 || SHL .S2X A3,2,B4
    ADDK .S2 -16,B4
    MVKH .S1 split_second_table,A5
    ADD .L1X A5,B4,A4
    BNOP .S1 split_default,5
split_first_dispatch:
    ADD .L1 A5,A4,A4
    LDW .D1T1 *+A4[0],A5
    NOP 4
    BNOP .S2X A5,5
split_second_dispatch:
    LDW .D1T1 *+A4[0],A5
    NOP 4
    BNOP .S2X A5,5
split_default:
    MVK .S1 -1,A4
    BNOP .S2 B3,5
split_even:
    MVK .S1 20,A4
    BNOP .S2 B3,5
split_odd:
    MVK .S1 21,A4
    BNOP .S2 B3,5

    .sect ".switch:split_switch"
    .align 4
split_table:
    .word split_even, split_odd
split_second_table:
    .word split_even, split_odd, split_even
