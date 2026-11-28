    .sect ".const"
    .align 4
readonly_slots:
    .word 0
    .word readonly_leaf

    .sect ".text:fixture_start"
    .global c66_fixture_start
    .ref __TI_STATIC_BASE,c66_fixture_entry
c66_fixture_start:
    MVKL .S2 __TI_STATIC_BASE,B14
    MVKH .S2 __TI_STATIC_BASE,B14
    B .S1 c66_fixture_entry
    NOP 5

    .text
    .global pointer_probe
    .ref selected_callback,near_callback
pointer_probe:
    STW .D2T2 B3,*B15--[2]
    MVKL .S1 readonly_slots,A3
    MVKH .S1 readonly_slots,A3
    LDW .D1T1 *+A3[1],A4
    NOP 4
    MV .L1 A4,A3
    B .S2X A3
    ADDKPC .S2 read_return,B3,4
read_return:
    MVKL .S1 selected_callback,A3
    MVKH .S1 selected_callback,A3
    LDW .D1T1 *+A3[0],A4
    NOP 4
    B .S2X A4
    ADDKPC .S2 writable_return,B3,4
writable_return:
    LDW .D2T1 *+B14(near_callback),A4
    NOP 4
    B .S2X A4
    ADDKPC .S2 near_return,B3,4
near_return:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5
readonly_leaf:
    BNOP .S2 B3,5
