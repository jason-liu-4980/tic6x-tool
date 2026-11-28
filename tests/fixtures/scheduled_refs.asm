    .sect ".text:scheduled_pointer_probe"
    .nocmp
    .global scheduled_pointer_probe
scheduled_pointer_probe:
    STW .D2T2 B3,*B15--[2]
    MVKL .S2 after_call_leaf,B0
    CALLP .S2 schedule_leaf,B3
    MVKH .S2 after_call_leaf,B0
    STW .D1T2 B0,*+A4[0]
    LDW .D2T2 *++B15[2],B3
    NOP 4
    MVKL .S1 delay_low_leaf,A1
    B .S2 B3
 || MVKL .S1 delay_high_leaf,A3
    MVKH .S1 delay_low_leaf,A1
    MVKH .S1 delay_high_leaf,A3
 || MV .L1 A1,A2
    STNDW .D1T1 A3:A2,*+A4(4)
    NOP 2

    .sect ".text:schedule_leaf"
    .nocmp
schedule_leaf:
    MVK .S1 0,A0
    BNOP .S2 B3,5

    .sect ".text:after_call_leaf"
    .nocmp
after_call_leaf:
    BNOP .S2 B3,5

    .sect ".text:delay_low_leaf"
    .nocmp
delay_low_leaf:
    BNOP .S2 B3,5

    .sect ".text:delay_high_leaf"
    .nocmp
delay_high_leaf:
    BNOP .S2 B3,5
