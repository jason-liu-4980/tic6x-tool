    .sect ".text:fixture_registry_probe"
    .nocmp
    .global fixture_registry_probe
    .ref fixture_registry_table,fixture_registry_object,fixture_registry_storage
fixture_registry_probe:
    STW .D2T2 B3,*B15--[6]
    MVKL .S1 fixture_registry_handler,A3
    MVKH .S1 fixture_registry_handler,A3
    STW .D2T1 A3,*+B15[2]
    MVK .S1 2,A0
    STH .D2T1 A0,*+B15[2]
    MVKL .S1 fixture_registry_object,A4
fixture_registry_register_call:
    CALLP .S2 fixture_registry_construct,B3
 || MVKH .S1 fixture_registry_object,A4
 || ADD .L2 4,B15,B4
    CALLP .S2 fixture_registry_dispatch,B3
 || MVK .L1 2,A4
    LDW .D2T2 *++B15[6],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_registry_selector_probe"
    .nocmp
    .global fixture_registry_selector_probe
fixture_registry_selector_probe:
    STW .D2T2 B3,*B15--[10]
    STDW .D2T2 B11:B10,*+B15[3]
    STW .D2T1 A11,*+B15[8]
    MVKL .S2 fixture_registry_storage+8,B5
    MVKH .S2 fixture_registry_storage+8,B5
    MVK .S2 8,B8
    MV .L2 B5,B11
 || SUB .S2 B5,B8,B10
    MVKL .S1 fixture_registry_handler,A11
    MVKH .S1 fixture_registry_handler,A11
    MVK .S1 3,A7
    MV .L2X A4,B0
    [B0] BNOP .S1 fixture_registry_selector_done,3
    ADD .L1X 4,B15,A4
fixture_registry_init_call:
    [!B0] B .S1 fixture_registry_init
fixture_registry_selector_store:
    [!B0] STH .D2T1 A7,*+B5[0]
    NOP 3
    ADDKPC .S2 fixture_registry_init_return,B3,0
fixture_registry_init_return:
fixture_registry_selector_load:
    LDHU .D2T2 *+B11[0],B4
    STW .D2T1 A11,*+B15[2]
    MV .L1X B10,A4
    NOP 2
    ADDAW .D2 B15,1,B6
fixture_registry_selector_call:
    CALLP .S2 fixture_registry_construct,B3
 || STH .D2T2 B4,*+B15[2]
 || MV .L2 B6,B4
fixture_registry_selector_done:
    LDDW .D2T2 *+B15[3],B11:B10
    LDW .D2T1 *+B15[8],A11
    LDW .D2T2 *++B15[10],B3
    NOP 4
    BNOP .S2 B3,4
    MVK .S1 0,A4

    .sect ".text:fixture_registry_init"
    .nocmp
fixture_registry_init:
    BNOP .S2 B3,0
 || MVK .S1 0,A0
    STH .D1T1 A0,*+A4[0]
fixture_registry_init_store:
    STW .D1T1 A0,*+A4[1]
    NOP 3

    .sect ".text:fixture_registry_construct"
    .nocmp
fixture_registry_construct:
    LDHU .D2T2 *+B4[0],B0
    LDW .D2T1 *+B4[1],A3
    MVKL .S2 fixture_registry_table,B5
    MVKH .S2 fixture_registry_table,B5
    NOP 2
fixture_registry_field_store:
    STW .D1T1 A3,*+A4[1]
fixture_registry_publish:
    STW .D2T1 A4,*+B5[B0]
    BNOP .S2 B3,5

    .sect ".text:fixture_registry_dispatch"
    .nocmp
fixture_registry_dispatch:
    STW .D2T2 B3,*B15--[2]
    MVKL .S1 fixture_registry_table,A3
    MVKH .S1 fixture_registry_table,A3
    LDW .D1T1 *+A3[A4],A5
    NOP 4
    LDW .D1T1 *+A5[1],A0
fixture_registry_load_delay:
    NOP 4
fixture_registry_indirect:
    B .S2X A0
    ADDKPC .S2 fixture_registry_return,B3,4
fixture_registry_return:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_registry_handler"
    .nocmp
fixture_registry_handler:
    BNOP .S2 B3,4
    MVK .S1 19,A4
