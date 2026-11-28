    .sect ".text:fixture_slot_writes"
    .nocmp
    .global fixture_slot_writes
    .ref selected_callback,near_callback,fixture_null_hook,fixture_null_gate,fixture_join_slot,fixture_seed
fixture_slot_writes:
    MVKL .S1 selected_callback,A3
    MVKH .S1 selected_callback,A3
    MVKL .S1 fixture_registered_first,A5
    MVKH .S1 fixture_registered_first,A5
    STW .D1T1 A5,*+A3[0]
    STB .D1T1 A4,*+A3(1)
    STW .D1T1 A4,*+A3[0]
    STW .D2T1 A4,*+B14(near_callback)
    BNOP .S2 B3,5

    .sect ".text:fixture_slot_path_probe"
    .nocmp
    .global fixture_slot_path_probe
fixture_slot_path_probe:
    STW .D2T2 B3,*B15--[2]
    MV .L1 A4,A0
    [A0] BNOP .S1 fixture_slot_path_sibling,5
    MVKL .S1 selected_callback,A16
    MVKH .S1 selected_callback,A16
    CALLP .S2 fixture_slot_preserving_leaf,B3
fixture_slot_path_load:
    LDW .D1T1 *+A16[0],A0
    NOP 4
fixture_slot_path_call:
    B .S2X A0
    ADDKPC .S2 fixture_slot_path_return,B3,4
fixture_slot_path_return:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5
fixture_slot_path_sibling:
    MVC .S2 ILC,B2
    MVK .S2 2,B1
    MVC .S2 B1,ILC
    NOP 3
fixture_slot_sibling_loop:
    SPLOOP 2
    ADD .D1 A16,1,A16
    NOP
    NOP
    SPKERNEL 0,0
    NOP 5
    MVC .S2 B2,ILC
    MVK .S1 0,A4
    BNOP .S1 fixture_slot_path_return,5

    .sect ".text:fixture_slot_preserving_leaf"
    .nocmp
fixture_slot_preserving_leaf:
    BNOP .S2 B3,4
fixture_slot_leaf_delay:
    MVK .S1 9,A4

    .sect ".text:fixture_while_slot_probe"
    .nocmp
    .global fixture_while_slot_probe
fixture_while_slot_probe:
    STW .D2T2 B3,*B15--[2]
    MVKL .S2 selected_callback,B8
    MVKH .S2 selected_callback,B8
    MV .L1X B8,A9
    MVK .S2 2,B1
fixture_while_slot_loop:
    [B1] SPLOOPW 6
    LDW .D2T2 *+B8[0],B0
    SUB .L2 B1,1,B1
    NOP
    NOP
    NOP
fixture_while_slot_buffered_load:
    LDW .D1T1 *+A9[0],A16
    NOP
    SPKERNEL 0,0
fixture_while_slot_wait:
    NOP 5
fixture_while_slot_low:
    MVKL .S1 selected_callback,A16
fixture_while_slot_high:
    MVKH .S1 selected_callback,A16
    CALLP .S2 fixture_slot_preserving_leaf,B3
fixture_while_slot_load:
    LDW .D1T2 *+A16[0],B0
    NOP 4
fixture_while_slot_call:
    B .S2 B0
    ADDKPC .S2 fixture_while_slot_return,B3,4
fixture_while_slot_return:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_stack_callback_probe"
    .nocmp
    .global fixture_stack_callback_probe
fixture_stack_callback_probe:
    ADDK .S2 -32,B15
    STW .D2T2 B3,*+B15[1]
    MV .L2X A4,B5
fixture_stack_callback_store:
    STW .D2T2 B5,*+B15[4]
fixture_stack_callback_byte:
    STB .D2T1 A4,*+B15[20]
    MV .L1X B4,A0
    MVKL .S2 fixture_seed,B5
    MVKH .S2 fixture_seed,B5
    MVK .S2 2,B1
    [B1] SPLOOPW 6
    NOP
    SUB .L2 B1,1,B1
    NOP
    NOP
    NOP
fixture_stack_callback_buffered:
    LDB .D2T2 *B5++[1],B4
    NOP
    SPKERNEL 0,0
    NOP
fixture_stack_callback_first:
    LDW .D2T2 *+B15[4],B5
    [A0] BNOP .S1 fixture_stack_callback_second,5
    BNOP .S1 fixture_stack_callback_branch,5
fixture_stack_callback_second:
    LDW .D2T2 *+B15[4],B5
    NOP 4
fixture_stack_callback_branch:
    B .S2 B5
    ADDKPC .S2 fixture_stack_callback_return,B3,4
fixture_stack_callback_return:
    LDW .D2T2 *+B15[1],B3
    NOP 4
    BNOP .S2 B3,4
    ADDK .S2 32,B15

    .sect ".text:fixture_slot_join_probe"
    .nocmp
    .global fixture_slot_join_probe
fixture_slot_join_probe:
    STW .D2T2 B3,*B15--[2]
    MV .L1 A4,A0
    [A0] BNOP .S1 fixture_join_other_low,5
    MVKL .S1 fixture_join_slot,A3
    MVKH .S1 fixture_join_slot,A3
fixture_join_load_first:
    LDW .D1T2 *+A3[0],B0
    BNOP .S1 fixture_join_call,5
fixture_join_other_low:
    MVKL .S2 fixture_join_slot,B4
    MVKH .S2 fixture_join_slot,B4
fixture_join_load_second:
    LDW .D2T2 *+B4[0],B0
    NOP 4
fixture_join_call:
    B .S2 B0
    ADDKPC .S2 fixture_join_return,B3,4
fixture_join_return:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_slot_delay_store_probe"
    .nocmp
    .global fixture_slot_delay_store_probe
fixture_slot_delay_store_probe:
    STW .D2T2 B3,*B15--[2]
fixture_join_store_low:
    MVKL .S1 fixture_registered_first,A0
    MVKH .S1 fixture_registered_first,A0
    MVKL .S1 fixture_join_slot,A4
    MVKH .S1 fixture_join_slot,A4
    B .S1 fixture_registered_first
    ADDKPC .S2 fixture_join_store_return,B3,3
fixture_join_store:
    STW .D1T1 A0,*+A4[0]
fixture_join_store_return:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_predicated_call"
    .nocmp
    .global fixture_predicated_call
fixture_predicated_call:
    STW .D2T2 B3,*B15--[2]
    MV .L1 A4,A0
    [A0] MVKL .S1 fixture_registered_first,A3
fixture_predicated_high:
    [A0] MVKH .S1 fixture_registered_first,A3
    [!A0] BNOP .S1 fixture_predicated_return,4
fixture_predicated_branch:
    [A0] B .S2X A3
    ADDKPC .S2 fixture_predicated_return,B3,4
fixture_predicated_return:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_startup_hook_probe"
    .nocmp
    .global fixture_startup_hook_probe
fixture_startup_hook_probe:
    STW .D2T2 B3,*B15--[2]
    MVC .S2 B4,ILC
    LDW .D2T2 *+B14(fixture_null_hook),B2
    LDW .D2T2 *+B14(fixture_null_gate),B1
    MVK .L2 0,B4
    MVK .L2 0,B3
    NOP 2
    [B2] MVK .L2 1,B4
    [B1] MVK .L2 1,B3
fixture_startup_hook_guard:
    AND .L2 B3,B4,B0
fixture_startup_hook_skip:
    [!B0] B .S1 fixture_startup_restore_guard
fixture_startup_hook_branch:
    [B0] B .S2 B2
    NOP 4
    ADDKPC .S2 fixture_startup_hook_reload,B3,0
fixture_startup_hook_reload:
    LDW .D2T2 *+B14(fixture_null_hook),B2
    LDW .D2T2 *+B14(fixture_null_gate),B1
    NOP 4
fixture_startup_restore_guard:
    MVK .L2 0,B4
    MVK .L2 0,B3
    [B2] MVK .L2 1,B4
    [B1] MVK .L2 1,B3
    AND .L2 B3,B4,B0
fixture_startup_restore_skip:
    [!B0] B .S1 fixture_startup_hook_return
fixture_startup_restore_branch:
    [B0] B .S2 B1
    NOP 4
    ADDKPC .S2 fixture_startup_hook_return,B3,0
fixture_startup_hook_return:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,4
    MVK .S1 0,A4

    .sect ".text:fixture_mvc_hook_probe"
    .nocmp
    .global fixture_mvc_hook_probe
fixture_mvc_hook_probe:
    STW .D2T2 B3,*B15--[2]
    MVKL .S1 fixture_null_hook,A3
    MVKH .S1 fixture_null_hook,A3
fixture_mvc_control_read:
    MVC .S2 ILC,B0
fixture_mvc_hook_load:
    LDW .D1T2 *+A3[0],B0
    NOP 4
    [!B0] BNOP .S1 fixture_mvc_hook_return,4
fixture_mvc_hook_branch:
    [B0] B .S2 B0
    ADDKPC .S2 fixture_mvc_hook_return,B3,4
fixture_mvc_hook_return:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,4
    MVK .S1 0,A4

    .sect ".text:fixture_exit_snapshot"
    .nocmp
    .global fixture_exit_snapshot,fixture_exit_sink
fixture_exit_snapshot:
    MVK .S1 -1,A3
    MVKH .S1 0xffff0000,A3
fixture_exit_sentinel:
    MVK .S1 -1,A4
fixture_exit_compare:
    CMPEQ .L1 A3,A4,A0
    [A0] B .S1 fixture_exit_after_profile
fixture_exit_profile_call:
    [!A0] B .S2X A3
    NOP 4
    ADDKPC .S2 fixture_exit_profile_resume,B3,0
fixture_exit_profile_resume:
    NOP
fixture_exit_after_profile:
    MVKL .S2 fixture_null_hook,B4
    MVKH .S2 fixture_null_hook,B4
fixture_exit_callback_load:
    LDW .D2T2 *+B4[0],B0
    NOP 4
fixture_exit_first_redirect:
    [!B0] B .S1 fixture_exit_between
fixture_exit_second_redirect:
    [!B0] B .S2 fixture_exit_sink
fixture_exit_callback_call:
    [B0] B .S2 B0
    NOP 3
    ADDKPC .S2 fixture_exit_finish,B3,1
fixture_exit_finish:
    B .S1 fixture_exit_sink
    NOP 5
fixture_exit_between:
    NOP
    B .S1 fixture_exit_sink
    NOP 5

    .sect ".text:fixture_exit_sink"
    .nocmp
fixture_exit_sink:
    BNOP .S1 fixture_exit_sink,5

    .sect ".text:fixture_context_probe"
    .nocmp
    .global fixture_context_probe
fixture_context_probe:
    STW .D2T2 B3,*B15--[2]
    MVKL .S1 fixture_registered_first,A4
    CALLP .S2 fixture_context_callee,B3
 || MVKH .S1 fixture_registered_first,A4
    MVKL .S1 fixture_registered_second,A4
    CALLP .S2 fixture_context_callee,B3
 || MVKH .S1 fixture_registered_second,A4
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_context_callee"
    .nocmp
fixture_context_callee:
    STW .D2T2 B3,*B15--[2]
    STDW .D2T2 B11:B10,*B15--[1]
    MV .L2X A4,B10
    MVK .S1 7,A4
    B .S2 B10
    ADDKPC .S2 fixture_context_return,B3,4
fixture_context_return:
    LDDW .D2T2 *++B15[1],B11:B10
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_default_probe"
    .nocmp
    .global fixture_default_probe
fixture_default_probe:
    STW .D2T2 B3,*B15--[2]
    MV .L2X A4,B4
    MVKL .S1 fixture_registered_first,A4
fixture_unknown_guard_call:
    CALLP .S2 fixture_default_mux,B3
 || MVKH .S1 fixture_registered_first,A4
    MVKL .S1 fixture_registered_first,A4
fixture_zero_guard_call:
    CALLP .S2 fixture_default_mux,B3
 || MVKH .S1 fixture_registered_first,A4
 || MVK .L2 0,B4
    MVKL .S1 fixture_registered_first,A4
fixture_nonzero_guard_call:
    CALLP .S2 fixture_default_mux,B3
 || MVKH .S1 fixture_registered_first,A4
 || MVK .L2 1,B4
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_default_mux"
    .nocmp
fixture_default_mux:
    STW .D2T2 B3,*B15--[2]
    STDW .D2T2 B11:B10,*B15--[1]
    MV .L2 B4,B0
    MV .L2X A4,B11
    [!B0] MVKL .S2 fixture_registered_second,B11
    [!B0] MVKH .S2 fixture_registered_second,B11
fixture_forward_call:
    CALLP .S2 fixture_context_callee,B3
 || MV .L1X B11,A4
    LDDW .D2T2 *++B15[1],B11:B10
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_path_probe"
    .nocmp
    .global fixture_path_probe
fixture_path_probe:
    STW .D2T2 B3,*B15--[2]
    MV .L2X A4,B4
    MVKL .S1 fixture_registered_first,A4
    CALLP .S2 fixture_path_callee,B3
 || MVKH .S1 fixture_registered_first,A4
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_path_callee"
    .nocmp
fixture_path_callee:
    STW .D2T2 B3,*B15--[2]
    STDW .D2T2 B11:B10,*B15--[1]
    MV .L2X A4,B10
    MV .L2 B4,B0
    MVK .S1 0,A4
    [!B0] BNOP .S1 fixture_path_return,4
fixture_path_dispatch:
    [B0] B .S2 B10
 || [!B0] MVK .L2 0,B0
    ADDKPC .S2 fixture_path_return,B3,4
fixture_path_return:
    LDDW .D2T2 *++B15[1],B11:B10
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_registered_first"
    .nocmp
fixture_registered_first:
    BNOP .S2 B3,4
    MVK .S1 10,A4

    .sect ".text:fixture_registered_second"
    .nocmp
fixture_registered_second:
    BNOP .S2 B3,4
    MVK .S1 11,A4
