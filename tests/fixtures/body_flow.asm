    .sect ".text:body_queue"
    .nocmp
    .global body_queue
body_queue: .asmfunc
    B .S1 body_stage+4
    B .S2 B3
    NOP 4
body_skipped:
    MVK .S1 99,A4
body_stage:
    MVK .S1 98,A4
 || MVK .S2 23,B4
body_after_stage:
    MVK .S1 97,A4
    .endasmfunc

    .sect ".text:body_rts_probe"
    .nocmp
    .global body_rts_probe
body_rts_probe: .asmfunc
    CALLP .S1 body_push,A3
    ADD .L1 A4,1,A4
    CALLP .S1 body_pop,A3
body_after_pop:
    MVK .S1 96,A4
    .endasmfunc

    .sect ".text:body_push"
    .nocmp
body_push:
    STW .D2T2 B3,*B15--[2]
    BNOP .S2X A3,5

    .sect ".text:body_pop"
    .nocmp
body_pop:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:body_skip_probe"
    .nocmp
    .global body_skip_probe
body_skip_probe: .asmfunc
    BNOP .S1 body_skip_target,5
body_skip_word:
    MVK .S1 95,A4
body_skip_target:
    BNOP .S2 B3,5
    .endasmfunc

    .sect ".text:body_register_probe"
    .nocmp
    .global body_register_probe
body_register_probe:
    STW .D2T2 B3,*B15--[2]
    CALLP .S2 body_copied_return,B3
    CALLP .S2 body_register_wrapper,B3
    CALLP .S2 body_branched_return,B3
    CALLP .S2 body_pipeline_caller,B3
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:body_copied_return"
    .nocmp
body_copied_return:
    CALLP .S2 body_preserving_leaf,B3
 || MV .L1X B3,A7
body_copied_exit:
    BNOP .S2X A7,5

    .sect ".text:body_preserving_leaf"
    .nocmp
body_preserving_leaf:
    BNOP .S2 B3,4
body_preserving_delay:
    MVK .S1 0,A4

    .sect ".text:body_branched_return"
    .nocmp
body_branched_return:
    MV .L1X B3,A7
body_delayed_leaf_call:
    B .S1 body_branched_leaf
body_delayed_leaf_link:
    ADDKPC .S2 body_delayed_leaf_resume,B3,4
body_delayed_leaf_resume:
    BNOP .S2X A7,5

    .sect ".text:body_branched_leaf"
    .nocmp
body_branched_leaf:
    MV .L2X A4,B0
    [B0] BNOP .S1 body_leaf_alternate,5
body_leaf_direct_exit:
    BNOP .S2 B3,4
    MVK .S1 0,A4
body_leaf_alternate:
    MV .L1X B3,A3
body_leaf_alternate_exit:
    BNOP .S2X A3,4
    MVK .S1 1,A4

    .sect ".text:body_register_wrapper"
    .nocmp
body_register_wrapper:
    MVKL .S1 body_register_target,A3
    MVKH .S1 body_register_target,A3
body_register_jump:
    BNOP .S2X A3,4
    MVK .S1 2,A4

    .sect ".text:body_register_target"
    .nocmp
body_register_target:
    BNOP .S2 B3,4
    ADD .L1 1,A4,A4

    .sect ".text:body_pipeline_return"
    .nocmp
body_pipeline_return:
    MVK .S2 3,B4
    MVC .S2 B4,ILC
    NOP 3
    SPLOOP 2
body_pipeline_mask:
    SPMASK L1
 || MV .L1X B3,A7
    NOP
    NOP
    SPKERNEL 0,0
 || ADD .D1 A4,1,A4
body_pipeline_exit:
    BNOP .S2X A7,5

    .sect ".text:body_pipeline_caller"
    .nocmp
body_pipeline_caller:
    CALLP .S2 body_pipeline_return,B3
 || MV .L1X B3,A6
body_pipeline_caller_exit:
    BNOP .S2X A6,5

    .sect ".text:fixture_startup_dispatch"
    .nocmp
    .global fixture_startup_dispatch
    .ref fixture_startup_streams
fixture_startup_dispatch:
    CMPGT .L1 0,A4,A2
    MVKL .S1 fixture_startup_streams,A3
    MVKH .S1 fixture_startup_streams,A3
    MVK .S2 3,B6
    CMPGT .L2X B6,A4,B6
    XOR .L1 1,A2,A2
    ADDAD .D1 A3,A4,A3
    AND .L2X B6,A2,B0
fixture_startup_predicate_copy:
    MV .L2 B0,B1
 || [!B0] BNOP .S1 fixture_startup_fail,2
 || [B0] LDW .D1T2 *+A3[0],B0
    NOP
    [!B1] MVK .L2 1,B0
    NOP
    [!B0] BNOP .S1 fixture_startup_fail,4
 || [B0] LDW .D2T2 *+B0[1],B5
fixture_startup_forward:
    [B0] B .S2 B5
    LDW .D1T1 *+A3[1],A4
    NOP 4
fixture_startup_fail:
    BNOP .S2 B3,4
    MVK .S1 -1,A4

    .sect ".text:fixture_zero_forward"
    .nocmp
    .global fixture_zero_forward
    .ref fixture_null_hook
fixture_zero_forward:
    MVKL .S1 fixture_null_hook,A4
    MVKH .S1 fixture_null_hook,A4
    LDW .D1T1 *A4[0],A2
    MVK .S2 0,B2
    CMPEQ .L2 4,B4,B0
    NOP 2
fixture_zero_forward_test:
    [A2] MVK .S2 1,B2
    AND .L2 B0,B2,B0
fixture_zero_forward_gate:
    [!B0] BNOP .S1 fixture_zero_forward_done,5
fixture_zero_forward_branch:
    [B0] BNOP .S2X A2,5
fixture_zero_forward_done:
    BNOP .S2 B3,4
    MVK .S1 0,A4

    .sect ".text:fixture_clear_forward"
    .nocmp
    .global fixture_clear_forward
fixture_clear_forward:
    MVKL .S1 fixture_null_hook,A4
    MVKH .S1 fixture_null_hook,A4
    MVK .S2 0,B0
    BNOP .S2 B3,4
fixture_clear_forward_store:
    STW .D1T2 B0,*A4[0]

    .sect ".text:fixture_startup_call_probe"
    .nocmp
    .global fixture_startup_call_probe
fixture_startup_call_probe:
    STW .D2T2 B3,*B15--[2]
    STW .D2T1 A10,*B15--[2]
    MVKL .S1 fixture_startup_streams,A3
    MVKH .S1 fixture_startup_streams,A3
    MVK .S2 3,B4
    CMPGT .L2X B4,A4,B0
    [!B0] MVK .S1 1,A0
fixture_startup_call_compare:
    [B0] CMPGT .L1 0,A4,A0
    ADDAD .D1 A3,A4,A10
fixture_startup_call_bypass:
    MVK .S2 0,B2
    [B2] BNOP .S1 fixture_startup_call_first,5
fixture_startup_call_range:
    [A0] BNOP .S1 fixture_startup_call_fail,5
    CALLP .S2 fixture_startup_call_leaf,B3
fixture_startup_call_first:
    LDW .D1T1 *+A10[0],A0
    NOP 4
    [!A0] BNOP .S1 fixture_startup_call_fail,5
fixture_startup_call_second:
    LDW .D1T1 *+A0[1],A3
    NOP 4
fixture_startup_call_branch:
    B .S2X A3
    ADDKPC .S2 fixture_startup_call_return,B3,4
fixture_startup_call_return:
    LDW .D2T1 *++B15[2],A10
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5
fixture_startup_call_fail:
    MVK .S1 -1,A4
    BNOP .S1 fixture_startup_call_return,5

    .sect ".text:fixture_startup_call_leaf"
    .nocmp
fixture_startup_call_leaf:
    BNOP .S2 B3,5

    .sect ".text:fixture_returned_callback_probe"
    .nocmp
    .global fixture_returned_callback_probe
    .ref fixture_startup_device
fixture_returned_callback_probe:
    STW .D2T2 B3,*B15--[2]
    MVKL .S2 fixture_startup_device,B4
    MVKH .S2 fixture_startup_device,B4
fixture_returned_callback_gate:
    MVK .S2 0,B0
    [B0] BNOP .S1 fixture_returned_callback_load,5
fixture_returned_callback_call:
    CALLP .S2 fixture_returned_pointer,B3
fixture_returned_callback_load:
    LDW .D1T1 *+A4[1],A3
    NOP 4
fixture_returned_callback_branch:
    B .S2X A3
    ADDKPC .S2 fixture_returned_callback_return,B3,4
fixture_returned_callback_return:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_returned_pointer"
    .nocmp
fixture_returned_pointer:
fixture_returned_pointer_link:
    MV .L1X B3,A7
    MV .L1 A4,A0
    [A0] BNOP .S1 fixture_returned_pointer_alternate,5
fixture_returned_pointer_default:
    BNOP .S2X A7,2
    MVKL .S1 fixture_startup_device,A3
    MVKH .S1 fixture_startup_device,A3
fixture_returned_pointer_move:
    MV .L1 A3,A4
fixture_returned_pointer_alternate:
    BNOP .S2X A7,4
    MV .L1X B4,A4

    .sect ".text:fixture_context_launch"
    .nocmp
    .global fixture_context_launch
fixture_context_launch:
    STW .D2T2 B3,*B15--[4]
    MVKL .S2 fixture_context_user_task,B5
    MVKH .S2 fixture_context_user_task,B5
fixture_context_user_store:
    STW .D2T2 B5,*B15[2]
    ADD .L2 4,B15,B4
fixture_context_prepare_call:
    CALLP .S2 fixture_context_prepare,B3
    LDW .D2T2 *++B15[4],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_context_prepare"
    .nocmp
    .global fixture_context_prepare
fixture_context_prepare:
    STW .D2T2 B3,*B15--[2]
    LDW .D2T2 *B4[1],B8
    MVKL .S2 fixture_context_task,B4
    MVKH .S2 fixture_context_task,B4
    MVKL .S2 fixture_context_enter,B6
    MVKH .S2 fixture_context_enter,B6
    MVKL .S1 fixture_context_exit,A6
    MVKH .S1 fixture_context_exit,A6
fixture_context_builder_call:
    CALLP .S2 fixture_context_builder,B3
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_context_builder"
    .nocmp
fixture_context_builder:
    STW .D1T1 A6,*A4--[1]
fixture_context_task_store:
    STW .D1T2 B4,*A4--[1]
    STW .D1T2 B8,*A4--[1]
    STW .D1T1 A8,*A4--[1]
    MVKL .S1 fixture_context_glue,A3
    MVKH .S1 fixture_context_glue,A3
    STW .D1T1 A3,*A4--[1]
    MVK .L1 0,A1
    MVK .L1 1,A2
fixture_context_frame_loop:
    [A2] B .S1 fixture_context_frame_loop
    STW .D1T1 A1,*A4--[1]
    SUB .L1 A2,1,A2
    NOP 3
    STW .D1T2 B6,*A4--[1]
    BNOP .S2 B3,5

    .sect ".text:fixture_context_switch"
    .nocmp
    .global fixture_context_switch
fixture_context_switch:
    STW .D2T2 B3,*B15--[4]
    STW .D1T2 B15,*+A4[0]
fixture_context_saved_pc:
    STW .D2T2 B3,*+B15[1]
    LDW .D2T2 *+B4[0],B15
    NOP 4
    LDW .D2T2 *+B15[1],B4
    NOP 4
fixture_context_switch_branch:
    B .S2 B4
fixture_context_switch_link:
    LDW .D2T2 *++B15[4],B3
    NOP 4

    .sect ".text:fixture_context_schedule"
    .nocmp
    .global fixture_context_schedule
fixture_context_schedule:
    STW .D2T2 B3,*B15--[2]
fixture_context_schedule_call:
    CALLP .S2 fixture_context_switch,B3
 || MV .L1 A4,A0
fixture_context_schedule_resume:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_context_glue"
    .nocmp
fixture_context_glue:
    LDW .D2T2 *+B15[3],B2
    LDW .D2T1 *+B15[1],A4
    LDW .D2T2 *+B15[2],B4
    LDW .D2T2 *++B15[4],B3
    NOP
fixture_context_glue_branch:
    B .S2 B2
    NOP 5

    .sect ".text:fixture_context_entries"
    .nocmp
fixture_context_enter:
    BNOP .S2 B3,5
fixture_context_task:
    B .S2 B4
    NOP 5
fixture_context_user_task:
    BNOP .S2 B3,5
fixture_context_exit:
    BNOP .S2 B3,5

    .sect ".text:fixture_mixed_probe"
    .nocmp
    .global fixture_mixed_probe
fixture_mixed_probe:
    STW .D2T2 B3,*B15--[2]
    MV .L1 A4,A1
    MVKL .S2 fixture_mixed_leaf,B5
    MVKH .S2 fixture_mixed_leaf,B5
    MVK .L1 0,A0
fixture_mixed_predicate_write:
    [A1] MVK .L1 1,A0
    [A1] B .S1 fixture_mixed_skip
fixture_mixed_branch:
    [!A0] B .S2 B5
    NOP 4
fixture_mixed_link:
    ADDKPC .S2 fixture_mixed_resume,B3,0
fixture_mixed_resume:
    BNOP .S1 fixture_mixed_join,5
fixture_mixed_skip:
    MVK .L1 3,A4
fixture_mixed_join:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_mixed_leaf"
    .nocmp
fixture_mixed_leaf:
    BNOP .S2 B3,4
    MVK .L1 4,A4

    .sect ".text:fixture_linker_probe"
    .nocmp
    .global fixture_linker_probe
    .ref fixture_path_only_leaf
fixture_linker_probe:
    STW .D2T2 B3,*B15--[2]
    CALLP .S2 fixture_control_first,B3
    CALLP .S2 fixture_control_last,B3
    CALLP .S2 fixture_optasm_leaf,B3
fixture_path_only_call:
    B .S2 fixture_path_only_leaf
 || ADD .L2 1,B3,B2
    ADDKPC .S2 fixture_linker_resume,B3,4
fixture_linker_resume:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_shared_control"
    .nocmp
    .global fixture_control_first,fixture_control_middle,fixture_control_last
fixture_control_first:
    BNOP .S2 B3,4
    MVC .S2 CSR,B0
fixture_control_middle:
    BNOP .S2 B3,4
fixture_control_middle_mvc:
    MVC .S2 IER,B0
fixture_control_last:
    BNOP .S2 B3,4
    MVC .S2 IFR,B0

    .sect ".text:optasm"
    .nocmp
    .global fixture_optasm_leaf
fixture_optasm_leaf:
    BNOP .S2 B3,4
    MVK .L2 0,B0

    .sect ".text:fixture_scheduled_probe"
    .nocmp
    .global fixture_scheduled_probe
fixture_scheduled_probe:
    STW .D2T2 B3,*B15--[2]
    CALLP .S2 fixture_delay_predicate_probe,B3
    CALLP .S2 fixture_interior_probe,B3
    B .S1 fixture_scheduled_landing
    NOP 1
fixture_scheduled_call:
    B .S2 fixture_scheduled_callee
    NOP 3
fixture_scheduled_nominal_link:
    ADDKPC .S2 fixture_scheduled_nominal_resume,B3,1
fixture_scheduled_nominal_resume:
    BNOP .S1 fixture_scheduled_resume,5
fixture_scheduled_landing:
    ADDKPC .S2 fixture_scheduled_resume,B3,0
    NOP 1
fixture_scheduled_resume:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_scheduled_group"
    .nocmp
fixture_scheduled_callee:
    BNOP .S1 fixture_scheduled_worker,5
fixture_scheduled_separator:
    BNOP .S2 B3,5
fixture_scheduled_worker:
    BNOP .S2 B3,5

    .sect ".text:fixture_delay_predicate_probe"
    .nocmp
fixture_delay_predicate_probe:
    STW .D2T2 B3,*B15--[2]
    CMPLTSP .S1 A4,A6,A0
fixture_delay_predicate_copy:
    MV .L1 A0,A1
fixture_delay_predicate_gate:
    [!A0] BNOP .S1 fixture_delay_predicate_false,4
 || [!A1] MVK .L1 0,A0
    [ A0] BNOP .S1 fixture_delay_predicate_true,0
    NOP 5
fixture_delay_predicate_true:
    CALLP .S2 fixture_scheduled_separator,B3
    BNOP .S1 fixture_delay_predicate_exit,5
fixture_delay_predicate_false:
    CALLP .S2 fixture_scheduled_separator,B3
fixture_delay_predicate_exit:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_interior_probe"
    .nocmp
fixture_interior_probe:
    STW .D2T2 B3,*B15--[2]
    MVKL .S2 fixture_interior_delay+4,B8
    MVKH .S2 fixture_interior_delay+4,B8
    STW .D2T2 B8,*B15[1]
    CALLP .S2 fixture_interior_leaf,B3
    CALLP .S2 fixture_interior_next,B3
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_interior_leaf"
    .nocmp
fixture_interior_leaf:
    BNOP .S2 B3,4
fixture_interior_delay:
    ADD .L1 1,A4,A4
 || MV .L2 B4,B2
    .align 32
fixture_interior_next:
    BNOP .S2 B3,5
