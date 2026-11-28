    .sect ".text:fixture_notify_probe"
    .nocmp
    .global fixture_notify_probe
    .ref fixture_notify_words
fixture_notify_probe:
    STW .D2T2 B3,*B15--[2]
    STDW .D2T2 B11:B10,*B15--[1]
    MV .L2X A4,B10
    MVKL .S1 fixture_notify_first,A3
    MVKH .S1 fixture_notify_first,A3
    CALLP .S2 fixture_notify_register,B3
 || MV .L2X A3,B4
 || MVK .L1 0,A4
    MVKL .S1 fixture_notify_second,A3
    MVKH .S1 fixture_notify_second,A3
    CALLP .S2 fixture_notify_register,B3
 || MV .L2X A3,B4
 || MVK .L1 1,A4
    MVKL .S1 fixture_notify_first,A4
    CALLP .S2 fixture_notify_fixed_register,B3
 || MVKH .S1 fixture_notify_first,A4
    CALLP .S2 fixture_notify_fixed_dispatch,B3
 || MV .L2 B10,B4
    CALLP .S2 fixture_notify_dispatch,B3
 || MV .L1X B10,A4
    MVKL .S1 fixture_notify_words,A4
    CALLP .S2 fixture_notify_tail,B3
 || MVKH .S1 fixture_notify_words,A4
    LDDW .D2T2 *++B15[1],B11:B10
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_notify_register"
    .nocmp
fixture_notify_register:
    MVKL .S1 fixture_notify_words,A5
    MVKH .S1 fixture_notify_words,A5
    SHL .S1 A4,2,A0
    ADD .L1 A5,A0,A4
    LDW .D1T1 *+A4[1],A0
    NOP 4
    [!A0] MV .L1X B4,A3
fixture_notify_table_store:
    [!A0] STW .D1T1 A3,*+A4[1]
    BNOP .S2 B3,5

    .sect ".text:fixture_notify_fixed_register"
    .nocmp
fixture_notify_fixed_register:
    BNOP .S2 B3,2
    MV .L1 A4,A3
 || MVKL .S1 fixture_notify_words+68,A4
    MVKH .S1 fixture_notify_words+68,A4
    STW .D1T1 A3,*+A4[0]

    .sect ".text:fixture_notify_fixed_dispatch"
    .nocmp
fixture_notify_fixed_dispatch:
    STW .D2T2 B3,*B15--[2]
    MVKL .S1 fixture_notify_words+68,A5
    MVKH .S1 fixture_notify_words+68,A5
    MV .L2 B4,B0
    [B0] BNOP .S1 fixture_notify_alt,5
    MV .L1 A5,A4
    BNOP .S1 fixture_notify_join,5
fixture_notify_alt:
    MV .S1 A5,A4
fixture_notify_join:
    LDW .D1T1 *+A4[0],A0
    NOP 4
    [!A0] BNOP .S1 fixture_notify_fixed_return,5
fixture_notify_fixed_call:
    [A0] B .S2X A0
    ADDKPC .S2 fixture_notify_fixed_return,B3,4
fixture_notify_fixed_return:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_notify_dispatch"
    .nocmp
fixture_notify_dispatch:
    STW .D2T2 B3,*B15--[2]
    SHRU .S1 A4,28,A3
fixture_notify_selector:
    EXTU .S1 A3,16,14,A3
    MVKL .S1 fixture_notify_words,A6
    MVKH .S1 fixture_notify_words,A6
    ADD .L1 A6,A3,A4
    LDW .D1T1 *+A4[1],A2
    NOP 4
    [!A2] BNOP .S1 fixture_notify_return,5
fixture_notify_table_call:
    [A2] B .S2X A2
    ADDKPC .S2 fixture_notify_return,B3,4
fixture_notify_return:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_notify_tail"
    .nocmp
fixture_notify_tail:
    STW .D2T2 B3,*B15--[2]
    MV .L1 A4,A8
    ADDAD .D1 A8,8,A3
    LDW .D1T1 *+A3[1],A0
    NOP 4
    [!A0] BNOP .S1 fixture_notify_tail_return,4
fixture_notify_tail_branch:
    [A0] B .S2X A0
fixture_notify_tail_restore:
    [A0] LDW .D2T2 *++B15[2],B3
    [A0] MVK .S1 0,A4
    NOP 2
    NOP 1
fixture_notify_tail_return:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_notify_first"
    .nocmp
fixture_notify_first:
    BNOP .S2 B3,4
    MVK .S1 41,A4

    .sect ".text:fixture_notify_second"
    .nocmp
fixture_notify_second:
    BNOP .S2 B3,4
    MVK .S1 42,A4

    .sect ".text:fixture_cursor_probe"
    .nocmp
    .global fixture_cursor_probe
    .ref fixture_cursor_words
fixture_cursor_probe:
    ADDK .S2 -32,B15
    STW .D2T2 B3,*+B15[4]
    CALLP .S2 fixture_cursor_amr_probe,B3
fixture_cursor_registered_index:
    MVK .S1 5,A0
    STW .D2T1 A0,*+B15[1]
    MVKL .S1 fixture_notify_first,A3
    MVKH .S1 fixture_notify_first,A3
    STW .D2T1 A3,*+B15[2]
    MVK .S1 0,A0
    STW .D2T1 A0,*+B15[3]
fixture_cursor_register_call:
    CALLP .S2 fixture_cursor_register,B3
 || ADD .L2 4,B15,B4
fixture_cursor_reader_call:
    CALLP .S2 fixture_cursor_reader,B3
 || MVK .S1 1,A4
    LDW .D2T2 *+B15[4],B3
    NOP 4
    BNOP .S2 B3,4
    ADDK .S2 32,B15

    .sect ".text:fixture_cursor_register"
    .nocmp
fixture_cursor_register:
    MV .L1X B4,A8
    LDW .D1T2 *+A8[0],B2
    LDW .D1T1 *+A8[1],A0
    LDW .D1T1 *+A8[2],A1
    MVKL .S2 fixture_cursor_words,B4
    MVKH .S2 fixture_cursor_words,B4
fixture_cursor_amr_site:
    NOP
    NOP
    ADDAW .D2 B4,B2,B4
fixture_cursor_store:
    STW .D2T1 A0,*+B4[1]
fixture_cursor_argument_store:
    STW .D2T1 A1,*+B4[10]
    BNOP .S2 B3,5

    .sect ".text:fixture_cursor_amr_probe"
    .nocmp
fixture_cursor_amr_probe:
    MVC .S2 AMR,B2
    MVK .S2 1,B0
fixture_cursor_real_amr_write:
    MVC .S2 B0,AMR
    NOP 3
    MVC .S2 B2,AMR
    BNOP .S2 B3,5

    .sect ".text:fixture_cursor_reader"
    .nocmp
fixture_cursor_reader:
    STW .D2T2 B3,*B15--[2]
    STDW .D2T2 B11:B10,*B15--[1]
    STDW .D2T1 A11:A10,*B15--[1]
    SHL .S1 A4,4,A10
    MVKL .S1 fixture_cursor_words+4,A5
    MVKH .S1 fixture_cursor_words+4,A5
    ADD .L1 A5,A10,A11
    MVK .S2 0,B10
fixture_cursor_argument_first_low:
    MVKL .S1 fixture_cursor_words+40,A3
fixture_cursor_first_load:
    LDW .D1T1 *+A11[0],A2
    BNOP .S1 fixture_cursor_check,5
fixture_cursor_next_load:
    LDW .D1T1 *+A11[0],A2
    NOP 4
fixture_cursor_argument_next_low:
    MVKL .S1 fixture_cursor_words+40,A3
fixture_cursor_check:
    MVKH .S1 fixture_cursor_words+40,A3
    ADD .L1 A3,A10,A4
    [!A2] BNOP .S1 fixture_cursor_advance,4
 || [A2] LDW .D1T1 *+A4[0],A4
fixture_cursor_dispatch:
    [A2] B .S2X A2
    ADDKPC .S2 fixture_cursor_advance,B3,4
fixture_cursor_advance:
    ADD .L2 B10,1,B10
    CMPLTU .L2 B10,4,B0
    [B0] B .S1 fixture_cursor_next_load
fixture_cursor_increment:
    [B0] ADD .L1 4,A11,A11
fixture_cursor_argument_increment:
    [B0] ADD .L1 4,A10,A10
    NOP 3
    LDDW .D2T1 *++B15[1],A11:A10
    LDDW .D2T2 *++B15[1],B11:B10
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_guarded_store_probe"
    .nocmp
    .global fixture_guarded_store_probe
    .ref fixture_guarded_store_table
fixture_guarded_store_probe:
    ADDK .S2 -32,B15
    STW .D2T2 B3,*+B15[4]
    MVKL .S1 fixture_notify_first,A3
    MVKH .S1 fixture_notify_first,A3
    STW .D2T1 A3,*+B15[2]
fixture_guarded_store_flag:
    MVK .S1 4,A0
    STB .D2T1 A0,*+B15[4]
    MVKL .S1 fixture_guarded_store_table,A4
    MVKH .S1 fixture_guarded_store_table,A4
    MVK .S2 0,B4
fixture_guarded_store_dma:
    CALLP .S2 fixture_guarded_store_thunk,B3
 || ADD .L1X 4,B15,A6
    MVK .S1 1,A0
    STB .D2T1 A0,*+B15[4]
    MVKL .S1 fixture_guarded_store_table,A4
    MVKH .S1 fixture_guarded_store_table,A4
    MVK .S2 1,B4
fixture_guarded_store_cpu:
    CALLP .S2 fixture_guarded_store,B3
 || ADD .L1X 4,B15,A6
    LDW .D2T2 *+B15[4],B3
    NOP 4
    BNOP .S2 B3,4
    ADDK .S2 32,B15

    .sect ".text:fixture_guarded_store_thunk"
    .nocmp
fixture_guarded_store_thunk:
    MVKL .S2 fixture_guarded_store,B9
    MVKH .S2 fixture_guarded_store,B9
    B .S2 B9
    NOP 5

    .sect ".text:fixture_guarded_store"
    .nocmp
fixture_guarded_store:
    LDBU .D1T2 *+A6[0],B0
    LDW .D1T2 *+A4[0],B8
    LDW .D1T1 *+A6[1],A0
    NOP 4
    AND .L2 1,B0,B1
    AND .L2 2,B0,B2
    OR .L2 B1,B2,B0
fixture_guarded_store_branch:
    [!B0] BNOP .S1 fixture_guarded_store_done,5
    ADDAD .D2 B8,B4,B5
fixture_guarded_store_write:
    STW .D2T1 A0,*+B5[0]
fixture_guarded_store_done:
    BNOP .S2 B3,5

    .sect ".text:fixture_indexed_null_probe"
    .nocmp
    .global fixture_indexed_null_probe
    .ref fixture_indexed_null_words,fixture_indexed_null_pointer
fixture_indexed_null_probe:
    STW .D2T2 B3,*B15--[4]
    AND .L1 1,A4,A0
    ADD .L1 6,A0,A0
    STW .D2T1 A0,*+B15[1]
    MVKL .S1 fixture_indexed_null_pointer,A6
    MVKH .S1 fixture_indexed_null_pointer,A6
    LDW .D1T1 *+A6[0],A5
    MVKL .S1 fixture_indexed_null_words,A3
    MVKH .S1 fixture_indexed_null_words,A3
    NOP 2
fixture_indexed_null_publish:
    STW .D1T1 A3,*+A5[0]
    MVKL .S1 fixture_indexed_null_reader,A3
    MVKH .S1 fixture_indexed_null_reader,A3
    STW .D2T1 A3,*+B15[2]
fixture_indexed_null_arg_store:
    STW .D2T1 A5,*+B15[3]
fixture_indexed_null_register:
    CALLP .S2 fixture_cursor_register,B3
 || ADD .L2 4,B15,B4
    LDW .D2T2 *++B15[4],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_indexed_null_reader"
    .nocmp
fixture_indexed_null_reader:
    STW .D2T2 B3,*B15--[2]
    STDW .D2T2 B13:B12,*B15--[1]
    MV .L2X A4,B13
    MVK .S2 0,B12
fixture_indexed_null_iteration:
    LDW .D2T2 *+B13[0],B3
    NOP 4
    ADDAD .D2 B3,B12,B4
fixture_indexed_null_test:
    LDW .D2T2 *+B4[0],B2
fixture_indexed_null_recompute:
    ADDAD .D2 B3,B12,B4
    NOP 3
    [!B2] BNOP .S1 fixture_indexed_null_advance,4
 || [B2] LDW .D2T2 *+B4[0],B0
fixture_indexed_null_call:
    [B2] B .S2 B0
    ADDKPC .S2 fixture_indexed_null_advance,B3,4
fixture_indexed_null_advance:
    ADD .L2 1,B12,B12
    MVK .S2 0,B1
    CMPGTU .L2 B12,3,B0
fixture_indexed_null_or:
    OR .L2 B0,B1,B0
    [!B0] B .S1 fixture_indexed_null_iteration
    NOP 5
    LDDW .D2T2 *++B15[1],B13:B12
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_list_init"
    .nocmp
    .global fixture_list_init
    .ref fixture_list_configs
fixture_list_init:
    STW .D2T2 B3,*B15--[4]
    STDW .D2T2 B11:B10,*B15--[1]
    STDW .D2T1 A11:A10,*B15--[1]
    AND .L2 1,B4,B0
    ADD .L2 6,B0,B0
    STW .D2T2 B0,*+B15[1]
    MVKL .S1 fixture_list_configs,A8
    MVKH .S1 fixture_list_configs,A8
    ADDAD .D1 A8,A4,A10
    LDW .D1T2 *+A10[1],B10
    NOP 4
fixture_list_publish:
    STW .D2T1 A10,*+B10[0]
    MVKL .S1 fixture_list_reader,A3
    MVKH .S1 fixture_list_reader,A3
    STW .D2T1 A3,*+B15[2]
    LDW .D2T2 *+B10[0],B1
    NOP 4
    STW .D2T2 B1,*+B15[3]
fixture_list_register:
    CALLP .S2 fixture_cursor_register,B3
 || ADD .L2 4,B15,B4
fixture_list_clear_value:
    MVK .S2 0,B0
fixture_list_clear:
    STW .D2T2 B0,*+B10[3]
    LDDW .D2T1 *++B15[1],A11:A10
    LDDW .D2T2 *++B15[1],B11:B10
    LDW .D2T2 *++B15[4],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_list_reader"
    .nocmp
fixture_list_reader:
    STW .D2T2 B3,*B15--[2]
    STDW .D2T1 A11:A10,*B15--[1]
    STDW .D2T2 B13:B12,*B15--[1]
    MV .L1 A4,A11
    LDW .D1T2 *+A11[1],B13
    NOP 4
fixture_list_head:
    LDW .D2T1 *+B13[3],A10
    NOP 4
fixture_list_test:
    MVK .L2 0,B3
 || MV .L1 A10,A0
    [!A0] MVK .S2 1,B3
fixture_list_or:
    OR .L2 B4,B3,B0
fixture_list_gate:
    [!B0] BNOP .S1 fixture_list_low,5
    BNOP .S1 fixture_list_done,5
fixture_list_low:
    LDW .D1T2 *+A10[2],B0
    NOP 4
fixture_list_call_low:
    B .S2 B0
    ADDKPC .S2 fixture_list_high,B3,4
fixture_list_high:
    LDW .D1T2 *+A10[2],B0
    NOP 4
fixture_list_call_high:
    B .S2 B0
    ADDKPC .S2 fixture_list_next,B3,4
fixture_list_next:
    LDW .D1T1 *+A10[3],A10
    NOP 4
    BNOP .S1 fixture_list_test,5
fixture_list_done:
    LDDW .D2T2 *++B15[1],B13:B12
    LDDW .D2T1 *++B15[1],A11:A10
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_global_list_probe"
    .nocmp
    .global fixture_global_list_probe
    .ref fixture_active_list,fixture_timer_lists
fixture_global_list_probe:
    STW .D2T2 B3,*B15--[2]
    STW .D2T2 B10,*B15--[2]
    MVKL .S2 fixture_timer_lists,B10
    MVKH .S2 fixture_timer_lists,B10
fixture_global_list_init_call:
    CALLP .S2 fixture_global_list_clear,B3
 || MV .L1X B10,A4
fixture_global_list_other_argument:
    ADD .L1X 12,B10,A4
    CALLP .S2 fixture_global_list_touch,B3
fixture_global_list_publish:
    STW .D2T2 B10,*+B14(fixture_active_list)
    CALLP .S2 fixture_global_list_reader,B3
    SUB .L2 B15,8,B15
fixture_list_flag_produce:
    CALLP .S2 fixture_list_flag_writer,B3
 || ADD .L1X 4,B15,A4
fixture_list_flag_consume:
    CALLP .S2 fixture_list_flag_reader,B3
 || LDW .D2T2 *B15[1],B4
    ADD .L2 8,B15,B15
    LDW .D2T2 *++B15[2],B10
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_global_list_clear"
    .nocmp
fixture_global_list_clear:
    BNOP .S2 B3,0
fixture_global_list_zero:
    MVK .L1 0,A0
    STW .D1T1 A0,*A4[0]
    NOP 3

    .sect ".text:fixture_global_list_touch"
    .nocmp
fixture_global_list_touch:
    MVK .L1 1,A0
    BNOP .S2 B3,0
    STW .D1T1 A0,*A4[0]
    NOP 4

    .sect ".text:fixture_global_list_reader"
    .nocmp
fixture_global_list_reader:
    STW .D2T2 B3,*B15--[2]
    LDW .D2T2 *+B14(fixture_active_list),B4
    NOP 4
fixture_global_list_count:
    LDW .D2T2 *B4[0],B2
    NOP 4
fixture_global_list_gate:
    [!B2] BNOP .S1 fixture_global_list_return,5
    LDW .D2T2 *B4[1],B0
    NOP 4
fixture_global_list_call:
    B .S2 B0
    ADDKPC .S2 fixture_global_list_return,B3,4
fixture_global_list_return:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_list_flag_writer"
    .nocmp
fixture_list_flag_writer:
    LDW .D2T2 *+B14(fixture_active_list),B4
    NOP 4
    LDW .D2T2 *B4[0],B0
    NOP 4
    CMPEQ .L2 0,B0,B0
fixture_list_flag_store:
    STW .D1T2 B0,*A4[0]
    BNOP .S2 B3,5

    .sect ".text:fixture_list_flag_reader"
    .nocmp
fixture_list_flag_reader:
    STW .D2T2 B3,*B15--[2]
    MV .L2 B4,B0
fixture_list_flag_or:
    OR .L2X B0,A4,B1
fixture_list_flag_gate:
    [ B1] BNOP .S1 fixture_list_flag_done,5
fixture_list_flag_dispatch:
    CALLP .S2 fixture_list_flag_callback,B3
fixture_list_flag_done:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_list_flag_callback"
    .nocmp
fixture_list_flag_callback:
    STW .D2T2 B3,*B15--[2]
    LDW .D2T2 *+B14(fixture_active_list),B4
    NOP 4
    LDW .D2T2 *B4[1],B0
    NOP 4
fixture_list_flag_callback_call:
    B .S2 B0
    ADDKPC .S2 fixture_list_flag_callback_return,B3,4
fixture_list_flag_callback_return:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_empty_queue_probe"
    .nocmp
    .global fixture_empty_queue_probe
    .ref fixture_active_queue,fixture_queue_running,fixture_queue_words
fixture_empty_queue_probe:
    STW .D2T2 B3,*B15--[2]
    MVKL .S2 fixture_queue_words,B6
    MVKH .S2 fixture_queue_words,B6
fixture_queue_create_call:
    CALLP .S2 fixture_queue_create,B3
    MV .L2X A4,B4
fixture_queue_publication:
    STW .D2T2 B4,*+B14(fixture_active_queue)
    NOP 4
    LDW .D2T1 *+B14(fixture_active_queue),A4
fixture_empty_queue_wait:
    MVK .L1 0,A6
fixture_empty_queue_receive_call:
    CALLP .S2 fixture_empty_queue_receive,B3
    MV .L1 A4,A0
fixture_empty_queue_return_gate:
    [!A0] BNOP .S1 fixture_empty_queue_done,5
    LDW .D2T2 *+B14(fixture_active_queue),B4
    NOP 4
    LDW .D2T2 *B4[15],B0
    NOP 4
fixture_empty_queue_callback:
    B .S2 B0
    ADDKPC .S2 fixture_empty_queue_done,B3,4
fixture_empty_queue_done:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_empty_queue_receive"
    .nocmp
fixture_empty_queue_receive:
    SUB .L2 B15,8,B15
fixture_empty_queue_spill:
    STW .D2T1 A6,*B15[1]
    MPY32 .M1 A4,A7,A9
    LDW .D1T1 *A4[14],A0
    NOP 4
fixture_empty_queue_count_gate:
    [ A0] BNOP .S1 fixture_empty_queue_success,5
fixture_empty_queue_reload:
    LDW .D2T2 *B15[1],B0
    NOP 4
fixture_empty_queue_wait_gate:
    [ B0] BNOP .S1 fixture_empty_queue_success,5
    ADD .L2 8,B15,B15
    BNOP .S2 B3,0
fixture_empty_queue_zero_return:
    MVK .L1 0,A4
    NOP 4
fixture_empty_queue_success:
    ADD .L2 8,B15,B15
    BNOP .S2 B3,0
    MVK .L1 1,A4
    NOP 4

    .sect ".text:fixture_queue_create"
    .nocmp
fixture_queue_create:
    STDW .D2T2 B11:B10,*B15--[1]
    MV .L2 B3,B11
    MV .L2 B6,B10
    MV .L2 B6,B0
    [!B0] BNOP .S1 fixture_queue_create_done,5
    CALLP .S2 fixture_queue_prepare,B3
 || MV .L1X B10,A8
fixture_queue_create_done:
    MV .L1X B10,A4
    MV .L2 B11,B3
    LDDW .D2T2 *++B15[1],B11:B10
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_queue_prepare"
    .nocmp
fixture_queue_prepare:
    STW .D2T2 B10,*B15--[2]
    MV .L2 B3,B10
    CALLP .S2 fixture_queue_reset,B3
 || MV .L1 A8,A4
 || MVK .L2 1,B4
    MV .L2 B10,B3
    LDW .D2T2 *++B15[2],B10
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_queue_reset"
    .nocmp
fixture_queue_reset:
    STW .D2T2 B10,*B15--[2]
    MV .L2 B3,B10
    MVK .L1 0,A0
    MPY32 .M1 A0,A7,A9
fixture_queue_count_clear:
    STW .D1T1 A0,*A4[14]
    MVK .L1 1,A0
fixture_queue_other_field:
    STW .D1T1 A0,*A4[13]
    CALLP .S2 fixture_queue_critical_exit,B3
    MV .L2 B10,B3
    LDW .D2T2 *++B15[2],B10
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_queue_critical_exit"
    .nocmp
fixture_queue_critical_exit:
    LDW .D2T2 *+B14(fixture_queue_running),B0
    NOP 4
    [!B0] BNOP .S1 fixture_queue_critical_done,5
    MVK .L1 1,A0
    STW .D1T1 A0,*A4[14]
fixture_queue_critical_done:
    BNOP .S2 B3,5

    .sect ".text:fixture_tail_context_probe"
    .nocmp
    .global fixture_tail_context_probe
    .ref fixture_tail_handle
fixture_tail_context_probe:
    STW .D2T2 B3,*B15--[2]
    STW .D2T2 B10,*B15--[2]
    MVKL .S2 fixture_tail_handle,B10
    MVKH .S2 fixture_tail_handle,B10
    MVKL .S1 fixture_notify_first,A6
fixture_tail_selector:
    MVK .L2 0,B4
fixture_tail_registration_call:
    CALLP .S2 fixture_tail_register,B3
 || MVKH .S1 fixture_notify_first,A6
 || LDW .D2T1 *B10[0],A4
    CALLP .S2 fixture_tail_reader_first,B3
 || LDW .D2T1 *B10[0],A4
fixture_tail_second_call:
    CALLP .S2 fixture_tail_reader_second,B3
 || LDW .D2T1 *B10[0],A4
    LDW .D2T2 *++B15[2],B10
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_tail_register"
    .nocmp
fixture_tail_register:
    MV .L2 B4,B0
    MVK .L1 1,A0
fixture_tail_first_store:
    [!B0] STW .D1T1 A6,*A4[1]
    [!B0] STB .D1T1 A0,*A4[0]
fixture_tail_selector_gate:
    [!B0] BNOP .S1 fixture_tail_register_done,5
fixture_tail_second_store:
    STW .D1T1 A6,*A4[3]
    STB .D1T1 A0,*A4[8]
fixture_tail_register_done:
    BNOP .S2 B3,5

    .sect ".text:fixture_tail_reader_first"
    .nocmp
fixture_tail_reader_first:
    STW .D2T2 B3,*B15--[2]
    LDW .D1T1 *A4[1],A2
    LDBU .D1T1 *A4[0],A1
    NOP 4
    CMPEQ .L1 1,A1,A1
    [!A1] BNOP .S1 fixture_tail_first_return,4
    [ A1] B .S2X A2
    [ A1] LDW .D2T2 *++B15[2],B3
    NOP 4
fixture_tail_first_return:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_tail_reader_second"
    .nocmp
fixture_tail_reader_second:
    STW .D2T2 B3,*B15--[2]
    LDW .D1T1 *A4[3],A2
    LDBU .D1T1 *A4[8],A1
    NOP 4
fixture_tail_second_test:
    CMPEQ .L1 1,A1,A1
    [!A1] BNOP .S1 fixture_tail_second_return,4
    [ A1] B .S2X A2
    [ A1] LDW .D2T2 *++B15[2],B3
    NOP 4
fixture_tail_second_return:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_driver_probe"
    .nocmp
    .global fixture_driver_probe
    .ref fixture_driver_slots,fixture_driver_objects,memset
fixture_driver_probe:
    STDW .D2T2 B11:B10,*B15--[1]
    STDW .D2T1 A13:A12,*B15--[1]
    STDW .D2T1 A11:A10,*B15--[1]
    MV .L2 B3,B11
    MV .L1 A4,A13
    MV .L1X B4,A11
    MVKL .S1 fixture_driver_slots,A0
    MVKH .S1 fixture_driver_slots,A0
    ADDAW .D1 A0,A13,A12
    LDW .D1T1 *A12[0],A0
    NOP 4
    [ A0] BNOP .S1 fixture_driver_existing,5
    [!A0] MVK .S1 64,A0
    MPYLI .M1 A0,A13,A1:A0
    MVKL .S2 fixture_driver_objects,B0
    MVKH .S2 fixture_driver_objects,B0
    MVK .S1 64,A6
    ADD .L1X A0,B0,A4
fixture_driver_fill_value:
    MVK .L2 0,B4
fixture_driver_store:
    STW .D1T1 A4,*A12[0]
 || CALLP .S2 memset,B3
fixture_driver_existing:
fixture_driver_registration:
    CALLP .S2 fixture_driver_register_stub,B3
fixture_driver_reload:
    LDW .D1T1 *A12[0],A0
    NOP 4
    MV .L1 A11,A1
fixture_driver_return_copy:
    [!A1] MV .L1 A0,A10
    [ A1] MVK .L1 0,A10
    MV .L1 A10,A4
    MV .L2 B11,B3
    LDDW .D2T1 *++B15[1],A11:A10
    LDDW .D2T1 *++B15[1],A13:A12
    LDDW .D2T2 *++B15[1],B11:B10
    BNOP .S2 B3,5

    .sect ".text:fixture_driver_register_stub"
    .nocmp
fixture_driver_register_stub:
    BNOP .S2 B3,5
