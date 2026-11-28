    .sect ".text:fixture_counted_fill"
    .nocmp
    .global fixture_counted_fill
fixture_counted_fill:
    MV .L2X A4,B6
    MVK .S2 4,B0
    MVK .S2 17,B4
    MVK .S2 29,B5
fixture_sploop_fixed_count:
    SPLOOPD 1
 || MVC .S2 B0,ILC
    STNDW .D2T2 B5:B4,*B6++[1]
    SPKERNEL 0,0
    BNOP .S2 B3,5

    .sect ".text:fixture_vector_init"
    .nocmp
    .global fixture_vector_init
    .ref fixture_vector_table
fixture_vector_init:
    MVK .S2 4,B0
    MVC .S2 B0,ILC
    MVKL .S1 fixture_vector_table,A5
    MVKH .S1 fixture_vector_table,A5
    MV .L2X A5,B6
    MVKL .S2 fixture_vector_default,B4
    MVKH .S2 fixture_vector_default,B4
    MV .L2 B4,B5
    MVKL .S1 fixture_vector_override,A6
    MVKH .S1 fixture_vector_override,A6
    MV .L1 A6,A7
    SUB .D2 B15,16,B15
fixture_vector_spill:
    STDW .D2T1 A7:A6,*+B15[1]
    SPLOOPD 1
fixture_vector_fill:
    STNDW .D2T2 B5:B4,*B6++[1]
    SPKERNEL 0,0
    ADDAW .D2 B15,4,B15
    MV .L1X B4,A0
    MV .L1 A0,A1
    B .S2 B3
    NOP 3
fixture_vector_parallel_store:
    STNDW .D1T1 A1:A0,*+A5(4)
 || DADD .L1 0,A7:A6,A1:A0
fixture_vector_last_store:
    STNDW .D1T1 A1:A0,*+A5(12)

    .sect ".text:fixture_vector_dispatch"
    .nocmp
    .global fixture_vector_dispatch
fixture_vector_dispatch:
    MVKL .S1 fixture_vector_table,A5
    MVKH .S1 fixture_vector_table,A5
    LDW .D1T1 *+A5[A4],A0
    NOP 4
fixture_vector_branch:
    BNOP .S2X A0,5

    .sect ".text:fixture_install_vectors"
    .nocmp
    .global fixture_install_vectors
fixture_install_vectors:
    BNOP .S2 B3,2
    MVKL .S2 fixture_hw_vectors,B0
    MVKH .S2 fixture_hw_vectors,B0
fixture_istp_write:
    MVC .S2 B0,ISTP

vector_slot .macro index
    STW .D2T1 A0,*B15--[2]
    MVK .L1 index,A0
    STW .D2T1 A0,*+B15[1]
    MVKL .S1 fixture_interrupt_entry,A0
    MVKH .S1 fixture_interrupt_entry,A0
    B .S2X A0
    LDW .D2T1 *++B15[2],A0
    NOP 4
    .endm

    .sect ".fixture_vectors"
    .align 1024
    .nocmp
fixture_hw_vectors:
    .loop 8
    NOP
    .endloop
    vector_slot 1
    vector_slot 2
    .loop 8
    NOP
    .endloop
    vector_slot 4
    .loop 88
    NOP
    .endloop

    .sect ".text:fixture_interrupt_entry"
    .nocmp
fixture_interrupt_entry:
    STW .D2T2 B10,*B15--[2]
    LDW .D2T1 *B15[1],A1
    MVKL .S1 fixture_interrupt_call,A3
    MVKH .S1 fixture_interrupt_call,A3
    MVK .S2 0,B2
    MVC .S2 B2,AMR
    MV .L1 A1,A4
fixture_interrupt_split:
    B .S2X A3
    NOP 3
fixture_interrupt_low:
    MVKL .S2 fixture_interrupt_resume,B3
    MVKH .S2 fixture_interrupt_resume,B3
fixture_interrupt_resume:
    LDW .D2T2 *++B15[2],B10
    B .S2 IRP
    NOP 5

    .sect ".text:fixture_interrupt_call"
    .nocmp
fixture_interrupt_call:
    STW .D2T2 B3,*B15--[2]
    CALLP .S2 fixture_interrupt_switch,B3
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_interrupt_switch"
    .nocmp
fixture_interrupt_switch:
    STW .D2T2 B3,*B15--[2]
    MVKL .S1 fixture_vector_dispatch,A3
    MVKH .S1 fixture_vector_dispatch,A3
    B .S2X A3
    NOP 3
    MVKL .S2 fixture_interrupt_switch_resume,B3
    MVKH .S2 fixture_interrupt_switch_resume,B3
fixture_interrupt_switch_resume:
    LDW .D2T2 *++B15[2],B3
    NOP 4
    BNOP .S2 B3,5

    .sect ".text:fixture_vector_default"
    .nocmp
fixture_vector_default:
    BNOP .S2 B3,4
    MVK .S1 13,A4

    .sect ".text:fixture_vector_override"
    .nocmp
fixture_vector_override:
    BNOP .S2 B3,4
    MVK .S1 19,A4

    .sect ".text:software_loop_probe"
    .nocmp
    .global software_loop_probe
software_loop_probe:
    MVK .S1 0,A5
    MVC .S2 B4,ILC
    NOP 3
fixture_sploop_counted:
    SPLOOP 2
    ADD .D1 A4,1,A4
    NOP 2
    NOP
    SPKERNEL 1,0
 || ADD .L1 1,A5,A5
    NOP

fixture_sploop_while:
    [B0] SPLOOPW 6
 || MV .L2 B4,B0
    SUB .L2 B0,1,B0
    SPMASK S1,M1
 || MVK .S1 9,A3
 || MPYSP .M1 A4,A5,A2
    NOP 2
    NOP
    NOP
    SPKERNEL 0,0
 || ADD .L1 1,A4,A4

    MV .L2 B4,B0
    MVC .S2 B4,ILC
    NOP 3
fixture_sploop_kernel_reload:
    [B0] SPLOOP 2
 || MVC .S2 B4,RILC
    ADD .D1 A4,1,A4
    NOP 4
    NOP
    NOP
    SPKERNELR
 || ADD .L1 1,A5,A5
kernel_post:
    [B0] BNOP .S1 kernel_post,4
    MVK .L2 0,B0

    MV .L2 B4,B0
    MVC .S2 B4,RILC
fixture_sploop_mask_reload:
    [B0] SPLOOPD 2
 || MVC .S2 B4,ILC
    ADD .D1 A4,1,A4
    NOP 4
    NOP
    NOP
    SPKERNEL 0,0
 || ADD .L1 1,A5,A5
mask_post:
    ADD .L1 1,A4,A4
    SPMASKR
    [B0] BNOP .S1 mask_post,4
    MVK .L2 0,B0

    MVC .S2 B4,ILC
    NOP 3
fixture_sploop_wide_body:
    SPLOOP 8
    ADD .L1 1,A4,A4
    ADD .L1 1,A4,A4
    ADD .L1 1,A4,A4
    ADD .L1 1,A4,A4
    ADD .L1 1,A4,A4
    ADD .L1 1,A4,A4
    ADD .L1 1,A4,A4
    ADD .L1 1,A4,A4
    ADD .L2 1,B5,B5
    ADD .L2 1,B5,B5
    ADD .L2 1,B5,B5
    ADD .L2 1,B5,B5
    ADD .L2 1,B5,B5
    ADD .L2 1,B5,B5
    ADD .L2 1,B5,B5
    SPKERNEL 0,0
 || ADD .L2 1,B5,B5
    BNOP .S2 B3,5
