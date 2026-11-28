    .sect ".text:flow_stack_wrapper"
    .nocmp
    .global flow_stack_wrapper
flow_stack_wrapper:
    STW .D2T2 B3,*B15--[2]
    CALLP .S2 guarded_leaf,B3
    B .S1 flow_probe
    LDW .D2T2 *++B15[2],B3
    NOP 4
    .text
    .global flow_probe
    .global flow_wrapper
flow_wrapper:
    B .S1 flow_probe
    NOP 5
flow_probe:
    MV .L1 A4,A0
 || MV .L2 B3,B1
    NOP
    [A0] B .S1 guarded_leaf
    ADDKPC .S2 guarded_return,B3,4
guarded_return:
    MVKL .S1 indirect_leaf,A3
    MVKH .S1 indirect_leaf,A3
    B .S2X A3
    ADDKPC .S2 indirect_return,B3,4
indirect_return:
    BNOP .S2 B1,5
guarded_leaf:
    BNOP .S2 B3,5
indirect_leaf:
    BNOP .S2 B3,5
