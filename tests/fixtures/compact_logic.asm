    .sect ".text:compact_probe"
    .align 32
    .global compact_probe
compact_probe:
    ; Dx2op: ADD.D1 A3,A3,A3; ADD.D2 B7,B5,B7; SUB.D2 B3,B7,B3.
    ; Keep the fourth halfword a compact NOP and declare both words compact.
    .half 0x61b6, 0xe2b7, 0x6bb7, 0x0c6e
    .word 0, 0, 0, 0, 0
    .word 0xe0600000
    BNOP .S2 B3,5
