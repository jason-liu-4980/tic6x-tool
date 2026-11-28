    .text
    .global wide_logic
wide_logic:
    OR   .L2 B3:B2,B7:B6,B1:B0
    AND  .L2 B3:B2,B7:B6,B5:B4
    XOR  .L2 B3:B2,B7:B6,B9:B8
    ANDN .L2 B3:B2,B7:B6,B11:B10
    BNOP .S2 B3,5
