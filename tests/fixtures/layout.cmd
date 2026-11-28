MEMORY
{
    NEAR: origin = 0x00800000, length = 0x00020000
    FARCODE: origin = 0x88000000, length = 0x00010000
}

SECTIONS
{
    .text     : {} > NEAR
    .fixture_vectors : {} > NEAR
    .const    : {} > NEAR
    .switch   : {} > NEAR
    .cinit    : {} > NEAR
    .data     : {} > NEAR
    .bss      : {} > NEAR
    .neardata : {} > NEAR
    .fardata  : {} > NEAR
    .far      : {} > NEAR
    .stack    : {} > NEAR
    .far_text : {} > FARCODE
}
