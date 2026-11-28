#include <c6x.h>

int packed_dot(const short *left, const short *right, int count)
{
    int sum = 0;
    int i;
    for (i = 0; i < count; ++i) {
        int a = _amem4_const(left + i * 2);
        int b = _amem4_const(right + i * 2);
        sum = _sadd(sum, _dotp2(a, b));
    }
    return sum;
}

__float2_t packed_complex(__float2_t left, __float2_t right)
{
    return _daddsp(_dmpysp(left, right), _complex_mpysp(left, right));
}

#pragma CODE_SECTION(far_kernel, ".far_text")
int far_kernel(int value)
{
    return _sadd(value, 17);
}

int fixture_path_only_leaf(int value)
{
    return value + 3;
}
