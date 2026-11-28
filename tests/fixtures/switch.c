volatile int switch_state[9];

int switch_probe(unsigned selector, int value)
{
    switch (selector) {
    case 10: switch_state[0] = value;     return switch_state[6];
    case 11: switch_state[2] = value + 1; return switch_state[1];
    case 12: switch_state[4] = value + 2; return switch_state[3];
    case 13: switch_state[6] = value - 3; return switch_state[8];
    case 14: switch_state[8] = value - 4; return switch_state[4];
    case 15: switch_state[3] = value + 5; return switch_state[5];
    case 16: switch_state[1] = value + 6; return switch_state[0];
    case 17: switch_state[5] = value - 7; return switch_state[2];
    default: switch_state[7] = value;     return -1;
    }
}
