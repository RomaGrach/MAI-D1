#include <stdint.h>

static inline void mix(uint64_t *first, uint64_t *second, unsigned int rotation)
{
    *first += *second;
    uint64_t value = *second ^ *first;
    *second = (value << rotation) | (value >> (64 - rotation));
}

void mai_rounds(uint64_t state[8])
{
    for (uint64_t round = 0; round < 12; ++round) {
        state[7] ^= UINT64_C(0x9e3779b97f4a7c15) + round;

        mix(&state[0], &state[1], 17);
        mix(&state[2], &state[3], 17);
        mix(&state[4], &state[5], 17);
        mix(&state[6], &state[7], 17);

        mix(&state[0], &state[2], 31);
        mix(&state[1], &state[3], 31);
        mix(&state[4], &state[6], 31);
        mix(&state[5], &state[7], 31);

        mix(&state[0], &state[4], 47);
        mix(&state[1], &state[5], 47);
        mix(&state[2], &state[6], 47);
        mix(&state[3], &state[7], 47);
    }
}
