#include <stddef.h>
#include <stdint.h>

void mai_rounds(uint64_t state[8]);

static uint64_t load_le(const uint8_t source[8])
{
    uint64_t result = 0;
    for (unsigned int index = 0; index < 8; ++index) {
        result |= (uint64_t)source[index] << (8 * index);
    }
    return result;
}

/* Shared byte handling. The C and assembly DLLs each link their own round core. */
void mai_transform(uint8_t *data, size_t length, const uint8_t key[32], uint64_t sequence)
{
    const uint64_t key0 = load_le(key);
    const uint64_t key1 = load_le(key + 8);
    const uint64_t key2 = load_le(key + 16);
    const uint64_t key3 = load_le(key + 24);

    for (uint64_t block = 0; length != 0; ++block) {
        uint64_t state[8] = {
            key0, key1, key2, key3, sequence, block,
            UINT64_C(0x4d41492d44312d31), UINT64_C(0x243f6a8885a308d3)
        };
        mai_rounds(state);

        const size_t take = length < 32 ? length : 32;
        for (size_t index = 0; index < take; ++index) {
            const size_t word = index / 8;
            const uint64_t mixed = state[word] ^ state[word + 4];
            data[index] ^= (uint8_t)(mixed >> ((index % 8) * 8));
        }
        data += take;
        length -= take;
    }
}
