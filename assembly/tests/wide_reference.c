/* Independent x86 little-endian C control for the cost of wide loads.
   memcpy supports unaligned buffers without violating C aliasing rules. */
#include <stddef.h>
#include <stdint.h>
#include <string.h>
unsigned packet_header(const uint8_t *, size_t);

static uint64_t add_word(uint64_t sum, uint64_t value)
{
    uint64_t next = sum + value;
    return next + (next < sum);
}

static unsigned wide(const uint8_t *p, unsigned header)
{
    uint64_t sum = 0;
    for (unsigned i = 0; i + 8 <= header; i += 8) {
        uint64_t word;
        memcpy(&word, p+i, 8);
        sum = add_word(sum, word);
    }
    uint32_t tail;
    memcpy(&tail, p + header - 4, 4);
    sum = add_word(sum, tail);
    uint64_t folded = (uint32_t)sum + (sum >> 32);
    folded = (uint32_t)folded + (folded >> 32);
    folded = (folded & 65535u) + (folded >> 16);
    folded = (folded & 65535u) + (folded >> 16);
    return folded == 65535u ? header : 0;
}

unsigned packet_wide(const uint8_t *p, size_t n)
{
    if (n < 20 || n > 1500) return 0;
    if (p[0] != 0x45 && p[0] != 0x4f) return packet_header(p, n);
    if (((unsigned)p[2] * 256 + p[3]) != n) return 0;
    if (p[0] == 0x45) return wide(p, 20);
    return n >= 60 ? wide(p, 60) : 0;
}
