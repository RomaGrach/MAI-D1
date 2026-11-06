#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>
#include <stdlib.h>
#include <time.h>
unsigned packet_header(const uint8_t *, size_t);
unsigned packet_asm(const uint8_t *, size_t);
unsigned packet_wide(const uint8_t *, size_t);
typedef unsigned (*kernel)(const uint8_t *, size_t);
enum { COUNT = 256, LOOPS = 1200, ROUNDS = 15 };
static uint8_t corpus[COUNT][1500];

static uint64_t now(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) exit(1);
    return (uint64_t)ts.tv_sec * 1000000000u + ts.tv_nsec;
}

static double measure(kernel f, unsigned n, unsigned expected)
{
    unsigned used = 0;
    uint64_t start = now();
    for (unsigned lap = 0; lap < LOOPS; ++lap)
        for (unsigned i = 0; i < COUNT; ++i)
            used += f(corpus[i], n);
    uint64_t elapsed = now() - start;
    if (used != expected) exit(2);
    return (double)elapsed / (LOOPS * COUNT);
}

int main(void)
{
    unsigned lengths[] = {64, 512, 1500};
    puts("bytes,header,round,c_ns_packet,asm_ns_packet,wide_c_ns_packet");
    for (unsigned s = 0; s < 3; ++s) {
        unsigned n = lengths[s];
        for (unsigned h = 20; h <= 60; h += 40) {
            for (unsigned i = 0; i < COUNT; ++i) {
                uint8_t *p = corpus[i];
                p[0] = (uint8_t)(0x40 + h / 4);
                p[2] = (uint8_t)(n >> 8);
                p[3] = (uint8_t)n;
                p[8] = 64;
                p[9] = 17;
                p[15] = (uint8_t)i;
                unsigned sum = (p[0] << 8) + n + 0x4011u + i;
                unsigned complement = 65535u - ((sum & 65535u) + (sum >> 16));
                p[10] = (uint8_t)(complement >> 8);
                p[11] = (uint8_t)complement;
            }
            unsigned expected = LOOPS * COUNT * h;
            for (int r = -1; r < ROUNDS; ++r) {
                kernel versions[] = {packet_header, packet_asm, packet_wide};
                double times[3];
                for (unsigned step = 0; step < 3; ++step) {
                    unsigned index = ((unsigned)(r + 1) + step) % 3;
                    times[index] = measure(versions[index], n, expected);
                }
                if (r >= 0) printf("%u,%u,%d,%.3f,%.3f,%.3f\n",
                                   n,h,r,times[0],times[1],times[2]);
            }
        }
    }
    return 0;
}
