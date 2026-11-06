#include <stdint.h>
#include <stddef.h>
#include <string.h>

/* Return the IPv4 header length, or zero. Accepts unaligned network bytes. */
unsigned packet_header(const uint8_t *ip, size_t size)
{
    if (size < 20 || size > 1500 || (ip[0] >> 4) != 4)
        return 0;
    const unsigned header = (ip[0] & 15u) * 4;
    if (header < 20 || header > size || ((unsigned)ip[2] << 8 | ip[3]) != size)
        return 0;
    unsigned sum = 0;
    for (unsigned i = 0; i < header; i += 2)
        sum += ((unsigned)ip[i] << 8) | ip[i + 1];
    sum = (sum & 65535u) + (sum >> 16);
    sum = (sum & 65535u) + (sum >> 16);
    return sum == 65535u ? header : 0;
}

/* Endpoints are four bytes in network order, copied as opaque values. */
int packet_allowed(const uint8_t *ip, size_t len, uint32_t src, uint32_t dst)
{
    return packet_header(ip, len) && !memcmp(ip + 12, &src, 4)
                                  && !memcmp(ip + 16, &dst, 4);
}
