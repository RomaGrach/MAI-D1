#ifndef MAI_D1_H
#define MAI_D1_H
#include <stdint.h>
#include <stddef.h>
#include <openssl/ssl.h>

enum { D1_MTU = 1360, D1_MAX = 1400, D1_TAG = 16, D1_OVERHEAD = 26 };
struct direction { uint8_t key[32], salt[4]; };
struct replay { uint64_t top, seen; };
/* packet library ABI. A zero sequence is reserved. Commit only authenticated records. */
int replay_accept(struct replay *state, uint64_t seq);
size_t d1_length(size_t payload, int bucket);
int d1_seal(const struct direction *, uint64_t, int, const uint8_t *, size_t, uint8_t *);
int d1_open(const struct direction *, struct replay *, int, const uint8_t *, size_t, uint8_t *);
int d1_run(SSL *, int, int, int, int, uint32_t, uint32_t);
#endif
