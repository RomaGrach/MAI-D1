#include <stdint.h>
struct replay { uint64_t top, seen; };
int replay_accept(struct replay *w, uint64_t seq)
{
    if (!seq) return 0;
    if (seq > w->top) {
        uint64_t gap = seq - w->top;
        w->seen = (gap < 64 ? w->seen << gap : 0) | UINT64_C(1);
        w->top = seq;
        return 1;
    }
    uint64_t age = w->top - seq;
    if (age >= 64) return 0;
    uint64_t bit = UINT64_C(1) << age;
    if (w->seen & bit) return 0;
    w->seen |= bit;
    return 1;
}
