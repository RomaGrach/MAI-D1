"""Compare both libraries against an independent set-based replay oracle."""
import ctypes as c
from pathlib import Path
import random

class Window(c.Structure):
    _fields_ = [("top", c.c_uint64), ("seen", c.c_uint64)]

paths = ["../security/build/libpacket.so", "build/asm/libpacket.so"]
implementations = []
for path in paths:
    lib = c.CDLL(str(Path(path).resolve()))
    lib.replay_accept.argtypes = [c.POINTER(Window), c.c_uint64]
    implementations.append((lib, Window()))
rng = random.Random(332)
stream = [0,1,64,1,65,1,2,130,67,66,67,4294967294,4294967295]
for j in range(12000):
    stream.append(max(0, 2**32 + j - rng.randrange(100)))
top, seen = 0, set()
for n in stream:
    valid = n > 0 and n > top-64 and n not in seen
    if valid:
        top = max(top,n)
        seen = {x for x in seen if x > top-64}
        seen.add(n)
    mask = sum(1 << (top-x) for x in seen)
    for lib, w in implementations:
        assert lib.replay_accept(c.byref(w), n) == valid
        assert (w.top, w.seen) == (top, mask)
print(len(stream), "events, both replay windows agree with oracle")
