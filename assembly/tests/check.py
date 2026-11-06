"""Independent oracle, differential test and offline TASM fixtures."""
import argparse
import ctypes
from pathlib import Path
import random
import sys

def checksum(data):
    s = sum(int.from_bytes(data[i:i+2], "big") for i in range(0, len(data), 2))
    while s >> 16:
        s = (s & 65535) + (s >> 16)
    return s ^ 65535

def reference(p):
    if not 20 <= len(p) <= 1500 or p[0] >> 4 != 4:
        return 0
    h = (p[0] & 15) * 4
    return h if 20 <= h <= len(p) and int.from_bytes(p[2:4], "big") == len(p) and checksum(p[:h]) == 0 else 0

def packet(rng, h, n):
    p = bytearray(rng.randbytes(n))
    p[0] = 0x40 | h // 4
    p[2:4] = n.to_bytes(2, "big")
    p[10:12] = bytes(2)
    p[10:12] = checksum(p[:h]).to_bytes(2, "big")
    return p

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--fixtures", type=Path)
    args = parser.parse_args()
    rng = random.Random(332)
    if args.fixtures:
        args.fixtures.mkdir(exist_ok=True, parents=True)
        p = packet(rng, 20, 64)
        (args.fixtures / "GOOD.PKT").write_bytes(p)
        p[8] ^= 1
        (args.fixtures / "BAD.PKT").write_bytes(p)
    else:
        lib = ctypes.CDLL(str(Path("build/libpacket.so").resolve()))
        funcs = (lib.packet_header, lib.packet_asm, lib.packet_wide)
        policies = (lib.packet_allowed, lib.packet_allowed_asm)
        for fn in policies:
            fn.argtypes = (ctypes.c_void_p, ctypes.c_size_t, ctypes.c_uint32, ctypes.c_uint32)
            fn.restype = ctypes.c_int
        for fn in funcs:
            fn.argtypes = (ctypes.c_void_p, ctypes.c_size_t)
            fn.restype = ctypes.c_uint
        count = 0
        def check(p):
            global count
            # Unaligned input exercises the real calling contract.
            buf = ctypes.create_string_buffer(b"x" + bytes(p))
            expected = reference(p)
            for fn in funcs:
                assert fn(ctypes.byref(buf, 1), len(p)) == expected, (count, fn, expected)
            src = int.from_bytes(p[12:16], sys.byteorder)
            dst = int.from_bytes(p[16:20], sys.byteorder)
            for fn in policies:
                for x, y in [(src, dst), (src ^ 1, dst), (src, dst ^ 1)]:
                    assert fn(ctypes.byref(buf, 1), len(p), x, y) == bool(expected and (x, y) == (src, dst))
            count += 1
        for n in range(65):
            check(bytes(n))
        for h in range(20, 61, 4):
            for n in [h, 64, 256, 512, 1499, 1500, 1501]:
                p = packet(rng, h, n)
                check(p)
                for i in range(h):
                    q = p.copy()
                    q[i] ^= 1
                    check(q)
        for _ in range(3000):
            h = rng.randrange(5, 16) * 4
            p = packet(rng, h, rng.randint(h, 1500))
            check(p)
            check(p[:rng.randrange(len(p))])
        print(f"{count} packets agree with the independent oracle (C and x86-64)")
