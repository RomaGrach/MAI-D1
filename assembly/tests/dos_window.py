"""Generate a deterministic binary corpus for WINDOW.EXE and verify its DOS output."""
from pathlib import Path
import argparse
import random
import struct

parser = argparse.ArgumentParser()
parser.add_argument("directory", type=Path)
parser.add_argument("--check", action="store_true")
args = parser.parse_args()
rng = random.Random(332)
seqs = [0, 1, 1, 65, 64, 2, 1, 96, 129, 160, 192, 193, 258, 257, 0xffffffff, 0xfffffffe]
seqs.extend(0xffffffff-rng.randrange(85) for _ in range(300))
top, seen, expected = 0, set(), []
for s in seqs:
    admit = s and s > top - 64 and s not in seen
    expected.append("ACCEPT" if admit else "DROP")
    if admit:
        top = max(s,top)
        seen.add(s)
if args.check:
    assert (args.directory/"WIN.OUT").read_text(encoding="ascii").splitlines() == expected
    print(len(expected), "TASM replay decisions verified")
else:
    args.directory.mkdir(parents=True, exist_ok=True)
    (args.directory/"SEQ.BIN").write_bytes(b"".join(struct.pack(">I", n) for n in seqs))
