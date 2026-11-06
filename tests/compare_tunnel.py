"""As root, run both packet backends in the sibling core's isolated TUN/TLS test."""
import argparse
import csv
import os
from pathlib import Path
import subprocess
import sys

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--core", type=Path, default=Path("../mai-vpn-core"))
parser.add_argument("--asm", type=Path, default=Path("build/asm/libpacket.so"))
parser.add_argument("--rounds", type=int, default=5)
args = parser.parse_args()
core = args.core.resolve()
asm = args.asm.resolve()
if os.geteuid() or not asm.is_file() or args.rounds < 1:
    parser.error("run with root in a disposable Linux test environment after building both repos")
writer = csv.writer(sys.stdout)
writer.writerow(["round", "backend", "bytes", "elapsed_ns", "goodput_Mbps"])
for r in range(args.rounds):
    order = ("C", "ASM") if r % 2 == 0 else ("ASM", "C")
    for backend in order:
        env = dict(os.environ, MEASURE_STREAM="1")
        env.pop("LD_LIBRARY_PATH", None)
        if backend == "ASM":
            env["PACKET_LIB_DIR"] = str(asm.parent)
        else:
            env.pop("PACKET_LIB_DIR", None)
        proc = subprocess.run(["bash", "tests/netns.sh"], cwd=core, env=env,
                              capture_output=True, text=True, timeout=90)
        if proc.returncode:
            sys.stderr.write(proc.stdout + proc.stderr)
            sys.exit(proc.returncode)
        line, = [s for s in proc.stdout.splitlines() if s.startswith("GOODPUT ")]
        writer.writerow([r, backend, *line.split()[1:]])
        sys.stdout.flush()
