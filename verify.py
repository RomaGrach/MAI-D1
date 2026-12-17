"""Replay the published MAI-D1 datasets without network access or admin rights."""
import argparse
import csv
import json
from pathlib import Path
from statistics import median
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "experiments" / "results"
DOS = ROOT / "assembly" / "dos"


def run(*args):
    return subprocess.check_output(
        [sys.executable, "-B", "-X", "utf8", *args], cwd=ROOT, encoding="utf-8"
    )


def require(ok, message):
    if not ok:
        raise ValueError(message)


def ipv4(b):
    if len(b) < 20 or b[0] >> 4 != 4:
        return False
    size = 4 * (b[0] & 15)
    if not 20 <= size <= len(b) or int.from_bytes(b[2:4], "big") != len(b):
        return False
    total = sum(v for v, in struct.iter_unpack(">H", b[:size]))
    while total > 65535:
        total = (total & 65535) + (total >> 16)
    return total == 65535


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--full", action="store_true", help="Repeat AEAD tests (requires cryptography)")
    full = parser.parse_args().full
    peers = DATA / "peers"
    stats = json.loads(run("experiments/compare/summarize.py", peers))
    require(stats == json.loads((peers / "summary.json").read_text()), "CSV/PCAP summary mismatch")
    run(DATA / "roman-length/analyze.py", "--check")
    print("IPv4: 4 x 1297 lengths, PCAP samples and entropy OK")
    cases = {"GOOD": True, "BAD": False, "SHORT": False, "VER6": False, "FIXED": True}
    for name, valid in cases.items():
        require(ipv4((DOS / (name + ".PKT")).read_bytes()) == valid, name)
    with (DATA / "asm-wide/headers.csv").open(newline="") as f:
        samples = [r for r in csv.DictReader(f) if r["bytes"] == "64" and r["header"] == "20"]
    require(len(samples) == 15, "Missing timing samples")
    times = [median(float(r[k + "_ns_packet"]) for r in samples) for k in ("c", "wide_c", "asm")]
    require(times == [6.261, 4.063, 2.532], "Timing medians")
    print("CHECK: 5 reference packets OK, C / wide C / ASM medians (ns):", *times)
    window = ROOT / "assembly/results/dos-window"
    with tempfile.TemporaryDirectory() as temp:
        run("assembly/tests/dos_window.py", temp)
        require((Path(temp) / "SEQ.BIN").read_bytes() == (window / "SEQ.BIN").read_bytes()
                == (DOS / "SEQ.BIN").read_bytes(), "SEQ.BIN")
    run("assembly/tests/dos_window.py", "--check", window)
    run("assembly/tests/dos_window.py", "--check", DOS)
    run("assembly/results/pavel-boundaries/probe.py", "check", "assembly/results/pavel-boundaries")
    run("assembly/results/pavel-boundaries/mutations.py")
    print("WINDOW: 316 + 119 saved decisions and truncated record OK")
    integrity = DATA / "pavel-integrity"
    rows = (integrity / "results.csv").read_text().splitlines()
    require([int(r["total_rejected"]) for r in csv.DictReader(rows)] == [240, 400, 2048], "AEAD totals")
    if full:
        require(run(integrity / "check.py").splitlines() == rows, "AEAD mismatch")
        print("AEAD: 2688 bit changes rejected, positive controls OK")
    else:
        print("AEAD: saved counts only. Use --full to repeat the 2688 tests.")


if __name__ == "__main__":
    main()
