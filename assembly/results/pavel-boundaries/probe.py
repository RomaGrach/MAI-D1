"""Generate the boundary fixtures or audit a DOSBox run without changing it."""
import argparse
from collections import Counter
from pathlib import Path
import struct

GAPS = (1, 31, 32, 33, 63, 64, 65)
SHORT_INPUT = bytes.fromhex("000000010002")


def sequence():
    for block, gap in enumerate(GAPS):
        base = 512 * block + 256
        head = base + gap
        marked = [base, base-1, base-31, base-32, base-63]
        yield from marked
        yield head
        yield from marked
        yield from [head-31, head-32, head-63, head-64, head, 0]


def classify(numbers):
    top, seen = 0, set()
    for number in numbers:
        if number == 0:
            reason = "zero"
        elif number > top:
            reason = "new"
        elif top - number >= 64:
            reason = "stale"
        elif number in seen:
            reason = "duplicate"
        else:
            reason = "late"
        if reason in ("new", "late"):
            seen.add(number)
            top = max(number, top)
        yield reason


def check(folder, binary):
    if (folder / "PROBE.BIN").read_bytes() != binary or (folder / "SHORT.BIN").read_bytes() != SHORT_INPUT:
        raise ValueError("Input fixtures differ from the published generator")
    classes = list(classify(sequence()))
    lines = (folder / "PROBE.OUT").read_text(encoding="ascii").splitlines()
    if len(lines) != len(classes):
        raise ValueError(f"Expected {len(classes)} decisions, got {len(lines)}")
    for index, (reason, actual) in enumerate(zip(classes, lines), 1):
        expected = "ACCEPT" if reason in ("new", "late") else "DROP"
        if actual != expected:
            raise ValueError(f"Decision {index}: expected {expected}, got {actual!r}")
    if (folder / "SHORT.OUT").read_text(encoding="ascii").splitlines() != ["ACCEPT"]:
        raise ValueError("Truncated-input test: unexpected program output")
    if (folder / "ERROR.TXT").read_text(encoding="ascii").strip() != "SHORT2":
        raise ValueError("Missing DOS errorlevel indication")
    print(f"{len(lines)} matching decisions: {dict(Counter(lines))}")
    print(dict(Counter(classes)))
    print("Truncated record: one decision, DOS errorlevel >= 2")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["generate","check"])
    parser.add_argument("directory", type=Path)
    args = parser.parse_args()
    payload = b"".join(struct.pack(">I", n) for n in sequence())
    if args.action == "generate":
        args.directory.mkdir(parents=True, exist_ok=True)
        (args.directory / "PROBE.BIN").write_bytes(payload)
        (args.directory / "SHORT.BIN").write_bytes(SHORT_INPUT)
    else:
        check(args.directory, payload)
