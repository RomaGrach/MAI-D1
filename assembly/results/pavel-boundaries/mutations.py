"""Compare four intentionally altered models with the two observed DOS transcripts."""
from pathlib import Path
import struct


def count_differences(numbers, verdicts, fault):
    top, mask = 0, 0
    mismatches = []
    for line, (number, expected) in enumerate(zip(numbers, verdicts), 1):
        take = False
        if number > top:
            gap = number - top
            if gap >= 64 or (fault == "clear32" and gap == 32):
                mask = 0
            elif fault != "keep32" or gap != 32:
                mask = (mask << gap) & (2**64 - 1)
            top = number
            mask |= 1
            take = True
        elif number:
            age = top - number
            limit = 63 if fault == "reject63" else 64
            if age < limit:
                take = (mask & (1 << age)) == 0
                mask |= 1 << age
        elif fault == "allow0":
            take = True
        if take != (expected == "ACCEPT"):
            mismatches.append(line)
    return mismatches


if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    for folder, inp, out in [(root.parent / "dos-window", "SEQ.BIN", "WIN.OUT"),
                             (root, "PROBE.BIN", "PROBE.OUT")]:
        numbers = [n for n, in struct.iter_unpack(">I", (folder / inp).read_bytes())]
        verdicts = (folder / out).read_text(encoding="ascii").splitlines()
        if len(numbers) != len(verdicts) or set(verdicts) - {"ACCEPT","DROP"}:
            raise ValueError("Malformed corpus")
        if count_differences(numbers, verdicts, "unchanged"):
            raise ValueError("Control model disagrees with DOS")
        for fault in ["clear32", "keep32", "reject63", "allow0"]:
            diff = count_differences(numbers, verdicts, fault)
            print(f"{inp} {fault}: {len(diff)} mismatches; first = {diff[0] if diff else '-'}")
