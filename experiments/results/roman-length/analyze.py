"""Recompute single-packet length leakage and MAI-D1 padding costs from captures."""

import argparse
import csv
import json
import math
import statistics
from collections import Counter, defaultdict
from pathlib import Path


HERE = Path(__file__).resolve().parent
PROFILES = ("raw", "bucket", "wireguard", "esp")
SIZES = range(64, 1361)


def read_capture(path):
    lengths = {}
    with path.open(encoding="utf-8", newline="") as source:
        for row in csv.DictReader(source):
            inner = int(row["inner_ipv4_bytes"])
            outer = int(row["outer_ipv4_bytes"])
            if inner in lengths or outer < inner:
                raise ValueError(f"{path.name}: invalid or repeated observation {inner}, {outer}")
            lengths[inner] = outer
    if sorted(lengths) != list(SIZES):
        raise ValueError(f"{path.name}: expected every inner size from 64 through 1360")
    return lengths


def length_information(lengths):
    sample_count = len(lengths)
    group_sizes = Counter(lengths.values()).values()
    remaining_bits = math.fsum(m * math.log2(m) for m in group_sizes) / sample_count
    return {
        "outer_classes": len(group_sizes),
        "exact_guess_percent": round(100 * len(group_sizes) / sample_count, 6),
        "remaining_bits": round(remaining_bits, 6),
        "revealed_bits": round(math.log2(sample_count) - remaining_bits, 6),
    }


def padding_cost(raw, bucket):
    by_outer = defaultdict(list)
    for inner in SIZES:
        added = bucket[inner] - raw[inner]
        if added < 0:
            raise ValueError(f"Negative padding at inner size {inner}")
        by_outer[bucket[inner]].append(added)
    costs = sorted(cost for group in by_outer.values() for cost in group)
    return {
        "total_bytes": sum(costs),
        "mean_bytes": round(statistics.mean(costs), 6),
        "median_bytes": statistics.median(costs),
        "p95_nearest_rank_bytes": costs[math.ceil(len(costs) * 0.95) - 1],
        "max_bytes": costs[-1],
        "zero_padding_inner_lengths": [n for n in SIZES if raw[n] == bucket[n]],
        "by_outer_ipv4_bytes": {
            str(outer): {"samples": len(group), "padding_bytes": sum(group),
                         "mean_padding_bytes": round(statistics.mean(group), 6)}
            for outer, group in sorted(by_outer.items())
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="verify the archived result.json")
    args = parser.parse_args()
    captures = {key: read_capture(HERE.parent / "peers" / (key + ".csv")) for key in PROFILES}
    result = {
        "sample_count_per_profile": len(SIZES),
        "input_entropy_bits": round(math.log2(len(SIZES)), 6),
        "profiles": {key: length_information(lengths) for key, lengths in captures.items()},
        "bucket_padding_vs_raw": padding_cost(captures["raw"], captures["bucket"]),
    }
    if args.check:
        saved = json.loads((HERE / "result.json").read_text(encoding="utf-8"))
        if result != saved:
            raise SystemExit("Mismatch between the captures and result.json")
        print("OK: all length and padding statistics match result.json")
    else:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
