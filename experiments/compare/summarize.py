"""Validate captures and print observed length leakage and timing summaries as JSON."""
import argparse
import csv
import json
import statistics
import struct
from collections import Counter
from pathlib import Path

def read_rows(path):
    with path.open(encoding="utf-8",newline="") as f:
        return list(csv.DictReader(f))

def distribution(values):
    return dict(median=statistics.median(values), low=min(values), high=max(values))

def pcap_sizes(path):
    sizes = []
    with path.open("rb") as f:
        magic = struct.unpack("<I",f.read(4))[0]
        assert magic == 0xa1b2c3d4
        f.read(20)
        while header := f.read(16):
            _, _, size, original = struct.unpack("<IIII",header)
            data = f.read(size)
            assert size == original == len(data) and data[12:14] == bytes.fromhex("0800")
            sizes.append(int.from_bytes(data[16:18],"big"))
    return sizes

def summarize(folder):
    result = {}
    examples = {80,120,230,231,486,487,998,999,1360}
    for mode in ["raw","bucket","wireguard","esp"]:
        rows = [(int(r["inner_ipv4_bytes"]), int(r["outer_ipv4_bytes"])) for r in read_rows(folder/(mode+".csv"))]
        inner, outer = zip(*rows)
        assert sorted(inner) == list(range(64,1361))
        assert [b for a,b in rows if a in examples] == pcap_sizes(folder/(mode+".pcap"))
        counts = Counter(outer)
        speed = [float(r["goodput_Mbps"]) for r in read_rows(folder/(mode+"-stream.csv"))]
        assert len(speed) == 5 and all(x>0 for x in speed)
        result[mode] = dict(classes=len(counts), guess_percent=100*len(counts)/len(rows),
                            inner_bytes=sum(inner), outer_bytes=sum(outer), overhead_percent=100*(sum(outer)/sum(inner)-1),
                            speed=distribution(speed), examples={a:b for a,b in rows if a in examples})
    headers = read_rows(folder/"headers.csv")
    result["headers"] = {}
    for size in [20,60]:
        group = [r for r in headers if r["bytes"] == "64" and int(r["header"]) == size]
        assert len(group) == 15
        asm = [float(r["asm_ns_packet"]) for r in group]
        stats = {name:distribution([float(r[column]) for r in group]) for name,column in [
            ("C","c_ns_packet"),("wide_C","wide_c_ns_packet"),("ASM","asm_ns_packet")]}
        stats["paired_wins"] = {key:sum(a < float(r[col]) for a,r in zip(asm,group))
                                for key,col in [("C","c_ns_packet"),("wide_C","wide_c_ns_packet")]}
        result["headers"][size] = stats
    return result

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder",type=Path)
    args = parser.parse_args()
    print(json.dumps(summarize(args.folder),indent=2))
