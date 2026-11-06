"""Capture outgoing UDP payload lengths on outer0 and preserve Ethernet frames in pcap."""
import csv
from pathlib import Path
import socket
import struct
import sys
import time

out, mode = Path(sys.argv[1]), sys.argv[2]
samples = [80,120,230,231,486,487,998,999,1360]
with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as tap, \
     (out / (mode + ".pcap")).open("wb") as pcap, \
     (out / (mode + ".csv")).open("w", newline="") as report:
    pcap.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    writer = csv.writer(report)
    writer.writerow(["profile","inner_ip_bytes","outer_udp_payload_bytes","outer_ip_bytes"])
    tap.bind(("outer0",0))
    tap.settimeout(8)
    print("ready",flush=True)
    for inner in samples:
        until = time.monotonic() + 8
        while time.monotonic() < until:
            frame, address = tap.recvfrom(65535)
            if address[2] != socket.PACKET_OUTGOING or frame[12:14] != b"\x08\x00" or frame[23] != 17:
                continue
            off = 14 + 4*(frame[14] & 15)
            if int.from_bytes(frame[off+2:off+4], "big") != 7444:
                continue
            udp = int.from_bytes(frame[off+4:off+6], "big") - 8
            want = inner + 26
            if mode == "bucket":
                want = next(b for b in (256,512,1024,1400) if b >= want)
            assert udp == want, (inner, udp, want)
            outer = int.from_bytes(frame[16:18], "big")
            assert outer == udp + 28
            writer.writerow([mode,inner,udp,outer])
            ts = time.time_ns()
            pcap.write(struct.pack("<IIII",ts//10**9,ts%10**9//1000,len(frame),len(frame))+frame)
            break
        else:
            raise TimeoutError(inner)
