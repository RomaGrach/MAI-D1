"""Send a known IPv4/UDP sequence and measure its authenticated outer packets on veth."""
import csv
import random
import socket
import struct
import sys
import time
from pathlib import Path

EXAMPLES = {80, 120, 230, 231, 486, 487, 998, 999, 1360}
SIZES = list(range(64, 1361))
random.Random(332).shuffle(SIZES)
ENDPOINT = ("10.77.0.2", 28880)

def echo():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(ENDPOINT)
        sock.settimeout(30)
        print("ready", flush=True)
        for _ in SIZES:
            data, address = sock.recvfrom(2048)
            sock.sendto(data, address)

def data_frame(tap, mode):
    while True:
        frame, meta = tap.recvfrom(65535)
        if meta[2] != socket.PACKET_OUTGOING or frame[12:14] != b"\x08\x00":
            continue
        if frame[26:34] != socket.inet_aton("192.0.2.1") + socket.inet_aton("192.0.2.2"):
            continue
        l4 = 14 + 4 * (frame[14] & 15)
        if mode == "esp":
            if frame[23] != 50 or int.from_bytes(frame[l4:l4+4], "big") != 0x100:
                continue
        else:
            if frame[23] != 17 or int.from_bytes(frame[l4+2:l4+4], "big") != 7444:
                continue
            if mode == "wireguard" and (frame[l4+8:l4+12] != b"\x04\x00\x00\x00"
                                          or int.from_bytes(frame[l4+4:l4+6], "big") <= 40):
                continue
        assert int.from_bytes(frame[20:22], "big") & 0x3fff == 0
        return frame

def probe(mode, out):
    rng = random.Random(91)
    with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as tap, \
         socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as inner, \
         (out/(mode+".csv")).open("w", newline="") as report, \
         (out/(mode+".pcap")).open("wb") as pcap:
        tap.bind(("outer0",0))
        tap.settimeout(5)
        inner.bind(("10.77.0.1",0))
        inner.settimeout(4)
        inner.connect(ENDPOINT)
        pcap.write(struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1))
        writer = csv.writer(report)
        writer.writerow(["inner_ipv4_bytes","outer_ipv4_bytes"])
        for n in SIZES:
            payload = rng.randbytes(n-28)
            inner.send(payload)
            assert inner.recv(2048) == payload
            frame = data_frame(tap, mode)
            outer = int.from_bytes(frame[16:18], "big")
            assert len(frame) >= outer+14
            writer.writerow([n,outer])
            if n in EXAMPLES:
                stamp = time.time_ns()
                pcap.write(struct.pack("<IIII",stamp//10**9,stamp%10**9//1000,len(frame),len(frame))+frame)

if __name__ == "__main__":
    if sys.argv[1] == "echo":
        echo()
    else:
        probe(sys.argv[1],Path(sys.argv[2]))
