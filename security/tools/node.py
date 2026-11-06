"""Launch a single point-to-point Linux TUN session."""
import argparse
import fcntl
import ipaddress
import os
from pathlib import Path
import socket
import struct

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("role", choices=["client", "server"])
parser.add_argument("outer", type=ipaddress.IPv4Address, help="IPv4 address to bind or connect to")
parser.add_argument("local", type=ipaddress.IPv4Address)
parser.add_argument("peer", type=ipaddress.IPv4Address)
parser.add_argument("--dev", default="mvpn0")
parser.add_argument("--port", type=int, default=7443)
parser.add_argument("--transport", choices=["d1", "tls-stream"], default="d1")
parser.add_argument("--profile", choices=["raw", "bucket"], default="raw")
parser.add_argument("--udp-port", type=int, default=7444, help="fixed UDP port on both peers")
parser.add_argument("--cert-dir", type=Path, required=True)
parser.add_argument("--worker", type=Path, default=Path(__file__).resolve().parents[1] / "build/tunnel")
args = parser.parse_args()
opposite = "server" if args.role == "client" else "client"
dev = args.dev.encode("ascii")
if not 0 < len(dev) < 16 or args.local == args.peer:
    parser.error("choose a valid interface name and two distinct tunnel addresses")
tun = os.open("/dev/net/tun", os.O_RDWR)
fcntl.ioctl(tun, 0x400454CA, struct.pack("16sH22x", dev, 0x1001))  # TUNSETIFF, TUN | NO_PI
endpoint = str(args.outer), args.port
if args.role == "server":
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(endpoint)
        listener.listen(1)
        print("listening", flush=True)
        conn, _ = listener.accept()
else:
    conn = socket.create_connection(endpoint, timeout=5)
conn.setblocking(True)
for option in (socket.SO_RCVTIMEO, socket.SO_SNDTIMEO):
    conn.setsockopt(socket.SOL_SOCKET, option, struct.pack("@ll", 10, 0))
for fd in (conn.fileno(), tun):
    os.set_inheritable(fd, True)
certs = args.cert_dir
extra = []
if args.transport == "d1":
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind((conn.getsockname()[0], args.udp_port))
    udp.connect((conn.getpeername()[0], args.udp_port))
    udp.set_inheritable(True)
    extra = [str(udp.fileno()), args.profile]
os.execv(args.worker, [str(args.worker), args.role, str(conn.fileno()), str(tun),
    str(certs / "ca.pem"), str(certs / f"{args.role}.pem"), str(certs / f"{args.role}.key"),
    opposite + ".vpn.test", args.role, str(args.local), str(args.peer), *extra])
