"""Exercise real C workers over TLS with datagram socketpairs standing in for TUN."""
from contextlib import ExitStack
from pathlib import Path
import socket
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
A, B = socket.inet_aton("10.77.0.1"), socket.inet_aton("10.77.0.2")

def example(src, dst):
    p = bytearray.fromhex("450000180000000040fd0000") + src + dst + b"test"
    words = sum(int.from_bytes(p[i:i+2], "big") for i in range(0, 20, 2))
    while words >> 16:
        words = (words & 65535) + (words >> 16)
    p[10:12] = (65535 - words).to_bytes(2, "big")
    return p

def trial(ca, other, mode):
    with ExitStack() as stack:
        c, s = socket.socketpair()
        workers, ports = [], []
        for link in (c, s):
            stack.enter_context(link)
        for role, link, src, dst, partner in [
            ("client", c, A, B, "server"), ("server", s, B, A, "client")]:
            app, device = socket.socketpair(type=socket.SOCK_DGRAM)
            stack.enter_context(app)
            stack.enter_context(device)
            app.settimeout(3)
            ports.append(app)
            keys = other if mode == "foreign-ca" and role == "client" else ca
            name = "someone" if mode == "wrong-name" and role == "client" else partner
            args = [ROOT / "build/tunnel", role, str(link.fileno()), str(device.fileno()),
                    ca / "ca.pem", keys / f"{role}.pem", keys / f"{role}.key", name + ".vpn.test",
                    role, socket.inet_ntoa(src), socket.inet_ntoa(dst)]
            proc = subprocess.Popen(args, pass_fds=(link.fileno(), device.fileno()))
            workers.append(proc)
            stack.callback(proc.wait)
            stack.callback(proc.kill)
        c.close()
        s.close()
        if mode != "valid":
            assert any(p.wait(timeout=5) != 0 for p in workers)
            return
        for direction in (0, 1):
            src, dst = (A, B) if direction == 0 else (B, A)
            tx, rx = ports[direction], ports[1-direction]
            marker = example(src, dst)
            corrupt = marker.copy()
            corrupt[8] ^= 1
            # A forwarded invalid packet would arrive before the marker.
            tx.send(corrupt)
            tx.send(example(socket.inet_aton("10.77.0.99"), dst))
            tx.send(marker)
            assert rx.recv(2048) == marker

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        ca, other = Path(tmp) / "trusted", Path(tmp) / "other"
        for path in (ca, other):
            subprocess.run(["bash", ROOT / "tools/certs.sh", path], check=True)
        for mode in ("valid", "wrong-name", "foreign-ca"):
            trial(ca, other, mode)
            print(mode, "PASS")
