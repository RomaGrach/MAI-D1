"""An active UDP relay tests actual worker processes and fresh mTLS sessions."""
from contextlib import ExitStack
from pathlib import Path
import socket
import subprocess
import tempfile

from session import ROOT, A, B, example

def start_pair(stack, keys, profiles):
    controls = socket.socketpair()
    apps, relays, workers = [], [], []
    for endpoint, (role, peer, src, dst) in enumerate([
        ("client", "server", A, B), ("server", "client", B, A)]):
        ctl = controls[endpoint]
        tun, app = socket.socketpair(type=socket.SOCK_DGRAM)
        udp, relay = socket.socket(type=socket.SOCK_DGRAM), socket.socket(type=socket.SOCK_DGRAM)
        udp.bind(("127.0.0.1", 0))
        relay.bind(("127.0.0.1", 0))
        udp.connect(relay.getsockname())
        relay.connect(udp.getsockname())
        for sock in (app, relay):
            stack.enter_context(sock)
            sock.settimeout(2)
        args = [ROOT / "build/tunnel", role, str(ctl.fileno()), str(tun.fileno()),
                keys / "ca.pem", keys / f"{role}.pem", keys / f"{role}.key", peer + ".vpn.test",
                role, socket.inet_ntoa(src), socket.inet_ntoa(dst), str(udp.fileno()), profiles[endpoint]]
        p = subprocess.Popen(args, pass_fds=(ctl.fileno(), tun.fileno(), udp.fileno()))
        ctl.close()
        tun.close()
        udp.close()
        stack.callback(p.wait)
        stack.callback(p.kill)
        apps.append(app)
        relays.append(relay)
        workers.append(p)
    return apps, relays, workers

def no_delivery(sock):
    sock.settimeout(.1)
    try:
        sock.recv(1600)
    except TimeoutError:
        return
    finally:
        sock.settimeout(2)
    raise AssertionError("invalid packet delivered")

def exercise(keys, profile, previous):
    with ExitStack() as stack:
        (a, b), (left, right), _ = start_pair(stack, keys, [profile]*2)
        packet = example(A, B)
        def emit(marker):
            p = packet.copy()
            p[-1] = marker
            a.send(p)
            return left.recv(1600), p
        first, p1 = emit(1)
        second, p2 = emit(2)
        if previous:
            right.send(previous)
            no_delivery(b)
        assert len(first) == (256 if profile == "bucket" else len(p1) + 26)
        for frame in (first[:-1], bytes(1500), first[:12], bytes([255])*8+first[8:],
                      (5000).to_bytes(8,'big')+first[8:], first[:-1]+bytes([first[-1]^1])):
            right.send(frame)
        right.send(second)
        right.send(first)
        assert b.recv(1600) == p2 and b.recv(1600) == p1
        right.send(first)
        no_delivery(b)
        left.send(first)
        no_delivery(a)
        skipped, _ = emit(3)
        for n in range(4, 70):
            latest, payload = emit(n)
        right.send(latest)
        assert b.recv(1600) == payload
        right.send(skipped)
        no_delivery(b)
        reply = example(B, A)
        b.send(reply)
        left.send(right.recv(1600))
        assert a.recv(1600) == reply
        return first

if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as temp:
        keys = Path(temp)/"pki"
        subprocess.run(["bash", ROOT/"tools/certs.sh", keys], check=True)
        for profile in ("raw","bucket"):
            old = exercise(keys, profile, None)
            exercise(keys, profile, old)
            print(profile, "PASS: tag, header, truncation, oversize, reorder, loss, replay, stale, reflection, old epoch")
        with ExitStack() as stack:
            _, _, workers = start_pair(stack, keys, ["raw", "bucket"])
            assert all(p.wait(timeout=4) != 0 for p in workers)
            print("profile mismatch PASS")
