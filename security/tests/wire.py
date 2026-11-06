"""Modify a real TLS application record between the two C workers."""
from contextlib import ExitStack
from pathlib import Path
import socket
import subprocess
import tempfile
import threading

from session import A, B, ROOT, example

def pump(source, sink, mode, armed, injected):
    try:
        with source.makefile("rb") as stream:
            while True:
                header = stream.read(5)
                if len(header) != 5:
                    break
                payload = stream.read(int.from_bytes(header[3:], "big"))
                if len(payload) != int.from_bytes(header[3:], "big"):
                    break
                if mode and armed.is_set() and not injected.is_set() and header[0] == 23:
                    if mode == "alter":
                        payload = payload[:-1] + bytes([payload[-1] ^ 1])
                    else:
                        sink.sendall(header + payload)
                    injected.set()
                sink.sendall(header + payload)
    except OSError:
        pass
    finally:
        try:
            sink.shutdown(socket.SHUT_WR)
        except OSError:
            pass

def attack(keys, mode):
    armed, injected = threading.Event(), threading.Event()
    with ExitStack() as stack:
        c, ca = socket.socketpair()
        s, sa = socket.socketpair()
        for sock in (c, ca, s, sa):
            stack.enter_context(sock)
        for a, b, action in [(ca, sa, mode), (sa, ca, None)]:
            threading.Thread(target=pump, args=(a, b, action, armed, injected), daemon=True).start()
        ports, workers = [], []
        for role, wire, src, dst, peer in [("client", c, A, B, "server"), ("server", s, B, A, "client")]:
            app, dev = socket.socketpair(type=socket.SOCK_DGRAM)
            stack.enter_context(app)
            stack.enter_context(dev)
            app.settimeout(3)
            ports.append(app)
            args = [ROOT / "build/tunnel", role, str(wire.fileno()), str(dev.fileno()),
                    keys/"ca.pem", keys/f"{role}.pem", keys/f"{role}.key", peer+".vpn.test",
                    role, socket.inet_ntoa(src), socket.inet_ntoa(dst)]
            worker = subprocess.Popen(args, pass_fds=(wire.fileno(), dev.fileno()))
            workers.append(worker)
            stack.callback(worker.wait)
            stack.callback(worker.kill)
            wire.close()
        src, dst = ports
        p = example(A, B)
        src.send(p)
        assert dst.recv(4096) == p
        armed.set()
        p[-1] ^= 1
        src.send(p)
        assert injected.wait(3)
        if mode == "repeat":
            assert dst.recv(4096) == p
        assert workers[1].wait(timeout=4) != 0
        dst.settimeout(.15)
        try:
            dst.recv(4096)
        except TimeoutError:
            print(mode, "PASS")
        else:
            raise AssertionError("unexpected delivery after attack")

with tempfile.TemporaryDirectory() as tmp:
    keys = Path(tmp)/"pki"
    subprocess.run(["bash", ROOT/"tools/certs.sh", keys], check=True)
    for mode in ("alter", "repeat"):
        attack(keys, mode)
