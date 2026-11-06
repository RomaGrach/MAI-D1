"""Application goodput through the inner TCP connection (handshake excluded)."""
import hashlib
import socket
import sys
import time

size = 8 * 1024 * 1024
block = bytes(range(256)) * 256
digest = hashlib.sha256(block * (size // len(block))).digest()
endpoint = ("10.77.0.2", 18880)

if sys.argv[1] == "server":
    with socket.socket() as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(endpoint)
        listener.listen(1)
        print("ready", flush=True)
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(15)
            received = 0
            actual = hashlib.sha256()
            while received < size:
                chunk = conn.recv(min(65536, size - received))
                if not chunk:
                    raise EOFError(received)
                actual.update(chunk)
                received += len(chunk)
            assert actual.digest() == digest
            conn.sendall(b"OK")
else:
    with socket.create_connection(endpoint, timeout=15) as sock:
        start = time.perf_counter_ns()
        for _ in range(size // len(block)):
            sock.sendall(block)
        with sock.makefile("rb") as stream:
            assert stream.read(2) == b"OK"
        elapsed = time.perf_counter_ns() - start
        print(f"GOODPUT {size} {elapsed} {size*8000/elapsed:.3f}", flush=True)
