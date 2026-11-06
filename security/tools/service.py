"""Supervise one point-to-point node. Accepts the same arguments as node.py."""
import random
import signal
import subprocess
import sys
import time
from pathlib import Path

stopping = False
worker = None

def stop(signum, frame):
    global stopping
    stopping = True
    if worker is not None and worker.poll() is None:
        worker.terminate()

signal.signal(signal.SIGINT, stop)
signal.signal(signal.SIGTERM, stop)
delay = .2
while not stopping:
    start = time.monotonic()
    worker = subprocess.Popen([sys.executable, str(Path(__file__).with_name("node.py")), *sys.argv[1:]])
    if stopping:
        worker.terminate()
    status = worker.wait()
    worker = None
    if stopping or status == 2:
        break
    if time.monotonic() - start > 10:
        delay = .2
    pause = delay * random.uniform(.8, 1.2)
    print(f"session ended ({status}), reconnecting after {pause:.2f}s", flush=True)
    until = time.monotonic() + pause
    while not stopping and time.monotonic() < until:
        time.sleep(.05)
    delay = min(delay * 2, 5)
