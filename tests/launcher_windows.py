"""Checks the double-click launcher, including an occupied port, on Windows."""
import json
import os
from pathlib import Path
import socket
import subprocess
import time
import urllib.request

PROJECT = Path(__file__).resolve().parents[1]


def main():
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    env = dict(os.environ, KEYSERVER_NO_PAUSE="1")
    output = PROJECT / "test-results/launcher-windows.log"
    with output.open("wb") as log:
        launcher = subprocess.Popen(["cmd.exe", "/d", "/c", "run_local.bat", "-Port", str(port)],
            cwd=PROJECT, env=env, stdout=log, stderr=log)
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            deadline = time.monotonic() + 15
            while True:
                try:
                    with opener.open(f"http://127.0.0.1:{port}/v1/catalog", timeout=1) as response:
                        assert json.load(response)["mods"] == []
                    break
                except OSError:
                    if launcher.poll() is not None or time.monotonic() > deadline:
                        raise RuntimeError("BAT launcher did not keep the server running; see launcher-windows.log")
                    time.sleep(0.1)
            failed = subprocess.run(["cmd.exe", "/d", "/c", "run_local.bat", "-Port", str(port)],
                cwd=PROJECT, env=env, capture_output=True, timeout=20)
            raw = failed.stdout + failed.stderr
            log.write(b"\nOccupied port check:\n" + raw)
            assert failed.returncode != 0, "occupied port incorrectly reported success"
            assert b"bind:" in raw, "launcher hid the server bind error"
            assert b"Exit code: 1" in raw, "BAT lost the server failure code"
        finally:
            if launcher.poll() is None:
                subprocess.run(["taskkill.exe", "/PID", str(launcher.pid), "/T", "/F"],
                    capture_output=True, check=True, timeout=10)
                launcher.wait(timeout=10)
    print("BAT launcher passed: server stays running; occupied-port error is visible and returns code 1.")


if __name__ == "__main__":
    main()
