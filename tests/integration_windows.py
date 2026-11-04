"""Run via the host job bridge: real Windows server + Godot mod_manager UI.

Uses local-dev fixture keys only. Restores game cache and removes the installed
probe mod through the game suite. Does not edit the player's mod configuration.
"""
import argparse
import http.server
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import threading
import urllib.request
import time

PROJECT = Path(__file__).resolve().parents[1]


class PublicCatalog(http.server.BaseHTTPRequestHandler):
    leaked_bearer = False

    def do_GET(self):
        if self.headers.get("Authorization"):
            type(self).leaked_bearer = True
        raw = json.dumps({"catalog": {"version": 1}, "mods": [
            {"id": "public_test_pack", "name": "Public catalog test", "version": "1.0.0", "category": "other"}
        ], "collections": []}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *_args):
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--godot", default=os.environ.get("GODOT_BIN") or shutil.which("godot.exe"))
    parser.add_argument("--suite", choices=["private_catalog", "catalog_servers"], default="private_catalog")
    parser.add_argument("--windowed", action="store_true")
    args = parser.parse_args()
    if not args.godot:
        raise RuntimeError("Godot .NET executable is required (--godot or GODOT_BIN)")
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                    str(PROJECT / "scripts/run_local.ps1"), "-Port", str(port), "-PrepareOnly"],
                   cwd=PROJECT, check=True, timeout=120)
    fixture = PROJECT / "local-dev"
    out = PROJECT / "test-results"
    out.mkdir(exist_ok=True)
    public = http.server.ThreadingHTTPServer(("127.0.0.1", 0), PublicCatalog)
    thread = threading.Thread(target=public.serve_forever, daemon=True)
    thread.start()
    origin = f"http://127.0.0.1:{port}"
    try:
        with (out / "integration-server.log").open("wb") as log:
            server = subprocess.Popen([str(PROJECT / "bin/keyserver.exe"), "serve", "--listen", f"127.0.0.1:{port}",
                "--public-base-url", origin, "--insecure-local-http"], cwd=fixture, stdout=log, stderr=log)
            try:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                deadline = time.monotonic() + 5
                while True:
                    try:
                        with opener.open(origin + "/v1/catalog", timeout=1) as response:
                            assert json.load(response)["mods"] == [], "anonymous access exposed a private entry"
                        break
                    except OSError:
                        if server.poll() is not None or time.monotonic() > deadline:
                            raise
                        time.sleep(0.05)
                env = os.environ.copy()
                env["CTHANGOVER_PRIVATE_CATALOG_URL"] = origin + "/v1/catalog"
                env["CTHANGOVER_PRIVATE_TOKEN_FILE"] = str(fixture / "local.token")
                env["CTHANGOVER_PUBLIC_CATALOG_URL"] = f"http://127.0.0.1:{public.server_port}/catalog.json"
                env["CTHANGOVER_CATALOG_SHOT"] = str(PROJECT.parent / "art_sources/cthangover/mod_manager/documentation/catalog_servers/captures/catalog-servers.png")
                env["CTHANGOVER_CATALOG_FILTER_SHOT"] = str(PROJECT.parent / "art_sources/cthangover/mod_manager/documentation/catalog_filter/captures/catalog-filter.png")
                display = ["--windowed", "--resolution", "1600x1000"] if args.windowed else ["--headless"]
                result = subprocess.run([args.godot, "--path", ".", *display, "--", "--frontend", "--itest=" + args.suite],
                    cwd=PROJECT.parent / "godotcthangover", env=env, capture_output=True, timeout=150)
                raw = result.stdout + b"\nSTDERR:\n" + result.stderr
                token = (fixture / "local.token").read_bytes().strip()
                if token in raw:
                    raise RuntimeError("bearer found in game output; output withheld")
                text = raw.decode("utf-8", errors="replace")
                (out / ("integration-" + args.suite + ".log")).write_text(text, encoding="utf-8")
                print(text)
                assert result.returncode == 0, f"Godot exited {result.returncode}"
                assert f"[TEST_RESULT] name={args.suite} passed=1 failed=0" in text, "missing integration result"
                for error in ("error CS", "ERROR:", "ObjectDB instances leaked", "resources still in use", "RID allocations"):
                    assert error not in text, f"compile/runtime/shutdown failure: {error}"
                assert "/v1/download/" not in text, "temporary URL leaked into output"
                assert not PublicCatalog.leaked_bearer, "bearer leaked to public source"
            finally:
                server.terminate()
                server.wait(timeout=10)
    finally:
        public.shutdown()
        public.server_close()
        thread.join(timeout=2)
    checks = ["anonymous denial", "private catalog and public catalog merge", "manager install button",
              "installed archive bytes", "invalid key removes stale entries", "public source survives",
              "no bearer or temporary URL in game output", "no bearer at public source", "clean shutdown"]
    if args.suite == "catalog_servers":
        checks += ["visible hub opened from main menu", "source count", "add source with bare loopback address",
                   "masked key input", "reopen persisted source", "edit and disable source", "reenable with saved key",
                   "replace key", "confirm source deletion", "delete owned key only", "installed mod survives deletion",
                   "remove final source", "empty persisted list stays authoritative", "sidebar defaults to all catalogs",
                   "exact source selection", "source filter intersects search", "local-only filter", "reset restores all sources"]
    else:
        checks += ["private data excluded from disk cache"]
    (out / ("integration-" + args.suite + ".json")).write_text(json.dumps({
        "status": "passed", "suite": args.suite, "checks": checks
    }, indent=2), encoding="utf-8")
    print("Windows server + mod_manager integration passed.")


if __name__ == "__main__":
    main()
