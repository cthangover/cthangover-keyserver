"""Real Windows server + Godot mod_manager UI, run on a Windows host.

Uses isolated fixture keys only. Restores game cache and removes the installed
probe mod through the game suite. Does not edit the player's mod configuration.
"""
import argparse
import datetime
import http.server
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import threading
import tempfile
import urllib.request
import time
import sys

PROJECT = Path(__file__).resolve().parents[1]


class PublicCatalog(http.server.BaseHTTPRequestHandler):
    leaked_bearer = False

    def do_GET(self):
        if self.headers.get("Authorization"):
            type(self).leaked_bearer = True
        raw = json.dumps({"catalog": {"version": 1}, "mods": [
            {"id": "public_test_pack", "name": "Public catalog test", "version": "1.0.0", "categories": ["other"]}
        ], "collections": []}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *_args):
        pass


def main():
    if "--suite=private_real_mods" in sys.argv or ("--suite" in sys.argv and sys.argv[sys.argv.index("--suite") + 1:][:1] == ["private_real_mods"]):
        from private_real_mods import main as real_mods_main
        arguments = sys.argv[1:]
        if "--suite=private_real_mods" in arguments:
            arguments.remove("--suite=private_real_mods")
        else:
            index = arguments.index("--suite")
            del arguments[index:index + 2]
        real_mods_main(arguments)
        return
    parser = argparse.ArgumentParser()
    parser.add_argument("--godot", default=os.environ.get("GODOT_BIN") or shutil.which("godot.exe"))
    parser.add_argument("--suite", choices=["private_catalog", "catalog_servers", "publishing", "private_real_mods"], default="private_catalog")
    parser.add_argument("--windowed", action="store_true")
    parser.add_argument("--shots", type=Path, help="optional folder for documentation screenshots of the catalog windows")
    args = parser.parse_args()
    if not args.godot:
        raise RuntimeError("Godot .NET executable is required (--godot or GODOT_BIN)")
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", 0))
        port = reservation.getsockname()[1]
    out = PROJECT / "test-results"
    out.mkdir(exist_ok=True)
    fixture_cleanup = None
    if args.suite == "publishing":
        fixture_cleanup = tempfile.TemporaryDirectory(prefix="publishing-", dir=out)
        fixture = Path(fixture_cleanup.name)
        def cli(tool, *arguments):
            subprocess.run([str(PROJECT / "bin" / tool), *arguments], cwd=fixture, check=True, timeout=30)
        cli("keyissuer.exe", "init", "--out", "keys", "--audience", "publishing-test")
        for filename, name, author in [("local.token", "Reader", ""),
                                       ("publish.token", "Publisher", "integration-author"),
                                       ("renewed.token", "Publisher Renamed", "integration-author")]:
            arguments = ["issue", "--issuer", "keys/issuer.json", "--user", name,
                         "--sections", "local_test", "--out", filename]
            if author:
                arguments += ["--author-id", author]
            cli("keyissuer.exe", *arguments)
            cli("keyserver.exe", "import", "--record", filename + ".record.json")
        cli("keyissuer.exe", "issue", "--issuer", "keys/issuer.json", "--user", "Administrator", "--admin",
            "--expires", (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"), "--out", "admin.token")
        cli("keyserver.exe", "import", "--record", "admin.token.record.json")
        cli("keyissuer.exe", "issue", "--issuer", "keys/issuer.json", "--user", "Masked Author", "--author-id", "integration-author",
            "--sections", "admin_*", "--out", "masked.token")
        cli("keyserver.exe", "import", "--record", "masked.token.record.json")
        disk_mod = fixture / "private/mods/admin_storage/test_storage_pack/1.0.0"
        disk_mod.mkdir(parents=True)
        (disk_mod / "manifest.json").write_text(json.dumps({"id": "test_storage_pack", "version": "1.0.0", "name": "Filesystem storage test", "categories": ["other"]}), encoding="utf-8")
        (disk_mod / "content.txt").write_text("Storage discovered automatically.", encoding="utf-8")
        (disk_mod / ".ready").touch()

    else:
        fixture_cleanup = tempfile.TemporaryDirectory(prefix=args.suite + "-", dir=out)
        fixture = Path(fixture_cleanup.name)
        subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                        str(PROJECT / "scripts/run_local.ps1"), "-Port", str(port), "-PrepareOnly", "-DataRoot", str(fixture)],
                       cwd=PROJECT, check=True, timeout=120)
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
                env["CTHANGOVER_PRIVATE_TOKEN_FILE"] = str(fixture / ("local.token" if args.suite == "publishing" else "local-author.token"))
                env["CTHANGOVER_PUBLISH_ADMIN_TOKEN_FILE"] = str(fixture / "admin.token")
                env["CTHANGOVER_PUBLISH_MASKED_TOKEN_FILE"] = str(fixture / "masked.token")
                env["CTHANGOVER_PUBLISH_TOKEN_FILE"] = str(fixture / "publish.token")
                env["CTHANGOVER_PUBLISH_RENEWED_TOKEN_FILE"] = str(fixture / "renewed.token")
                env["CTHANGOVER_PUBLIC_CATALOG_URL"] = f"http://127.0.0.1:{public.server_port}/catalog.json"
                if args.shots:
                    env["CTHANGOVER_CATALOG_SHOT"] = str(args.shots / "catalog-servers.png")
                    env["CTHANGOVER_CATALOG_FILTER_SHOT"] = str(args.shots / "catalog-filter.png")
                    if args.suite == "publishing" and args.windowed:
                        env["CTHANGOVER_PUBLISH_ADMIN_SHOT"] = str(args.shots / "publishing-admin.png")
                        env["CTHANGOVER_PUBLISH_SHOT"] = str(args.shots / "publishing.png")
                display = ["--windowed", "--resolution", "1600x1000"] if args.windowed else ["--headless"]
                result = subprocess.run([args.godot, "--path", ".", *display, "--", "--frontend", "--itest=" + args.suite],
                    cwd=PROJECT.parent / "godotcthangover", env=env, capture_output=True, timeout=150)
                raw = result.stdout + b"\nSTDERR:\n" + result.stderr
                tokens = [path.read_bytes().strip() for path in fixture.glob("*.token")]
                if any(token in raw for token in tokens):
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
        if fixture_cleanup is not None:
            fixture_cleanup.cleanup()
    checks = ["anonymous denial", "private catalog and public catalog merge", "manager install button",
              "installed archive bytes", "invalid key removes stale entries", "public source survives",
              "no bearer or temporary URL in game output", "no bearer at public source", "clean shutdown"]
    if args.suite == "publishing":
        checks = ["anonymous denial", "publishing form and verified author", "folder packaging",
                  "hidden files excluded", "real upload and private download", "archive/install checksums",
                  "renewed key updates owned mod", "release history retained", "no secrets in logs", "clean shutdown"]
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
