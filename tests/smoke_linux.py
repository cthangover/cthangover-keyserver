"""Fast Linux ELF smoke test; uses only temporary keys/files and loopback HTTP."""
import hashlib
import json
import pathlib
import socket
import sqlite3
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

PROJECT = pathlib.Path(__file__).resolve().parents[1]
SERVER = PROJECT / "bin/keyserver-linux-amd64"
ISSUER = PROJECT / "test-results/keyissuer-linux-amd64"


def main():
    started = time.monotonic()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with tempfile.TemporaryDirectory(prefix="ct-keyserver-smoke-") as directory:
        root = pathlib.Path(directory)

        def command(binary, *args):
            result = subprocess.run(
                [str(binary), *args], cwd=root, capture_output=True,
                text=True, timeout=2,
            )
            if result.returncode:
                raise RuntimeError(f"{binary.name} {args[0]} failed: {result.stderr.strip()}")
            return result

        command(ISSUER, "init", "--out", "keys", "--audience", "linux-test")
        command(ISSUER, "issue", "--issuer", "keys/issuer.json", "--user",
                "alice", "--sections", "novels", "--out", "alice.token")
        token = (root / "alice.token").read_text().strip()
        assert len(token) == 1024
        command(SERVER, "import", "--record", "alice.token.record.json")
        archives = root / "private/archives"
        archives.mkdir(parents=True)
        payload = b"Linux test archive bytes"
        (archives / "sample.7z").write_bytes(payload)
        source = {
            "sections": [
                {"id": "novels", "mods": [{"id": "novel", "version": "1",
                  "downloads": [{"version": "1", "file_ids": ["file-v1"]}]}]},
                {"id": "hidden", "mods": [{"id": "hidden_mod", "name": "DO_NOT_LEAK"}]},
            ],
            "files": [{"id": "file-v1", "path": "sample.7z", "name": "sample.7z",
                       "sha256": hashlib.sha256(payload).hexdigest()}],
        }
        (root / "source.json").write_text(json.dumps(source))
        command(SERVER, "import-catalog", "--file", "source.json")
        with socket.socket() as reserved:
            reserved.bind(("127.0.0.1", 0))
            port = reserved.getsockname()[1]
        origin = f"http://127.0.0.1:{port}"
        with (root / "server.log").open("wb") as log:
            process = subprocess.Popen(
                [str(SERVER), "serve", "--listen", f"127.0.0.1:{port}",
                 "--public-base-url", origin, "--insecure-local-http"],
                cwd=root, stdout=log, stderr=log,
            )
            try:
                def get(url, auth=False, byte_range=None):
                    headers = {"Authorization": "Bearer " + token} if auth else {}
                    if byte_range:
                        headers["Range"] = byte_range
                    try:
                        with opener.open(urllib.request.Request(url, headers=headers), timeout=1) as response:
                            assert response.headers.get("Cache-Control") == "no-store, private"
                            return response.status, response.read()
                    except urllib.error.HTTPError as response:
                        assert response.headers.get("Cache-Control") == "no-store, private"
                        return response.code, response.read()

                ready = time.monotonic() + 1.5
                while True:
                    try:
                        status, raw = get(origin + "/v1/catalog", auth=True)
                        break
                    except urllib.error.URLError:
                        if process.poll() is not None or time.monotonic() >= ready:
                            raise
                        time.sleep(0.01)
                assert status == 200 and b"DO_NOT_LEAK" not in raw
                catalog = json.loads(raw)
                link = catalog["mods"][0]["downloads"][0]["urls"][0]
                assert get(link) == (200, payload)
                assert get(link, byte_range="bytes=1-4") == (206, payload[1:5])
                assert get(link, byte_range="bytes=999999-")[0] == 416
                # A local symlink to bytes outside the archive root must never
                # bypass os.Root confinement, even if the file size matches.
                outside = root / "outside.7z"
                outside.write_bytes(b"X" * len(payload))
                (archives / "sample.7z").unlink()
                (archives / "sample.7z").symlink_to(outside)
                assert get(link)[0] == 404
                (archives / "sample.7z").unlink()
                (archives / "sample.7z").write_bytes(payload)
                with sqlite3.connect(root / "data/keys.db") as db:
                    db.execute("UPDATE download_grants SET expires_ms=0")
                assert get(link)[0] == 404
                _, raw = get(origin + "/v1/catalog", auth=True)
                new_link = json.loads(raw)["mods"][0]["downloads"][0]["urls"][0]
                assert new_link != link and get(new_link) == (200, payload)
                receipt = json.loads((root / "alice.token.record.json").read_text())
                command(SERVER, "revoke", "--hash", receipt["token_hash"])
                _, raw = get(origin + "/v1/catalog", auth=True)
                assert json.loads(raw)["mods"] == [] and get(new_link)[0] == 404
            finally:
                process.terminate()
                process.wait(timeout=1)
    print(json.dumps({"linux_elf_smoke": "passed", "seconds": round(time.monotonic() - started, 3)}))


if __name__ == "__main__":
    main()
