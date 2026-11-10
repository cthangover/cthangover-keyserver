"""Native Windows/WPF buttons -> offline CLI -> real keyserver permissions.

Run on a Windows desktop after build.bat. Uses disposable keys, never production
material. Does not modify the clipboard, player profile or existing master keys.
"""
import json
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

PROJECT = Path(__file__).resolve().parents[1]


def main():
    out = PROJECT / "test-results"
    out.mkdir(exist_ok=True)
    screenshot = out / "keyissuer-gui.png"
    with tempfile.TemporaryDirectory(prefix="keyissuer-gui-", dir=out) as temporary:
        fixture = Path(temporary)
        gui = subprocess.run([
            "powershell.exe", "-NoLogo", "-NoProfile", "-STA", "-ExecutionPolicy", "Bypass",
            "-File", str(PROJECT / "tests/keyissuer_gui_windows.ps1"),
            "-Fixture", str(fixture), "-Screenshot", str(screenshot),
        ], cwd=PROJECT, capture_output=True, timeout=90)
        secrets = [path.read_bytes().strip() for path in fixture.rglob("*.token")]
        if any(secret in gui.stdout + gui.stderr for secret in secrets):
            raise RuntimeError("GUI output contains a bearer; output withheld")
        output = (gui.stdout + b"\n" + gui.stderr).decode("utf-8", errors="replace")
        (out / "keyissuer-gui.log").write_text(output, encoding="utf-8")
        if gui.returncode != 0 or "KEYISSUER_GUI_PASS" not in output:
            raise RuntimeError("WPF checks failed; see test-results/keyissuer-gui.log:\n" + output)
        result = json.loads((fixture / "gui-result.json").read_text(encoding="utf-8"))
        registry = json.loads(Path(result["registry"]).read_text(encoding="utf-8"))
        author = registry["authors"][result["author_id"]]
        assert author["nick"] == "Алиса после продления", "renewal did not change current nickname"
        history = [row for row in registry["keys"] if row["author_id"] == result["author_id"]]
        assert len(history) == 2, "nickname refusal created a key or renewal lost history"
        assert not (fixture / "occupied.token").exists(), "occupied nickname was issued"
        lookup = subprocess.run([str(PROJECT / "bin/keyissuer.exe"), "lookup", "--registry", result["registry"],
                                 "--token", result["first"]], cwd=PROJECT, capture_output=True, check=True, timeout=15)
        assert not any(secret in lookup.stdout + lookup.stderr for secret in secrets), "lookup disclosed bearer"
        match = json.loads(lookup.stdout.decode("utf-8"))[0]
        assert match["author_id"] == result["author_id"] and match["nick"] == author["nick"], "old key renewal identity lost"
        server_key = str(Path(result["master_directory"]) / "server.json")
        executable = str(PROJECT / "bin/keyserver.exe")
        database = str(fixture / "registry.db")
        for key in ("first", "renewed", "reader", "masked", "admin"):
            subprocess.run([executable, "import", "--db", database, "--keys", server_key,
                            "--record", result[key] + ".record.json"], cwd=PROJECT, check=True, timeout=15)
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        origin = f"http://127.0.0.1:{port}"
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with (out / "keyissuer-gui-server.log").open("wb") as log:
            server = subprocess.Popen([executable, "serve", "--db", database, "--keys", server_key,
                "--files-root", str(fixture / "archives"), "--storage-root", str(fixture / "mods"), "--listen", f"127.0.0.1:{port}",
                "--public-base-url", origin, "--insecure-local-http"], cwd=PROJECT, stdout=log, stderr=log)
            try:
                deadline = time.monotonic() + 5
                while True:
                    try:
                        with opener.open(origin + "/v1/catalog", timeout=1) as response:
                            assert json.load(response)["mods"] == []
                        break
                    except OSError:
                        if server.poll() is not None or time.monotonic() > deadline:
                            raise
                        time.sleep(0.05)
                for key, user in (("first", result["first_user"]), ("renewed", "Алиса после продления")):
                    token = Path(result[key]).read_text().strip()
                    request = urllib.request.Request(origin + "/v1/publishing", headers={"Authorization": "Bearer " + token})
                    with opener.open(request, timeout=3) as response:
                        permissions = json.load(response)
                    assert permissions["author_id"] == result["author_id"], "GUI changed stable author identity"
                    assert permissions["author"] == user, f"GUI argument quoting corrupted Unicode name: {permissions['author']!r} != {user!r}"
                    assert permissions["sections"] == ["stories", "rpg"], "GUI issued wrong sections"
                token = Path(result["reader"]).read_text().strip()
                request = urllib.request.Request(origin + "/v1/publishing", headers={"Authorization": "Bearer " + token})
                try:
                    opener.open(request, timeout=3)
                    raise AssertionError("read-only GUI key granted publishing")
                except urllib.error.HTTPError as error:
                    assert error.code == 403
                admin_token = Path(result["admin"]).read_text().strip()
                admin_request = urllib.request.Request(origin + "/v1/publishing", headers={"Authorization": "Bearer " + admin_token})
                with opener.open(admin_request, timeout=3) as response:
                    permissions = json.load(response)
                assert permissions["is_admin"] is True and permissions["section_patterns"] == ["*"]
                create = urllib.request.Request(origin + "/v1/sections", data=b'{"id":"stories_new"}',
                    headers={"Authorization": "Bearer " + admin_token, "Content-Type": "application/json"})
                with opener.open(create, timeout=3) as response:
                    assert response.status == 201
                masked_token = Path(result["masked"]).read_text().strip()
                masked_request = urllib.request.Request(origin + "/v1/publishing", headers={"Authorization": "Bearer " + masked_token})
                with opener.open(masked_request, timeout=3) as response:
                    permissions = json.load(response)
                assert permissions["section_patterns"] == ["stories_*", "rpg_?"]
                assert permissions["is_admin"] is False and permissions["sections"] == ["stories_new"]
            finally:
                server.terminate()
                server.wait(timeout=10)
        checks = result["checks"] + ["real server decrypts GUI-issued claims", "stable ID across renewed keys", "reader cannot publish", "GUI admin creates section", "GUI mask resolves new section"]
    (out / "keyissuer-gui.json").write_text(json.dumps({"status": "passed", "checks": checks,
        "screenshot": str(screenshot)}, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"KEYISSUER_GUI_PASS: {len(checks)} checks; disposable keys removed.")


if __name__ == "__main__":
    main()
