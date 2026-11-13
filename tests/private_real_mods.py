"""Isolated real-mod publishing, card installs and mixed-source collection GUI tests.

Both platform entry points call this harness. All writes, keys and user data
belong to a disposable project mirror. Evidence contains no bearer/grant URLs.
"""
import argparse
import struct
import zlib
import zipfile
from contextlib import closing, contextmanager
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.request

PROJECT = Path(__file__).resolve().parents[1]
PRIVATE = ("world3d_base", "world3d_editor")
COLLECTION = {"id": "test_private_3d_collection", "name": "Private 3D integration", "version": "0.1.0",
              "kind": "Game", "mechanics": [{"id": "world", "name": "3D", "mods": ["world3d_editor>=0.1.0"]}]}


class PublicFiles(http.server.BaseHTTPRequestHandler):
    """Real exports with one deliberate truncated response and Range recovery."""
    root = None
    requests = []
    broken = set()
    leaked_bearer = False

    def do_GET(self):
        cls = type(self)
        cls.leaked_bearer |= bool(self.headers.get("Authorization"))
        name = self.path.split("?", 1)[0].lstrip("/")
        cls.requests.append({"file": name, "range": self.headers.get("Range"), "if_range": self.headers.get("If-Range")})
        if name == "catalog.json":
            data = {"catalog": {"version": 1}, "mods": [json.loads(p.read_text(encoding="utf-8"))
                    for p in sorted(cls.root.glob("*.json"))], "collections": []}
            raw = json.dumps(data).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)
            return
        path = cls.root / name
        if "/" in name or not path.is_file() or path.suffix != ".zip":
            self.send_error(404)
            return
        raw = path.read_bytes()
        start = 0
        if self.headers.get("Range"):
            start = int(self.headers["Range"].removeprefix("bytes=").split("-", 1)[0])
        self.send_response(206 if start else 200)
        if start:
            self.send_header("Content-Range", f"bytes {start}-{len(raw)-1}/{len(raw)}")
        self.send_header("ETag", '"' + hashlib.sha256(raw).hexdigest() + '"')
        self.send_header("Content-Length", str(len(raw) - start))
        self.end_headers()
        if name == "tools_base.zip" and not start and name not in cls.broken:
            cls.broken.add(name)
            self.wfile.write(raw[:len(raw)//2])
            self.wfile.flush()
            self.close_connection = True
        else:
            self.wfile.write(raw[start:])

    def log_message(self, *_args):
        pass


def png_chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def fixture_cover():
    header = struct.pack(">IIBBBBB", 16, 16, 8, 2, 0, 0, 0)
    pixels = b"".join(b"\0" + b"\x35\x65\xa5" * 16 for _ in range(16))
    return b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", header) + png_chunk(b"IDAT", zlib.compress(pixels)) + png_chunk(b"IEND", b"")


def write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def request_json(url, token=None):
    headers = {"Authorization": "Bearer " + token} if token else {}
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(urllib.request.Request(url, headers=headers), timeout=10) as response:
        return json.load(response)


def redact_catalog(data):
    result = json.loads(json.dumps(data))
    for mod in result.get("mods", []) + result.get("collections", []):
        for download in mod.get("downloads", []):
            download["urls"] = []
    return result


def verify_server(fixture, output, origin, token):
    catalog = request_json(origin + "/v1/catalog", token)
    write_json(output / "server-catalog.json", redact_catalog(catalog))
    assert {m["id"] for m in catalog["mods"]} == set(PRIVATE)
    assert [c["id"] for c in catalog["collections"]] == [COLLECTION["id"]]
    checks = []
    with closing(sqlite3.connect(fixture / "data/keys.db")) as db:
        entries = db.execute("SELECT section,kind,id,data FROM catalog_entries ORDER BY kind,id").fetchall()
        write_json(output / "server-entries.json", [{"section": s, "kind": k, "id": i, "data": json.loads(d)} for s,k,i,d in entries])
        files = db.execute("SELECT id,path,name,sha256,size FROM catalog_files ORDER BY id").fetchall()
        owners = db.execute("SELECT id,author_id FROM mod_owners ORDER BY id").fetchall()
        write_json(output / "server-files.json", [dict(zip(("id","path","name","sha256","size"), row)) for row in files])
        write_json(output / "server-owners.json", owners)
        assert len(owners) == 2 and all(author == "e2e-author" for _,author in owners)
        for mod in catalog["mods"]:
            assert mod["version"] == "0.1.1" and len(mod["downloads"]) == 2
            for download in mod["downloads"]:
                version = download["version"]
                local = output / "exports" / mod["id"] / version / (mod["id"] + ".json")
                expected = json.loads(local.read_text(encoding="utf-8"))["downloads"][0]
                assert download["archive_sha256"] == expected["archive_sha256"]
                assert download["install_sha256"] == expected["install_sha256"]
                stored = next(json.loads(d) for _,k,i,d in entries if k == "mod" and i == mod["id"])
                stored_release = next(d for d in stored["downloads"] if d["version"] == version)
                matches = [row for row in files if row[0] in stored_release["file_ids"]]
                assert len(matches) == len(stored_release["file_ids"]) > 0
                for row in matches:
                    file = fixture / "private/archives" / row[1]
                    assert row[3] == download["archive_sha256"]
                    assert hashlib.sha256(file.read_bytes()).hexdigest() == download["archive_sha256"]
                folder = fixture / "private/mods/e2e" / mod["id"] / version
                assert folder.is_dir(), f"missing section/mod/version: {folder}"
                assert (folder / ".ready").is_file()
                metadata = json.loads((folder / ".release.json").read_text(encoding="utf-8"))
                assert metadata["version"] == version and metadata["id"] == mod["id"]
                release_archive = folder / metadata["archive"]
                assert hashlib.sha256(release_archive.read_bytes()).hexdigest() == download["archive_sha256"]
                write_json(output / "releases" / mod["id"] / version / "release.json", metadata)
                checks.append({"id": mod["id"], "version": version, "archive_sha256": download["archive_sha256"],
                               "install_sha256": download["install_sha256"], "size": file.stat().st_size,
                               "release_files": sorted(p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file())})
    write_json(output / "server-verification.json", checks)
    return catalog


def verify_collection_server(fixture, output, second, first, token, collection_id):
    data = request_json(second + "/v1/catalog", token)
    assert not any(c["id"] == collection_id for c in request_json(first + "/v1/catalog", token)["collections"])
    collection = next(c for c in data["collections"] if c["id"] == collection_id)
    assert collection["version"] == "0.1.1" and len(collection["downloads"]) == 2
    assert any(m["id"] == "world3d_editor" for m in data["mods"])
    write_json(output / "second-server-catalog.json", redact_catalog(data))
    with closing(sqlite3.connect(fixture / "data/keys.db")) as db:
        owners = db.execute("SELECT id,author_id FROM collection_owners").fetchall()
        assert owners == [(collection_id, "e2e-author")]
        assert db.execute("SELECT COUNT(*) FROM author_consents WHERE author_id='e2e-author' AND version='2026-11-13'").fetchone()[0] == 1
        rows = db.execute("SELECT data FROM catalog_entries WHERE kind='collection' AND id=?", (collection_id,)).fetchall()
        assert len(rows) == 1
        write_json(output / "second-server-collection-entry.json", json.loads(rows[0][0]))
    for release in collection["downloads"]:
        folder = fixture / "private/mods/e2e/.collections" / collection_id / release["version"]
        assert (folder / ".ready").is_file()
        metadata = json.loads((folder / ".release.json").read_text())
        archive = folder / metadata["archive"]
        assert hashlib.sha256(archive.read_bytes()).hexdigest() == release["archive_sha256"]
        with zipfile.ZipFile(archive) as package:
            assert set(package.namelist()) == {"collection.json", "cover.png", "locale/en.properties", "locale/ru.properties"}
            assert json.loads(package.read("collection.json"))["version"] == release["version"]
    write_json(output / "second-server-verification.json", {"status": "passed", "absent_in_first": True,
        "collection_owners": owners, "history": [d["version"] for d in collection["downloads"]], "mod_in_second": True, "consent": True})


def validate_game_output(name, phase, raw, returncode):
    """Checks terminal counters, shutdown and an explicit fixture diagnostic list."""
    assert returncode == 0, f"{name} exited {returncode}"
    markers = re.findall(r"\[TEST_RESULT\] name=([^ ]+) passed=(\d+) failed=(\d+)", raw)
    terminal = "private_real_mods" if phase else "mod_units"
    matches = [(int(p), int(f)) for n,p,f in markers if n == terminal]
    assert len(matches) == 1 and matches[0][0] > 0 and matches[0][1] == 0, f"{name}: invalid result markers"
    children = [(int(p), int(f)) for n,p,f in markers if n.startswith(terminal + ":")]
    if terminal == "mod_units":
        assert children and tuple(map(sum, zip(*children))) == matches[0], f"{name}: child counters differ"
    for error in ("error CS", "ERROR:", "ObjectDB instances leaked", "resources still in use", "RID allocations", "/v1/download/"):
        assert error not in raw, f"{name}: runtime/secret/shutdown failure: {error}"
    # The fixture intentionally has a frontend and no gameplay scene. Plain
    # editor unit tests also have no Object3dDefinition data (the contract
    # suites supply those assets separately). These collectors log empty data
    # as Error; permit exactly these diagnostics in exactly these launches.
    expected = {"CollectSceneDefinitions — no scene definitions found": 1}
    if name.endswith("-world3d_editor_units"):
        expected["CollectEntities<Object3dDefinition>('object3d') — no data found"] = 1
    counts = dict.fromkeys(expected, 0)
    for line in raw.splitlines():
        plain = re.sub(r"\x1b\[[0-9;]*m", "", line)
        message = plain.split("] ", 2)[-1]
        if message in counts:
            counts[message] += 1
        elif "\x1b[31m" in line:
            raise AssertionError(name + ": unexpected Error diagnostic: " + message)
    assert counts == expected, f"{name}: fixture diagnostics differ: {counts}"
    return {"passed": matches[0][0], "failed": matches[0][1], "expected_errors": counts}


def stop_process(process, timeout=15):
    """Reap the actual child before any of its files can be removed."""
    killed = False
    if process.poll() is None:
        try:
            process.terminate()
        except ProcessLookupError:
            pass
    try:
        returncode = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        killed = True
        returncode = process.wait(timeout=timeout)
    return {"pid": process.pid, "returncode": returncode, "killed": killed, "exited": process.poll() is not None}


@contextmanager
def temporary_workspace(output):
    """Retry transient Windows sharing violations after all children are reaped."""
    root = Path(tempfile.mkdtemp(prefix="ct-private-e2e-"))
    try:
        yield str(root)
    finally:
        for attempt in range(10):
            try:
                if root.exists():
                    shutil.rmtree(root)
                write_json(output / "cleanup.json", {"status": "passed", "attempts": attempt + 1, "workspace_removed": not root.exists()})
                break
            except OSError as error:
                transient = isinstance(error, PermissionError) or getattr(error, "winerror", None) in (5, 32, 33, 145)
                if not transient or attempt == 9:
                    write_json(output / "cleanup.json", {"status": "failed", "attempts": attempt + 1,
                               "error": type(error).__name__, "winerror": getattr(error, "winerror", None)})
                    raise
                time.sleep(min(.1 * 2**attempt, 2))


def validate_screenshots(shots):
    """Require all twenty-five GUI views, with no duplicate PNG byte hashes."""
    names = [f"publish-{index}" for index in range(6)]
    names += ["install-before-0", "install-before-1", "install-after"]
    names += [phase + suffix for phase in ("collection_local", "collection_catalog") for suffix in ("-before-0", "-after")]
    names += ["collection-publish-0-choice", "mod-second-repository-choice"]
    names += [f"collection-publish-{i}-{stage}" for i in range(3) for stage in ("form", "after")]
    names += ["mod-second-repository-form", "mod-second-repository-after", "collection_published-before-0", "collection_published-after"]
    seen = {}
    records = []
    for name in names:
        path = shots / (name + ".png")
        assert path.is_file(), "GUI screenshot missing: " + path.name
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        assert digest not in seen, f"identical GUI screenshots: {seen.get(digest)} and {path.name}"
        seen[digest] = path.name
        records.append({"file": path.name, "sha256": digest, "bytes": path.stat().st_size})
    return {"status": "passed", "count": len(records), "pairwise_distinct": True, "files": records}


def run(args):
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if any(output.glob("*.expire*")):
        raise RuntimeError("use an empty output directory for a new isolated run")
    project = args.game_project.resolve()
    help_result = subprocess.run([str(args.issuer), "issue", "-h"], capture_output=True, timeout=10)
    if b"author-id" not in help_result.stdout + help_result.stderr:
        raise RuntimeError("keyissuer is outdated: rebuild ./cmd/keyissuer for this platform and pass --issuer; no project files were touched")
    with temporary_workspace(output) as temporary:
        root = Path(temporary)
        fixture = root / "server"
        fixture.mkdir()
        if args.prepared_game_project:
            game = args.prepared_game_project.resolve()
            assert game != project, "prepared project must be a disposable mirror"
        else:
            game = root / "game"
            shutil.copytree(project, game, ignore=shutil.ignore_patterns(".git", ".godot", "gen", "artifacts", "releases", "site", ".opencode", ".claude", ".dsh"))
        # No public network access during boot/warm-up. Test sources are selected
        # by the driver after the menu is ready.
        hidden = root / "hidden"
        hidden.mkdir()
        hidden_collections = root / "hidden-collections"
        hidden_collections.mkdir()
        for package in (game / "collections").iterdir():
            if package.name != "frontend":
                shutil.move(str(package), hidden_collections / package.name)
        config_path = game / "config/mod_config.json"
        config = json.loads(config_path.read_text(encoding="utf-8"))
        config["catalog_urls"] = []
        config["catalog_token_files"] = {}
        write_json(config_path, config)
        env = os.environ.copy()
        env["DOTNET_SYSTEM_GLOBALIZATION_INVARIANT"] = "1"
        env["DOTNET_ROLL_FORWARD"] = "LatestMajor"
        env["CTHANGOVER_TEST_CACHE"] = str(root / "compilation-cache")
        env["CTHANGOVER_TEST_PROJECT"] = str(game)
        commands = []

        def cli(binary, *arguments):
            result = subprocess.run([str(binary), *arguments], cwd=fixture, env=env, capture_output=True, timeout=30)
            if result.returncode:
                raise RuntimeError(binary.name + " " + arguments[0] + ": " + result.stderr.decode(errors="replace"))

        cli(args.issuer, "init", "--out", "keys", "--audience", "real-mods-e2e")
        cli(args.issuer, "issue", "--issuer", "keys/issuer.json", "--user", "E2E Author", "--author-id", "e2e-author",
            "--sections", "e2e", "--out", "publisher.token")
        cli(args.server, "import", "--record", "publisher.token.record.json")
        token = (fixture / "publisher.token").read_text().strip()
        # Keep exercising administrative document imports beside GUI packages.
        write_json(fixture / "source.json", {"sections": [{"id": "e2e", "collections": [COLLECTION]}], "files": []})
        cli(args.server, "import-catalog", "--file", "source.json")
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
        origin = f"http://127.0.0.1:{port}"
        fixture2 = root / "server2"
        fixture2.mkdir()
        shutil.copytree(fixture / "keys", fixture2 / "keys")
        shutil.copyfile(fixture / "publisher.token", fixture2 / "publisher.token")
        imported = subprocess.run([str(args.server), "import", "--record", str(fixture / "publisher.token.record.json")], cwd=fixture2, env=env, capture_output=True, timeout=30)
        assert imported.returncode == 0, "second server key import failed"
        with socket.socket() as reservation2:
            reservation2.bind(("127.0.0.1", 0))
            port2 = reservation2.getsockname()[1]
        origin2 = f"http://127.0.0.1:{port2}"
        PublicFiles.root = output / "public"
        PublicFiles.root.mkdir(exist_ok=True)
        PublicFiles.requests, PublicFiles.broken, PublicFiles.leaked_bearer = [], set(), False
        public = http.server.ThreadingHTTPServer(("127.0.0.1", 0), PublicFiles)
        thread = threading.Thread(target=public.serve_forever, daemon=True)
        thread.start()
        env.update({"CTHANGOVER_PRIVATE_CATALOG_URL": origin + "/v1/catalog",
                    "CTHANGOVER_PRIVATE_TOKEN_FILE": str(fixture / "publisher.token"),
                    "CTHANGOVER_SECOND_CATALOG_URL": origin2 + "/v1/catalog",
                    "CTHANGOVER_SECOND_TOKEN_FILE": str(fixture2 / "publisher.token"),
                    "CTHANGOVER_PUBLIC_CATALOG_URL": f"http://127.0.0.1:{public.server_port}/catalog.json",
                    "CTHANGOVER_E2E_OUTPUT": str(output)})
        if args.windowed and args.shots:
            env["CTHANGOVER_E2E_SHOTS"] = str(args.shots.resolve())
        server_log = (output / "server.log").open("wb")
        server = subprocess.Popen([str(args.server), "serve", "--listen", f"127.0.0.1:{port}",
                                   "--public-base-url", origin, "--insecure-local-http"],
                                  cwd=fixture, stdout=server_log, stderr=server_log, env=env)
        server2_log = (output / "server2.log").open("wb")
        server2 = subprocess.Popen([str(args.server), "serve", "--listen", f"127.0.0.1:{port2}",
            "--public-base-url", origin2, "--insecure-local-http", "--author-consent-version", "2026-11-13",
            "--author-consent-url", "https://example.test/author-consent"], cwd=fixture2, stdout=server2_log, stderr=server2_log, env=env)
        try:
            for attempt in range(100):
                try:
                    assert request_json(origin + "/v1/catalog")["mods"] == []
                    assert request_json(origin2 + "/v1/catalog")["mods"] == []
                    break
                except OSError:
                    if server.poll() is not None or attempt == 99:
                        raise
                    time.sleep(.05)
            if not args.skip_build:
                result = subprocess.run(["dotnet", "build", "Cthangover.csproj", "--nologo"], cwd=game, env=env, capture_output=True, timeout=180)
                (output / "build.log").write_bytes(result.stdout + result.stderr)
                assert result.returncode == 0, "core build failed; see build.log"
            display = ["--windowed", "--resolution", "1600x1000"] if args.windowed else ["--headless"]

            def launch(name, profile_root, arguments, phase=None):
                child_env = env.copy()
                profile_root.mkdir(parents=True, exist_ok=True)
                child_env.update({"XDG_DATA_HOME": str(profile_root), "APPDATA": str(profile_root),
                                  "LOCALAPPDATA": str(profile_root), "XDG_CONFIG_HOME": str(profile_root / "config"),
                                  "XDG_CACHE_HOME": str(profile_root / "cache"),
                                  "CTHANGOVER_E2E_PROFILE_ROOT": str(profile_root)})
                if phase:
                    child_env["CTHANGOVER_E2E_PHASE"] = phase
                if args.windowed and args.shots:
                    child_env["CTHANGOVER_WORLD3D_SHOTS"] = str(args.shots.resolve() / name)
                command = [str(args.godot), "--path", str(game), *display, "--", "--frontend", *arguments]
                commands.append({"name": name, "command": command, "phase": phase})
                log_path = output / (name + ".log")
                with log_path.open("wb") as log:
                    child = subprocess.Popen(command, cwd=game, env=child_env, stdout=log, stderr=log)
                    deadline = time.monotonic() + 300
                    try:
                        while child.poll() is None:
                            if phase and (output / (phase + ".expire")).exists() and not (output / (phase + ".expired")).exists():
                                stale = request_json(origin + "/v1/catalog", token)["mods"][0]["downloads"][0]["urls"][0]
                                with closing(sqlite3.connect(fixture / "data/keys.db", timeout=10)) as db:
                                    count = db.execute("UPDATE download_grants SET expires_ms=0").rowcount
                                    db.commit()
                                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                                try:
                                    with opener.open(stale, timeout=10):
                                        raise AssertionError("expired private grant still downloads")
                                except urllib.error.HTTPError as response:
                                    assert response.code == 404, "expired private grant must return 404"
                                write_json(output / (phase + "-expired-grants.json"), {"invalidated_grants": count, "expired_status": 404})
                                (output / (phase + ".expired")).write_text("done", encoding="utf-8")
                            if time.monotonic() > deadline:
                                raise TimeoutError(name)
                            time.sleep(.05)
                    finally:
                        if child.poll() is None:
                            stop_process(child)
                raw = log_path.read_text(encoding="utf-8", errors="replace")
                if token in raw:
                    log_path.unlink()
                    raise RuntimeError("bearer in output; log withheld")
                validation = validate_game_output(name, phase, raw, child.returncode)
                write_json(output / (name + "-validation.json"), validation)
                print(name + ": " + str((validation["passed"], validation["failed"])), flush=True)
                return raw

            def contracts(phase, profile_root):
                for id, mod, suites in [("world3d_contracts", "world3d_base__contracts", ["world3d_contracts"]),
                                        ("world3d_editor_contracts", "world3d_editor__contracts", ["world3d_contracts", "world3d_editor_contracts"])]:
                    if id == "world3d_editor_contracts" and args.skip_render_contracts:
                        launch(phase + "-world3d_editor_units", profile_root,
                               ["--with-mods=world3d_editor", "--run-tests", "--mod=world3d_editor"])
                        launch(phase + "-world3d_editor_inspector", profile_root,
                               ["--with-mods=world3d_editor", "--run-tests", "--mod=world3d_editor__contracts",
                                "--itest=world3d_contracts", "--itest=world3d_editor_contracts",
                                "--test-filter=world3d_editor/own_inspector_bone_edit_save_reopen_undo"])
                        continue
                    launch(phase + "-" + id, profile_root, ["--with-mods=world3d_editor", "--run-tests", "--mod=" + mod,
                                                           *["--itest=" + suite for suite in suites]])
                profile = Path((output / (phase + "-profile.txt")).read_text(encoding="utf-8"))
                for mod_id in PRIVATE:
                    assert (profile / "mods" / mod_id / "manifest.json").is_file()
                if phase == "collection_catalog":
                    installed_collection = profile / "collections" / COLLECTION["id"] / "collection.json"
                    persisted = json.loads(installed_collection.read_text(encoding="utf-8"))
                    assert len(persisted["mechanics"]) == len(COLLECTION["mechanics"])
                    for actual, expected in zip(persisted["mechanics"], COLLECTION["mechanics"]):
                        assert all(actual[key] == value for key, value in expected.items())
                        assert not actual.get("optional", False)
                    assert persisted["version"] == COLLECTION["version"]

            publish_profile = root / "profiles/publish"
            launch("publish", publish_profile, ["--itest=private_real_mods"], "publish")
            verify_server(fixture, output, origin, token)
            published_id = "test_published_3d_collection"
            published_collection = dict(COLLECTION, id=published_id, name="Published 3D collection", cover="cover.png",
                includes=[{"ref": "test_unavailable_collection>=0.1.0", "optional": True, "selected": False}])
            collection_dir = game / "collections" / published_id
            write_json(collection_dir / "collection.json", published_collection)
            # Genuine tiny PNG; no renderer/colour settings are changed for captures.
            (collection_dir / "cover.png").write_bytes(fixture_cover())
            for language, text in (("en", "title=Published 3D collection\n"), ("ru", "title=Опубликованная 3D-коллекция\n")):
                path = collection_dir / "locale" / (language + ".properties")
                path.parent.mkdir(exist_ok=True)
                path.write_text(text, encoding="utf-8")
            launch("publish_collection", root / "profiles/publish_collection", ["--itest=private_real_mods"], "publish_collection")
            verify_collection_server(fixture2, output, origin2, origin, token, published_id)
            shutil.rmtree(collection_dir)
            for mod_id in PRIVATE:
                shutil.move(str(game / "mods_private" / mod_id), hidden / mod_id)
            install_profile = root / "profiles/install"
            launch("install", install_profile, ["--itest=private_real_mods"], "install")
            contracts("install", install_profile)
            # Only the GUI's own bootstrap dependency ui_base stays installed.
            # tools_base and its schema_base dependency must come from HTTP.
            for mod_id in ("tools_base", "schema_base", "expressions_base"):
                shutil.move(str(game / "mods" / mod_id), hidden / mod_id)
            for phase in ("collection_local", "collection_catalog", "collection_published"):
                profile_root = root / "profiles" / phase
                if phase == "collection_local":
                    # Only the disposable mirror receives this local package.
                    fixture_dir = game / "collections" / COLLECTION["id"]
                    write_json(fixture_dir / "collection.json", COLLECTION)
                if phase == "collection_published":
                    env["CTHANGOVER_E2E_COLLECTION_ID"] = published_id
                launch(phase, profile_root, ["--itest=private_real_mods"], phase)
                env.pop("CTHANGOVER_E2E_COLLECTION_ID", None)
                contracts(phase, profile_root)
                if phase == "collection_local":
                    shutil.rmtree(game / "collections" / COLLECTION["id"])
            assert not PublicFiles.leaked_bearer, "bearer reached public server"
            assert any(r["range"] and r["if_range"] for r in PublicFiles.requests), "no public Range/If-Range resume"
            write_json(output / "public-requests.json", PublicFiles.requests)
            write_json(output / "commands.json", commands)
            screenshots = validate_screenshots(args.shots.resolve()) if args.windowed and args.shots else {"status": "not_requested"}
            write_json(output / "screenshots-validation.json", screenshots)
            result = {"status": "passed", "scenarios": ["publish", "publish_collection", "install", "collection_local", "collection_catalog", "collection_published"],
                      "public_resume": True, "bearer_isolation": True, "bootstrap_mod": "ui_base", "private_collection_publish": "passed", "second_repository_selection": "passed",
                      "render_contracts": "deferred" if args.skip_render_contracts else "passed", "screenshots": screenshots["status"]}
        finally:
            try:
                write_json(output / "server-shutdown.json", stop_process(server))
            finally:
                server_log.close()
                try:
                    write_json(output / "server2-shutdown.json", stop_process(server2))
                finally:
                    server2_log.close()
                public.shutdown()
                public.server_close()
                thread.join(timeout=3)
            write_json(output / "commands.json", commands)
            write_json(output / "public-requests.json", PublicFiles.requests)
            for mod_id in (*PRIVATE, "tools_base", "schema_base", "expressions_base"):
                if (hidden / mod_id).exists():
                    folder = "mods_private" if mod_id in PRIVATE else "mods"
                    shutil.move(str(hidden / mod_id), game / folder / mod_id)
            for package in hidden_collections.iterdir():
                shutil.move(str(package), game / "collections" / package.name)
            published_fixture = game / "collections/test_published_3d_collection"
            if published_fixture.exists(): shutil.rmtree(published_fixture)
            fixture_collection = game / "collections" / COLLECTION["id"]
            if fixture_collection.exists():
                shutil.rmtree(fixture_collection)
    # A success report is published only after server shutdown and workspace
    # cleanup also succeeded, including delayed Windows handle release.
    write_json(output / "result.json", result)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    suffix = ".exe" if os.name == "nt" else "-linux-amd64"
    parser.add_argument("--godot", type=Path, default=os.environ.get("GODOT_BIN") or shutil.which("godot"))
    parser.add_argument("--server", type=Path, default=PROJECT / "bin" / ("keyserver" + suffix))
    parser.add_argument("--issuer", type=Path, default=PROJECT / ("bin/keyissuer.exe" if os.name == "nt" else "test-results/keyissuer-linux-amd64"))
    parser.add_argument("--game-project", type=Path, default=PROJECT.parent / "godotcthangover")
    parser.add_argument("--prepared-game-project", type=Path, help="disposable already-copied project; never the working tree")
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--windowed", action="store_true")
    parser.add_argument("--shots", type=Path)
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument("--skip-render-contracts", action="store_true", help="headless environments: run editor unit tests; defer pixel/FramePostDraw contracts to --windowed")
    args = parser.parse_args(argv)
    if not args.godot:
        parser.error("--godot or GODOT_BIN is required")
    args.godot, args.server, args.issuer = args.godot.resolve(), args.server.resolve(), args.issuer.resolve()
    run(args)


if __name__ == "__main__":
    main()
