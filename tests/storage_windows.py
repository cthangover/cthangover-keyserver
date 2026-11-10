"""Real server indexes WinSCP-style folders without import-catalog.

Run on a Windows host after build.bat. All keys, database and files are disposable.
"""
import datetime
import hashlib
import io
import json
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import zipfile

PROJECT = Path(__file__).resolve().parents[1]


def content_hash(files):
    names = [name for name in files if not any(part.startswith('.') for part in name.split('/'))]
    names.sort(key=lambda name: name.upper().encode('utf-16-be'))
    return hashlib.sha256(b''.join(hashlib.sha256(name.encode() + files[name]).digest() for name in names)).hexdigest()


def main():
    out = PROJECT / 'test-results'
    out.mkdir(exist_ok=True)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with tempfile.TemporaryDirectory(prefix='storage-', dir=out) as temporary:
        fixture = Path(temporary)
        storage = fixture / 'mods'
        archives = fixture / 'archives'
        issuer = str(PROJECT / 'bin/keyissuer.exe')
        executable = str(PROJECT / 'bin/keyserver.exe')
        subprocess.run([issuer, 'init', '--out', str(fixture / 'keys'), '--audience', 'storage-test'], check=True, timeout=15)
        for name, arguments in [('admin', ['--admin', '--expires', (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%SZ')]), ('reader', ['--sections', 'rpg_*']),
                                ('other', ['--sections', '*', '--author-id', 'other'])]:
            target = fixture / (name + '.token')
            subprocess.run([issuer, 'issue', '--issuer', str(fixture / 'keys/issuer.json'), '--user', name,
                            '--out', str(target), *arguments], check=True, timeout=15)
            subprocess.run([executable, 'import', '--db', str(fixture / 'keys.db'), '--keys', str(fixture / 'keys/server.json'),
                            '--record', str(target) + '.record.json'], check=True, timeout=15)
        tokens = {name: (fixture / (name + '.token')).read_text().strip() for name in ('admin', 'reader', 'other')}
        def put_version(version, text, folder=None):
            directory = folder or storage / 'rpg_story/my_mod' / version
            directory.mkdir(parents=True, exist_ok=True)
            (directory / 'manifest.json').write_text(json.dumps({'id': 'my_mod', 'version': version, 'name': 'Disk mod',
                                                               'author': 'Original Author'}), encoding='utf-8')
            (directory / 'данные.txt').write_text(text, encoding='utf-8')
            (directory / '.git').mkdir(exist_ok=True)
            (directory / '.git/private').write_text('not mod content')
            return directory
        put_version('1.0.0', 'first')
        put_version('2.0.0', 'second')
        (storage / 'rpg_story/my_mod/.owner.json').write_text('{"author_id":"original-author"}')
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            port = reservation.getsockname()[1]
        origin = f'http://127.0.0.1:{port}'
        def start(log):
            return subprocess.Popen([executable, 'serve', '--db', str(fixture / 'keys.db'), '--keys', str(fixture / 'keys/server.json'),
                '--storage-root', str(storage), '--storage-scan-interval', '1s', '--files-root', str(archives),
                '--listen', f'127.0.0.1:{port}', '--public-base-url', origin, '--insecure-local-http'],
                cwd=fixture, stdout=log, stderr=log)
        def request(path, user='reader', data=None, content_type=None, method=None, headers=None):
            headers = {'Authorization': 'Bearer ' + tokens[user], **(headers or {})}
            if content_type:
                headers['Content-Type'] = content_type
            return opener.open(urllib.request.Request(origin + path, data=data, headers=headers, method=method), timeout=5)
        def publish(user, section, metadata, payload):
            """Resumable protocol: open, two PATCH chunks, complete."""
            opening = json.dumps({'section': section, 'file_name': 'mod.zip', 'size': len(payload), 'entry': metadata}).encode()
            with request('/v1/uploads', user, opening, 'application/json') as response:
                session = json.load(response)
            path = '/v1/uploads/' + session['upload_id']
            middle = len(payload) // 2
            for start, end in [(0, middle), (middle, len(payload))]:
                with request(path, user, payload[start:end], 'application/octet-stream', 'PATCH', {'Upload-Offset': str(start)}) as response:
                    assert json.load(response)['offset'] == end
            return request(path + '/complete', user, b'', None, 'POST')
        def catalog():
            with request('/v1/catalog') as response:
                return json.load(response)
        def wait_catalog(version, count):
            deadline = time.monotonic() + 12
            while time.monotonic() < deadline:
                try:
                    result = catalog()
                    if len(result['mods']) == 1 and result['mods'][0]['version'] == version and len(result['mods'][0]['downloads']) == count:
                        return result['mods'][0]
                except OSError:
                    pass
                time.sleep(0.15)
            raise AssertionError(f'catalog did not converge to {version}/{count}: {catalog()}')
        with (out / 'storage-server.log').open('wb') as log:
            server = start(log)
            try:
                entry = wait_catalog('2.0.0', 2)
                assert entry['author_id'] == 'original-author'
                link = entry['downloads'][0]['urls'][0]
                with opener.open(link, timeout=5) as response:
                    old_bytes = response.read()
                with zipfile.ZipFile(io.BytesIO(old_bytes)) as package:
                    files = {name: package.read(name) for name in package.namelist()}
                assert '.git/private' not in files and files['данные.txt'].decode() == 'second'
                assert content_hash(files) == entry['downloads'][0]['install_sha256'], 'engine content hash mismatch'
                staging = put_version('3.0.0', 'third', storage / 'rpg_story/my_mod/.uploading')
                staging.rename(storage / 'rpg_story/my_mod/3.0.0')
                wait_catalog('3.0.0', 3)
                shutil.rmtree(storage / 'rpg_story/my_mod/2.0.0')
                wait_catalog('3.0.0', 2)
                with opener.open(link, timeout=5) as response:
                    assert response.read() == old_bytes, 'deleted source changed an existing download grant'
                files = {'manifest.json': b'{"id":"my_mod","version":"4.0.0","author":"forged"}', 'данные.txt': 'network upload'.encode()}
                buffer = io.BytesIO()
                with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as package:
                    for name, data in files.items():
                        package.writestr(name, data)
                payload = buffer.getvalue()
                metadata = {'id': 'my_mod', 'version': '4.0.0', 'author': 'forged', 'downloads': [{
                    'version': '4.0.0', 'archive_sha256': hashlib.sha256(payload).hexdigest(), 'install_sha256': content_hash(files)}]}
                with publish('admin', 'rpg_story', metadata, payload) as response:
                    assert response.status == 201 and json.load(response)['storage_saved'] is True
                version_dir = storage / 'rpg_story/my_mod/4.0.0'
                sidecar = json.loads((version_dir / '.release.json').read_text())
                assert (version_dir / sidecar['archive']).read_bytes() == payload
                assert sidecar['author_id'] == 'original-author' and sidecar['author'] == 'Original Author'
                wait_catalog('4.0.0', 3)
                with request('/v1/sections', 'admin', b'{"id":"rpg_empty"}', 'application/json') as response:
                    assert response.status == 201
                assert (storage / 'rpg_empty').is_dir()
                try:
                    publish('other', 'rpg_story', metadata, payload)
                    raise AssertionError('wildcard non-owner overwrote mod')
                except urllib.error.HTTPError as error:
                    assert error.code == 409
                assert (version_dir / sidecar['archive']).read_bytes() == payload
                server.terminate()
                server.wait(timeout=10)
                server = start(log)
                wait_catalog('4.0.0', 3)
                with opener.open(link, timeout=5) as response:
                    assert response.read() == old_bytes, 'restart lost old download grant'
                opaque_dir = storage / 'rpg_opaque/test_sevenzip/1.2.3'
                opaque_dir.mkdir(parents=True)
                fixtures = PROJECT.parent / 'godotcthangover/tests/fixtures/sevenzip'
                opaque_grants = []
                for archive_file, title in [('encrypted_headers.7z', 'Encrypted 7z'), ('encrypted_aes.zip', 'Encrypted ZIP')]:
                    raw_archive = (fixtures / archive_file).read_bytes()
                    (opaque_dir / archive_file).write_bytes(raw_archive)
                    (opaque_dir / '.release.json').write_text(json.dumps({'archive': archive_file, 'name': title}))
                    deadline = time.monotonic() + 10
                    while time.monotonic() < deadline:
                        result = catalog()
                        opaque = next((mod for mod in result['mods'] if mod['id'] == 'test_sevenzip' and mod['name'] == title), None)
                        if opaque:
                            break
                        time.sleep(0.15)
                    else:
                        raise AssertionError('opaque archive not automatically indexed')
                    assert opaque['version'] == '1.2.3' and not opaque['downloads'][0].get('install_sha256')
                    grant = opaque['downloads'][0]['urls'][0]
                    with opener.open(grant, timeout=5) as response:
                        assert response.read() == raw_archive
                    opaque_grants.append((grant, raw_archive))
                for grant, expected_bytes in opaque_grants:
                    with opener.open(grant, timeout=5) as response:
                        assert response.read() == expected_bytes, 'opaque archive replacement changed an old grant'

            finally:
                server.terminate()
                server.wait(timeout=10)
    report = {'status': 'passed', 'checks': ['automatic folder catalog without JSON import', 'multiple versions',
        'numeric version ordering', 'Unicode engine content hash', 'hidden files excluded', 'staged WinSCP upload',
        'removed version withdrawn', 'immutable old grant', 'HTTP upload mirrors hierarchy', 'preserved author',
        'empty section on disk', 'wildcard cannot overwrite owner', 'restart and grant persistence', 'encrypted header 7z without password', 'encrypted ZIP without password', 'opaque archive replacement keeps old grants']}
    (out / 'storage.json').write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    print(f"STORAGE_PASS: {len(report['checks'])} checks; test keys removed.")


if __name__ == '__main__':
    main()
