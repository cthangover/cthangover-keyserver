# cthangover-keyserver

[Русская версия](README.ru.md)

A self-hosted server for **private mod catalogs** of the cthangover game engine.
You run your own catalog, issue access keys to people you choose, and they see
and download only the sections you opened for them, right from the game's mod
manager. Authors you trust can publish their mods to your catalog from the game.

- Private catalog sections, with exact names or masks (`rpg_*`, `novel_?`, `*`).
- Personal, temporary download links; resumable downloads (`Range`).
- Resumable publishing from the game (`/v1/uploads`), mod ownership per author.
- Offline key issuing: the signing key never touches the server.
- Offline key registry, unique author nicknames, renewal from old tokens, and `rename-author`.
- One Go binary and SQLite; Linux server, Windows tools for the owner.
- No web UI, no accounts, no payments: access is a key you hand over yourself.

## How access works

```
 Owner's computer (offline)             Your server                    Player
 ──────────────────────────             ───────────                    ──────
 keyissuer init
   ├─ issuer.json   (keep offline)
   └─ server.json ────────────────────► keyserver serve --keys server.json

 keyissuer issue --user alice ...
   ├─ alice.token.record.json ────────► keyserver import --record ...
   └─ alice.token ──────────────── personally ──────────────────────► game: Catalogs → Add
                                                                      URL + key
```

1. `keyissuer init` creates a **master pair**. `issuer.json` holds the private
   signing key: keep it on your own computer, offline, with a backup.
   `server.json` goes to the server.
2. For every person, `keyissuer issue` creates two files. The `.token` is the
   person's **access key**. The `.record.json` is its signed registration,
   which you import on the server. A token without a registration does nothing.
3. The player adds your catalog URL and the token in the game
   (Mods & Collections → Catalogs → Add catalog).

> **A token is a password, not a public key.** Whoever holds it gets exactly the
> sections written into it. Give it to one person over a private channel, and
> revoke it (`keyserver revoke`) if it leaks. Rights are changed by issuing a new
> token; administrator tokens always have an expiry date.

## Quick start

Builds use [Go](https://go.dev/dl/) at the version required by `go.mod`
(currently 1.26.10) or newer; the Windows script can select it automatically.
SQLite is built in (pure Go), no C compiler needed.

### Try it locally on Windows

```bat
build.bat       :: builds bin\keyserver-linux-amd64, bin\keyserver.exe, bin\keyissuer.exe
run_local.bat   :: disposable keys and a test mod in local-dev\, server on http://127.0.0.1:18080
```

`build.bat` uses Go from PATH, or the `go.exe` selected by `KEYSERVER_GO`.
If `GOTOOLCHAIN` is unset, it uses `auto` to download the version required by
`go.mod`; Go verifies the download through its checksum database. Explicit
`GOTOOLCHAIN` settings are preserved (`local` requires a sufficiently new Go).
The launcher path, selected version and Go installation are printed before building.
A direct Explorer launch pauses on success or failure. For scripts and CI, use
`build.bat --no-pause` or set `KEYSERVER_NO_PAUSE=1`.

The launcher creates `local-dev/local-author.token`: a stable author identity
with read and publishing access to `local_test`, without administrator privileges.
Restarts preserve this key and identity. An older `local-dev/local.token` is left
unchanged; it may be read-only and cannot grant publishing access.

If you used the old launcher, stop the server (Ctrl+C) and run `run_local.bat`
again. In the game, open Mods & Collections → Catalogs, select
`http://127.0.0.1:18080`, paste the **contents** of `local-dev/local-author.token`
into the key field and save. Do not paste the file path. Then open an installed
mod's card → Publish mod, choose this server and `local_test`, accept author
consent if requested, and publish. You can also install `Private catalog test`.
Keep the existing master keys and server database.

### Run your own catalog

```sh
# 1. On your computer: master pair and a key for a player
keyissuer init --out keys --audience my-catalog
keyissuer issue --issuer keys/issuer.json --user alice --sections rpg_*,novels \
  --expires 2027-12-31T23:59:59Z --out private/alice.token

# 2. On the server: only server.json and the registration
keyserver import --db data/keys.db --keys keys/server.json --record alice.token.record.json

# 3. Mods: folders section/mod/version under the storage root (e.g. via WinSCP)
#    private/mods/rpg_story/my_mod/1.0.0/...

# 4. Serve behind an HTTPS reverse proxy
keyserver serve --db data/keys.db --keys keys/server.json \
  --files-root private/archives --storage-root private/mods \
  --listen 127.0.0.1:8080 --public-base-url https://mods.example.com \
  --trusted-proxies 127.0.0.1/32
```

On Windows, `keyissuer_gui.bat` opens a window for creating the master pair and
issuing and renewing keys, including administrator keys, without the command line. For a
publishing author, check **Allow uploading new mods and updating own mods** in
that window, specify a section such as `local_test`, and leave a new author's ID
blank to generate it. Use a new `.token` filename and import its `.record.json`
on the server. For an existing author, restore the same ID via Renew from old key
or `.user.json` to retain ownership. In the CLI use `--new-author` for a new
author or `--author-id <stable-id>` for renewal; for a catalog administrator use
`--admin` (an expiry is required). `keyissuer purge-expired` (or the window's
"Хранение данных" tab) deletes the files of keys that expired more than 30 days
ago, nicknames included.

The offline `registry.json` beside `issuer.json` (override with `--registry`)
keeps key history and an optional `consents` array per key. Each consent records
`kind` (`pd` or `ads`), `version`, `policy_version`, `given_at`, `source`, and
optional `withdrawn_at`. Times are RFC3339; CLI writes UTC. These facts are stored
only in the registry, outside token claims and registration files. For the official
catalog, the payment aggregator's order record is the source of the consent fact;
the registry holds a manually transferred copy.

Consents are optional and independent of access. To transfer order checkboxes:

```sh
keyissuer issue --issuer keys/issuer.json --user alice --sections novels --out alice.token \
  --order 42 --consent-pd 2026-11-09 --consent-ads 2026-11-09 \
  --consent-policy 2026-11-09 --consent-at 2026-11-10T12:30:00+03:00 --consent-source order
```

Omit `--consent-pd` or `--consent-ads` for an unchecked box; omit all consent flags
to issue without consent. When either is supplied, `--consent-policy` and
`--consent-at` are required. Use the order's consent time, not the issue time;
future times beyond a five-minute clock tolerance are rejected. Versions and source
are 1–32 printable ASCII characters; source defaults to `order`. The Windows form
has two initially unchecked boxes, both version fields and the order time; consent
checkboxes are cleared on renewal and after issue and are never saved in `.user.json`.

Add later consent (for example, from email) or record withdrawal:

```sh
keyissuer consent --registry keys/registry.json --order 42 --kind pd --give \
  --version 2026-11-09 --policy 2026-11-09 --at 2026-11-10T14:00:00Z --source email
keyissuer consent --registry keys/registry.json --order 42 --kind pd --withdraw
```

Choose exactly one of `--hash <SHA-512>` or `--order <order>`; order selects every
key of that order. `--kind pd|ads` and exactly one of `--give` or `--withdraw` are
required. Giving requires version, policy and time; withdrawal accepts `--at`
(default: now) and cannot precede consent. One active consent per kind is allowed;
a duplicate give or a withdrawal without active consent fails for the whole
selection. `lookup` includes the consent history. `purge-expired --registry ...`
reports and deletes only consents withdrawn more than 365 days ago, independently
of `--grace-days`, and removes the previous registry backup after cleanup. Active
consents remain until the operator records withdrawal. Retain the immutable texts
of each consent and policy version alongside registry backups.

A complete Linux deployment with systemd and nginx is in
[docs/deployment.md](docs/deployment.md); examples are in [deploy/](deploy/).

## Security

- Tokens: ML-KEM-1024 + HKDF-SHA-512 + AES-256-GCM for the hidden claims, an
  ML-DSA-87 signature over each registration. Standard implementations only
  (Go `crypto/mlkem`, Cloudflare CIRCL); no custom lattice math.
- A stolen server cannot mint new keys: that needs `issuer.json`.
- HTTPS only, no query parameters, no caching; every key is checked for
  registration, revocation, signature, audience and expiry on every request.
- Refused requests (no or invalid key, unknown links) lead to an IP ban; valid
  keys never do and get their own rate budget instead. IPv6 counts per /64.
- Mod entries published by authors are checked against a field whitelist.

The threat model, the known limits and the review reports are in
[SECURITY.md](SECURITY.md). The protocol has not had an independent
cryptographic audit. Please report vulnerabilities privately, as described there.

## Documentation

The detailed documentation is currently written in Russian.

| Topic | Document |
|---|---|
| Every command, limit and the HTTP contract | [docs/manual.md](docs/manual.md) |
| Server design and the order of checks | [docs/architecture.md](docs/architecture.md) |
| Linux deployment (systemd, nginx, backups, rotation) | [docs/deployment.md](docs/deployment.md) |
| Game client side (mod manager, cache, publishing) | [docs/mod-manager.md](docs/mod-manager.md) |
| Threat model and security reviews | [SECURITY.md](SECURITY.md) |
| Changes | [CHANGELOG.md](CHANGELOG.md) |
| Building, tests, contributing | [CONTRIBUTING.md](CONTRIBUTING.md) |

## Keep your keys out of Git

Master keys, tokens, registrations, databases, archives and logs must never be
committed. `.gitignore` excludes them wherever they are saved (`issuer.json`,
`server.json`, `*.token*`, `*.record.json`, `*.db`, `*.zip`, `*.7z`, …), but it
cannot remove a secret that was already committed: check `git status` before
every commit of a fork.

## License

[MIT](LICENSE)

### Optional author consent

Third-party servers require no consent by default. To require a separate consent
before author publication, set `serve -author-consent-version 2026-11-09
-author-consent-url https://cthangover.ru/consent-author.html`. The URL must use
HTTPS; publish a new immutable version when the consent text or scope changes.
Administrator keys are exempt. Catalog access and downloads remain available
without this consent.

`GET /v1/publishing` adds `author_consent: {version, url, accepted}` for authors
when enabled. An unchecked client checkbox must obtain the author's deliberate
acceptance before `POST /v1/author-consent` with Bearer authentication and JSON
`{"version":"2026-11-09"}`. The version must match the server; successful retries
return `200 {"accepted":true}`. The endpoint shares the publishing key budget and
transport/IP protections. Upload opening and completion return
`403 {"error":"author_consent_required"}` until the current version is accepted.

Schema 6 records author ID, version, author name and UTC RFC3339 acceptance and
withdrawal times, without IP addresses. Active receipts are retained; withdrawn
receipts are removed by hourly cleanup after 365 days. Reacceptance archives the
previous withdrawn receipt for the same retention period. Back up these receipts
with the registry and retain the versioned legal documents.

With the service stopped, run `keyserver withdraw-author-consent --db data/keys.db
--author-id X`. This withdraws all versions without revoking the key. It does not
unpublish mods: this server currently has no unpublish command. The operator must
handle removal separately, including storage indexing and issued download grants;
withdrawal alone is not a complete response to a removal request.

### Collection publishing

The game can publish local and built-in collections from the gallery or scheme
editor using the mod publishing form. Destinations show their name and full URL;
multiple eligible catalogs require a choice unless this entity has a previous
successful destination. Reader keys are excluded. Author consent is verified by
the selected server. Dependency warnings are advisory.

`/v1/uploads` accepts `kind: "collection"` beside `"mod"` (the default).
Collection ZIPs contain only `collection.json`, its cover and `locale/`, limited
to 16 MiB compressed / 64 MiB expanded. Mods remain separate downloads. Typed
metadata and package paths are checked; external author cover URLs are rejected.
Ownership and the 100-ID quota are separate for collections and mods, including
identical IDs; nickname uniqueness remains global. Releases retain version
history and resumable/idempotent upload behavior. SQLite migrates to schema 7.
The catalog returns collection download grants; the client verifies hashes and
installs presentation files with the document. Administrative catalog imports
remain supported. See [the client contract](docs/mod-manager.md) and
[the manual](docs/manual.md#авторские-коллекции).
