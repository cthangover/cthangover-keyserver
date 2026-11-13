# Local fixture only. Production keys and catalogs are never used.
param([int]$Port = 18080, [switch]$PrepareOnly, [string]$DataRoot = 'local-dev')
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
try {
    if ($Port -lt 1 -or $Port -gt 65535) { throw 'Port must be in 1..65535' }
    if (-not (Test-Path 'bin/keyserver.exe') -or -not (Test-Path 'bin/keyissuer.exe')) {
        & cmd.exe /d /c build.bat --no-pause
        if ($LASTEXITCODE -ne 0) { throw "Build failed: $LASTEXITCODE" }
    }
    $server = (Resolve-Path 'bin/keyserver.exe').Path
    $issuer = (Resolve-Path 'bin/keyissuer.exe').Path
    New-Item -ItemType Directory -Force (Join-Path $DataRoot 'private/archives') | Out-Null
    $root = (Resolve-Path $DataRoot).Path
    Push-Location $root
    try {
        if (-not (Test-Path 'keys')) {
            & $issuer init --out keys --audience cthangover-local-dev
            if ($LASTEXITCODE -ne 0) { throw "Test key initialization failed: $LASTEXITCODE" }
        }
        if (-not (Test-Path 'local-author.token')) {
            & $issuer issue --issuer keys/issuer.json --registry keys/registry.json --user local-tester --sections local_test --new-author --out local-author.token
            if ($LASTEXITCODE -ne 0) { throw "Test token issue failed: $LASTEXITCODE" }
        }
        & $server import --record local-author.token.record.json
        if ($LASTEXITCODE -ne 0) { throw "Registration import failed: $LASTEXITCODE" }
        # The separate author key repairs older local-dev folders without replacing their reader keys.
        # Prefer real filesystem mods in the section allowed by the local author.
        $storage = Join-Path $root 'private/mods'
        New-Item -ItemType Directory -Force $storage | Out-Null
        $diskMods = @(Get-ChildItem -Path (Join-Path $storage 'local_test/*/*/manifest.json') -File -ErrorAction SilentlyContinue)
        if ($diskMods.Count -gt 0) {
            # Replace the old imported demo; indexed filesystem entries are preserved.
            $source = @{ sections = @(); files = @() }
            Write-Host "Filesystem catalog: $storage ($($diskMods.Count) local_test releases)"
        } else {
            Add-Type -AssemblyName System.IO.Compression
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            $archive = Join-Path $root 'private/archives/private-test-v3.zip'
            # A new fixture path avoids reusing legacy metadata or changing an imported archive.
            if (-not (Test-Path $archive)) {
                $zip = [IO.Compression.ZipFile]::Open($archive, [IO.Compression.ZipArchiveMode]::Create)
                try {
                    $entry = $zip.CreateEntry('manifest.json')
                    $writer = New-Object IO.StreamWriter($entry.Open(), (New-Object Text.UTF8Encoding($false)))
                    try { $writer.Write('{"id":"private_test_pack","name":"Private catalog test","version":"1.0.0","categories":["other"],"description":"Local private catalog integration fixture"}') }
                    finally { $writer.Dispose() }
                    $entry = $zip.CreateEntry('data/check.txt')
                    $writer = New-Object IO.StreamWriter($entry.Open(), (New-Object Text.UTF8Encoding($false)))
                    try { $writer.Write('Private catalog download works.') }
                    finally { $writer.Dispose() }
                } finally { $zip.Dispose() }
            }
            $hash = (Get-FileHash -Algorithm SHA256 $archive).Hash.ToLowerInvariant()
            $source = @{
                sections = @(@{ id = 'local_test'; mods = @(@{
                    id = 'private_test_pack'; name = 'Private catalog test'; version = '1.0.0'
                    categories = @('other'); description = 'Local private catalog integration fixture'
                    downloads = @(@{ version = '1.0.0'; file_ids = @('private-test-v3') })
                }); collections = @() })
                files = @(@{ id = 'private-test-v3'; path = 'private-test-v3.zip'; name = 'private-test-v3.zip'; sha256 = $hash })
            }
        }
        $utf8 = New-Object Text.UTF8Encoding($false)
        [IO.File]::WriteAllText((Join-Path $root 'catalog-source.json'), ($source | ConvertTo-Json -Depth 12), $utf8)
        & $server import-catalog --file catalog-source.json
        if ($LASTEXITCODE -ne 0) { throw "Catalog import failed: $LASTEXITCODE" }
        $url = "http://127.0.0.1:$Port/v1/catalog"
        $tokenFiles = @{}
        $tokenFiles[$url] = Join-Path $root 'local-author.token'
        $config = @{ catalog_urls = @($url); catalog_token_files = $tokenFiles }
        [IO.File]::WriteAllText((Join-Path $root 'game-config.example.json'), ($config | ConvertTo-Json -Depth 5), $utf8)
        Write-Host "Catalog URL: $url"
        Write-Host "Author key file (not printed): $(Join-Path $root 'local-author.token')"
        Write-Host 'This key can read and publish in local_test; it is not an administrator key.'
        Write-Host 'In the game: Mods & Collections -> Catalogs -> select this server -> paste the author key -> Save.'
        Write-Host 'Then open an installed mod -> Publish mod -> local_test -> Publish.'
        if (Test-Path 'local.token') {
            Write-Host 'An older local.token was kept unchanged. Replace its value in the game with local-author.token to enable publishing.'
        }
        Write-Host "Game config example: $(Join-Path $root 'game-config.example.json')"
        if (-not $PrepareOnly) {
            Write-Host 'Local HTTP server; stop with Ctrl+C. Output is also saved to local-dev/server.log.'
            & cmd.exe /d /s /c "`"$server`" serve --storage-root private/mods --files-root private/archives --listen 127.0.0.1:$Port --public-base-url http://127.0.0.1:$Port --insecure-local-http 2>&1" | ForEach-Object {
                $line = $_.ToString()
                [IO.File]::AppendAllText((Join-Path $root 'server.log'), $line + [Environment]::NewLine, $utf8)
                Write-Host $line
            }
            if ($LASTEXITCODE -ne 0) { throw "Server exited with code $LASTEXITCODE; see local-dev/server.log" }
        }
    } finally { Pop-Location }
} catch {
    Write-Host $_.Exception.Message -ForegroundColor Red
    exit 1
}
