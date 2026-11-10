# Fast source checks: gofmt (without rewriting files), module integrity, unit
# tests and go vet. No production keys or running server are needed. Go from
# go.mod must be on PATH.
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
$env:GOTOOLCHAIN = 'local'
$unformatted = & gofmt.exe -l cmd internal
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
if ($unformatted) {
    Write-Output 'Run gofmt on:'
    Write-Output $unformatted
    exit 1
}
& go.exe mod verify
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& go.exe test -count=1 ./...
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
& go.exe vet ./...
exit $LASTEXITCODE
