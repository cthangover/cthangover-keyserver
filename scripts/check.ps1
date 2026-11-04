# watch-description: Проверить формат Go, целостность зависимостей, все unit-тесты и go vet без рабочих ключей. Ожидается успешная проверка исходников; файлы проекта не форматируются автоматически.
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot -Parent)
$workspaceGoBin = Join-Path (Split-Path (Get-Location).Path -Parent) 'tools/go/windows-amd64/1.26.10/go/bin'
if (Test-Path (Join-Path $workspaceGoBin 'go.exe')) {
    $env:PATH = $workspaceGoBin + ';' + $env:PATH
}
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
