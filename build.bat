@echo off
setlocal EnableExtensions
cd /d "%~dp0"
set "KEYSERVER_GO=%~dp0..\tools\go\windows-amd64\1.26.10\go\bin\go.exe"
if not exist "%KEYSERVER_GO%" set "KEYSERVER_GO=go"
set "GOTOOLCHAIN=local"
set "CGO_ENABLED=0"
if not exist bin mkdir bin
if errorlevel 1 exit /b 1

echo Building Linux amd64 server (ELF)...
set "GOOS=linux"
set "GOARCH=amd64"
"%KEYSERVER_GO%" build -trimpath -buildvcs=false -o bin\keyserver-linux-amd64 ./cmd/keyserver
if errorlevel 1 goto failed

echo Building Windows amd64 offline key issuer...
set "GOOS=windows"
"%KEYSERVER_GO%" build -trimpath -buildvcs=false -o bin\keyissuer.exe ./cmd/keyissuer
if errorlevel 1 goto failed

echo Building Windows amd64 server for local integration checks...
"%KEYSERVER_GO%" build -trimpath -buildvcs=false -o bin\keyserver.exe ./cmd/keyserver
if errorlevel 1 goto failed

echo Build complete: bin\keyserver-linux-amd64, bin\keyserver.exe and bin\keyissuer.exe
exit /b 0

:failed
echo Build failed. Go 1.26.10 or newer is required. No keys were generated.
exit /b 1
