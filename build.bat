@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "KEYSERVER_BUILD_PAUSE="
rem Script callers can always suppress the Explorer pause explicitly.
if /i "%~1"=="--no-pause" goto configure
if defined KEYSERVER_NO_PAUSE goto configure
rem Explorer starts cmd /c with explorer.exe as its parent. An existing
rem command prompt, PowerShell, watcher, Python or CI caller must not pause.
powershell.exe -NoLogo -NoProfile -NonInteractive -Command "try { $self = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $PID); $shell = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $self.ParentProcessId); $parent = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $shell.ParentProcessId); if ($parent.Name -ieq 'explorer.exe' -and $shell.CommandLine -match '(?i)\s/c\s') { exit 0 } } catch {}; exit 1" >nul 2>&1
if not errorlevel 1 set "KEYSERVER_BUILD_PAUSE=1"

:configure
set "KEYSERVER_REQUIRED_GO=the version in go.mod"
cd /d "%~dp0"
if errorlevel 1 goto failed
for /f "tokens=1,2" %%A in (go.mod) do if "%%A"=="go" set "KEYSERVER_REQUIRED_GO=%%B"
rem Respect both launcher and toolchain choices supplied by the caller.
if not defined KEYSERVER_GO set "KEYSERVER_GO=go"
if not defined GOTOOLCHAIN set "GOTOOLCHAIN=auto"
echo Go launcher: "%KEYSERVER_GO%"
where "%KEYSERVER_GO%" 2>nul
echo GOTOOLCHAIN=%GOTOOLCHAIN%
echo Selected Go version:
"%KEYSERVER_GO%" version
if errorlevel 1 goto failed
echo Selected Go installation:
"%KEYSERVER_GO%" env GOROOT
if errorlevel 1 goto failed
set "CGO_ENABLED=0"
if not exist bin mkdir bin
if errorlevel 1 goto failed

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
set "KEYSERVER_BUILD_EXIT=0"
goto finish

:failed
echo Build failed. This project requires Go ^>= %KEYSERVER_REQUIRED_GO% ^(see go.mod^).
echo Update Go in PATH, or choose another go.exe before running build.bat:
echo   set "KEYSERVER_GO=C:\path\to\go\bin\go.exe"
echo GOTOOLCHAIN=local disables automatic toolchain downloads.
echo To allow downloads, clear GOTOOLCHAIN or set "GOTOOLCHAIN=auto".
echo No keys were generated.
set "KEYSERVER_BUILD_EXIT=1"

:finish
if defined KEYSERVER_BUILD_PAUSE pause
exit /b %KEYSERVER_BUILD_EXIT%
