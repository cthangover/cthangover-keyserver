@echo off
setlocal EnableExtensions
cd /d "%~dp0"
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\run_local.ps1" %*
set "KEYSERVER_EXIT=%ERRORLEVEL%"
echo.
echo Local server stopped. Exit code: %KEYSERVER_EXIT%
echo See local-dev\server.log for server output.
if not defined KEYSERVER_NO_PAUSE pause
exit /b %KEYSERVER_EXIT%
