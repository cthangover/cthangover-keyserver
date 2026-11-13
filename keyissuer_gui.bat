@echo off
setlocal EnableExtensions
cd /d "%~dp0"
if exist "bin\keyissuer.exe" goto ready
call build.bat --no-pause
if errorlevel 1 goto failed
:ready
powershell.exe -NoLogo -NoProfile -STA -ExecutionPolicy Bypass -File "%~dp0scripts\keyissuer_gui.ps1" %*
if errorlevel 1 goto failed
exit /b 0
:failed
set "KEYISSUER_GUI_EXIT=%ERRORLEVEL%"
echo Key issuer could not start. See the error above.
if not defined KEYISSUER_NO_PAUSE pause
exit /b %KEYISSUER_GUI_EXIT%
