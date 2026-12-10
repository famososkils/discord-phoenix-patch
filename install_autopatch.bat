@echo off
title Discord Phoenix Auto-Patch Installer
cd /d "%~dp0"

set "PYW="
where pyw >nul 2>nul
if %errorlevel%==0 set "PYW=pyw"
if not defined PYW (
    where pythonw >nul 2>nul
    if %errorlevel%==0 set "PYW=pythonw"
)
if not defined PYW (
    echo.
    echo Python was not found. Install Python 3.8 or newer first:
    echo https://www.python.org/downloads/
    echo Make sure to check "Add python.exe to PATH" during the install.
    echo.
    pause
    exit /b 1
)

echo Found: %PYW%
echo.
echo Installing scheduled task "DiscordPhoenixPatchWatcher" (runs at logon)...
schtasks /create /tn "DiscordPhoenixPatchWatcher" /sc onlogon /tr "\"%PYW%\" \"%~dp0watcher.py\"" /f >nul 2>nul
if %errorlevel% neq 0 (
    echo Scheduled task creation was denied - falling back to a Startup folder shortcut...
    %PYW% "%~dp0watcher.py" --install-startup
    if %errorlevel% neq 0 (
        echo.
        echo Startup shortcut installation also failed.
        pause
        exit /b 1
    )
    echo Starting the watcher now...
    start "" "%PYW%" "%~dp0watcher.py"
) else (
    echo Starting the watcher now...
    schtasks /run /tn "DiscordPhoenixPatchWatcher"
)
echo.
echo Done. The watcher now re-applies the patch whenever Discord updates.
echo Log file: %%LOCALAPPDATA%%\DiscordPhoenixPatch\watcher.log
echo.
echo To remove the scheduled task:  schtasks /delete /tn "DiscordPhoenixPatchWatcher" /f
echo To remove the Startup shortcut: delete DiscordPhoenixPatchWatcher.lnk in shell:startup
echo.
pause
