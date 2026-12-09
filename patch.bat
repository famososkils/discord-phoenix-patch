@echo off
title Discord Phoenix Patch
cd /d "%~dp0"

set "PY="
where py >nul 2>nul
if %errorlevel%==0 set "PY=py"
if not defined PY (
    where python >nul 2>nul
    if %errorlevel%==0 set "PY=python"
)

if not defined PY (
    echo.
    echo Python was not found.
    echo Install Python 3.8 or newer from https://www.python.org/downloads/
    echo Make sure to check "Add python.exe to PATH" during the install,
    echo then run this file again.
    echo.
    pause
    exit /b 1
)

echo Found Python: %PY%
echo Running the patch. Discord Canary will be closed if it is open...
echo.
%PY% patch.py %*
set "EXITCODE=%ERRORLEVEL%"
echo.
if "%EXITCODE%"=="2" (
    echo Discord Canary is not installed yet ^(or Phoenix has not downloaded yet^).
    echo Follow the steps above, then run this patch again.
    echo.
)
pause
exit /b %EXITCODE%
