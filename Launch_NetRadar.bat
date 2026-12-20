@echo off
setlocal
title NetRadar - Live PC Network Globe
cd /d "%~dp0"

rem ---- Find Python ----
set "PY="
where python >nul 2>&1 && python -c "import sys" >nul 2>&1 && set "PY=python"
if not defined PY (
    where py >nul 2>&1 && py -3 -c "import sys" >nul 2>&1 && set "PY=py -3"
)

if not defined PY (
    echo Python is not installed. NetRadar needs Python 3.10 or newer.
    echo.
    choice /C YN /M "Install Python now"
    if errorlevel 2 goto :abort
    where winget >nul 2>&1
    if errorlevel 1 (
        echo Opening the Python download page. Check "Add python.exe to PATH" during setup,
        echo then run this file again.
        start "" https://www.python.org/downloads/
        goto :end
    )
    winget install -e --id Python.Python.3.12 --accept-package-agreements --accept-source-agreements
    echo.
    echo Python installed. Close this window and run Launch_NetRadar.bat again.
    goto :end
)

rem ---- Check required packages ----
%PY% -c "import fastapi, uvicorn, websockets, psutil, requests" >nul 2>&1
if errorlevel 1 (
    echo NetRadar needs a few Python packages: fastapi, uvicorn, websockets, psutil, requests
    echo.
    choice /C YN /M "Download and install them now"
    if errorlevel 2 goto :abort
    %PY% -m pip install --upgrade --user -r "%~dp0requirements.txt"
    if errorlevel 1 (
        echo.
        echo Package install failed. Check your internet connection and try again.
        goto :end
    )
    echo.
)

rem ---- Launch ----
echo Starting NetRadar on port 8766...
start "" /B %PY% "%~dp0server.py"

timeout /t 2 /nobreak >nul

if exist "%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe" (
    start "" "%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe" --app=http://127.0.0.1:8766 --window-size=1360,860
) else if exist "%ProgramFiles%\Google\Chrome\Application\chrome.exe" (
    start "" "%ProgramFiles%\Google\Chrome\Application\chrome.exe" --app=http://127.0.0.1:8766 --window-size=1360,860
) else (
    start "" http://127.0.0.1:8766
)

echo.
echo NetRadar is running. Close this window to stop it.
pause >nul
goto :eof

:abort
echo Cancelled.
:end
echo.
pause
