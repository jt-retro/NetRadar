@echo off
title NetRadar — Live PC Network Globe
cd /d "%~dp0"

echo Starting NetRadar on port 8766...
start "" /B python "%~dp0server.py"

timeout /t 2 /nobreak >nul

if exist "%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe" (
    start "" "%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe" --app=http://127.0.0.1:8766 --window-size=1360,860
) else if exist "%ProgramFiles%\Google\Chrome\Application\chrome.exe" (
    start "" "%ProgramFiles%\Google\Chrome\Application\chrome.exe" --app=http://127.0.0.1:8766 --window-size=1360,860
) else (
    start "" http://127.0.0.1:8766
)

echo.
echo NetRadar is running! Close this window to stop it.
pause >nul
