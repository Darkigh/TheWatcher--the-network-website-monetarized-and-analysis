@echo off
setlocal
cd /d "%~dp0"
title TheWatcher
echo ==============================================
echo   TheWatcher - setup and start
echo ==============================================

rem --- find Python ---
set PY=python
where python >nul 2>nul
if errorlevel 1 (
    where py >nul 2>nul
    if errorlevel 1 (
        echo.
        echo Python is not installed.
        echo Install Python 3.10 or newer from https://www.python.org/downloads/
        echo and tick "Add python.exe to PATH", then run this file again.
        echo.
        pause
        exit /b 1
    )
    set PY=py -3
)

rem --- virtual environment ---
if not exist venv\Scripts\python.exe (
    echo Creating virtual environment...
    %PY% -m venv venv
    if errorlevel 1 goto fail
)

rem --- keys file ---
if exist .env goto envok
if exist .env.txt (
    echo.
    echo WARNING: found ".env.txt". Rename it to ".env" so your keys are used.
    echo Tip: in File Explorer, View, Show, tick "File name extensions".
    goto envok
)
if exist .env.example copy .env.example .env >nul
echo.
echo Created a .env file next to start.bat. Open it and add your keys, then restart.
:envok

rem --- libraries ---
echo Installing libraries (first run takes a minute)...
venv\Scripts\python.exe -m pip install --upgrade pip -q
venv\Scripts\python.exe -m pip install -r requirements.txt -q
if errorlevel 1 goto fail

rem --- demo data on first run ---
if not exist thewatcher.db (
    echo.
    choice /c YN /m "First run. Load demo data so you can see the website filled"
    if not errorlevel 2 (
        venv\Scripts\python.exe seed.py
    )
)

rem --- admin check (needed only for the Scan network button) ---
net session >nul 2>nul
if errorlevel 1 (
    echo.
    echo Note: not running as administrator. The website works, but the
    echo Scan network button needs it. Right-click start.bat and choose
    echo "Run as administrator" when you want to scan a real network.
)

rem --- is an older copy still running? ---
netstat -ano | findstr /R /C:":8000 .*LISTENING" >nul
if errorlevel 1 goto portfree
echo.
echo Port 8000 is already in use. An older TheWatcher window is probably
echo still running, and that is why the website may show an old version.
choice /c YN /m "Stop the old one and continue"
if errorlevel 2 goto end
for /f "tokens=5" %%p in ('netstat -ano ^| findstr /R /C:":8000 .*LISTENING"') do taskkill /f /pid %%p >nul 2>nul
timeout /t 2 >nul
:portfree

echo.
echo Starting TheWatcher at http://localhost:8000
echo Keep this window open. Press Ctrl+C to stop.
echo.
start "" cmd /c "timeout /t 3 >nul & start http://localhost:8000"
venv\Scripts\python.exe -m uvicorn main:app --port 8000
:end
pause
exit /b 0

:fail
echo.
echo Something went wrong during setup. Read the message above.
pause
exit /b 1
