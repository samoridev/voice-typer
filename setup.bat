@echo off
rem One-time setup: creates the Python environment and installs the libraries.
chcp 65001 >nul
title Voice Typer - setup
cd /d "%~dp0"

set "PY="
where py >nul 2>nul && set "PY=py -3"
if not defined PY where python >nul 2>nul && set "PY=python"
if not defined PY goto :nopython

if not exist ".venv\Scripts\python.exe" (
    echo Creating the Python environment...
    %PY% -m venv .venv || goto :nopython
)
echo Installing libraries...
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -q -r requirements.txt || goto :failed
if not exist config.ini copy config.example.ini config.ini >nul
".venv\Scripts\python.exe" voice_typer.py --selftest
echo Creating "Voice Typer" shortcuts on the desktop and in the Start menu...
".venv\Scripts\python.exe" voice_typer.py --shortcuts

echo.
echo Done. Put your Groq API key after "api_key =" in config.ini, save it, then open "Voice Typer" from the desktop or the Start menu
notepad config.ini
goto :eof

:nopython
echo Python 3.10 or newer is not installed.
echo Get it from https://www.python.org/downloads/ and tick "Add python.exe to PATH", then run setup.bat again.
pause
goto :eof

:failed
echo Installing the libraries failed - check the internet connection and run setup.bat again.
pause
