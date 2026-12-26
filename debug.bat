@echo off
rem Runs Voice Typer with a log window (for troubleshooting). Close the tray version first.
chcp 65001 >nul
title Voice Typer - debug
cd /d "%~dp0"
".venv\Scripts\python.exe" voice_typer.py --console
pause
