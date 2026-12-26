@echo off
rem Starts Voice Typer in the background (microphone icon next to the clock).
cd /d "%~dp0"
start "" ".venv\Scripts\pythonw.exe" voice_typer.py
