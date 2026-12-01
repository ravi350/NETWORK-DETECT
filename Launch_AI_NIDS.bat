@echo off
cd /d "%~dp0"
echo Starting NewtWOHRK DIHTEKSHN...
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" run_nids.py
) else (
    echo Virtual environment not found. Please run NewtWOHRK-DIHTEKSHN.exe in dist\ or install requirements.
    pause
)
