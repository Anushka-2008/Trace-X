@echo off
title TRACE-X Prototype
cd /d "%~dp0"
py -m venv .venv
call .venv\Scripts\activate
python -m pip install --upgrade pip
pip install -r requirements.txt
echo.
echo TRACE-X starting at http://127.0.0.1:8000
python -m uvicorn app:app --host 127.0.0.1 --port 8000
pause
