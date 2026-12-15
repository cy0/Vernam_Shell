@echo off
title VERNAM SHELL :: CONNECTIVITEE
echo ============================================================
echo   VERNAM SHELL :: CONNECTIVITEE BACKEND
echo   Starting server on http://127.0.0.1:8000 ...
echo ============================================================
py -m uvicorn app:app --host 127.0.0.1 --port 8000
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo Server exited with error. Press any key to close.
    pause >nul
)
