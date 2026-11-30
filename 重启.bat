@echo off
rem Restart alert triage platform (kill old process on 8090, start fresh, reopen browser)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\server.ps1" -Restart -Port 8090
start "" http://127.0.0.1:8090/
pause
