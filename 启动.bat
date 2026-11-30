@echo off
rem Start alert triage platform (port 8090) and open browser
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\server.ps1" -Port 8090
start "" http://127.0.0.1:8090/
pause
