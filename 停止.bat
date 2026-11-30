@echo off
rem Stop alert triage platform (kill process on 8090)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\server.ps1" -Stop -Port 8090
pause
