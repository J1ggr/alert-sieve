@echo off
cd /d %~dp0
if "%HOST%"=="" set HOST=127.0.0.1
if "%PORT%"=="" set PORT=8090
python -m uvicorn app.main:app --host %HOST% --port %PORT%
