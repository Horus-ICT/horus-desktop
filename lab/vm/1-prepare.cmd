@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp01-prepare.ps1" %*
pause
