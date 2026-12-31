@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp03-test-files.ps1" %*
pause
