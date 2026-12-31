@echo off
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp02-get-samples.ps1" %*
pause
