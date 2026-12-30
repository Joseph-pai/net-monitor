@echo off
chcp 65001 >nul
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0stop-monitor.ps1"
if errorlevel 1 pause
timeout /t 2 >nul
