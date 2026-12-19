@echo off
title VortexX Pro - CLI Control Menu
cd /d "%~dp0"

where node >nul 2>nul
if errorlevel 1 (
    color 0C
    echo.
    echo   [ERROR] Node.js 22.13+ or 24 LTS is not installed!
    echo   Download from: https://nodejs.org
    echo.
    pause
    exit /b 1
)

chcp 65001 >nul
node index.js --menu
if errorlevel 1 (
    echo.
    pause
)
