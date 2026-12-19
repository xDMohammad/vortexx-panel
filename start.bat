@echo off
title VortexX Pro - High-Speed Control Panel
cd /d "%~dp0"

where node >nul 2>nul
if errorlevel 1 (
    echo.
    echo   [INFO] Node.js is not installed on this Windows VPS yet.
    where winget >nul 2>nul
    if not errorlevel 1 (
        echo   [AUTO] Installing Node.js LTS via winget...
        winget install -e --id OpenJS.NodeJS.LTS --accept-source-agreements --accept-package-agreements
        set "PATH=%ProgramFiles%\nodejs;%PATH%"
    )
)

where node >nul 2>nul
if errorlevel 1 (
    color 0C
    echo.
    echo   [ERROR] Node.js 22.13+ or 24 LTS is required!
    echo   Please install Node.js LTS from: https://nodejs.org
    echo   Then close and double-click start.bat again.
    echo.
    pause
    exit /b 1
)

if not exist "data" mkdir "data"
chcp 65001 >nul

node index.js %*
if errorlevel 1 (
    echo.
    echo   [EXIT] VortexX Pro stopped with an error. Press any key to close...
    pause >nul
)
