@echo off
setlocal EnableExtensions
title VortexX Pro - Publish to GitHub & GitHub Pages
cd /d "%~dp0"

where git >nul 2>nul
if errorlevel 1 (
    if exist "%ProgramFiles%\Git\cmd\git.exe" set "PATH=%ProgramFiles%\Git\cmd;%PATH%"
    if exist "%LocalAppData%\Programs\Git\cmd\git.exe" set "PATH=%LocalAppData%\Programs\Git\cmd;%PATH%"
)

where git >nul 2>nul
if errorlevel 1 (
    echo.
    echo   [INFO] Git is not installed yet on this PC.
    where winget >nul 2>nul
    if not errorlevel 1 (
        echo   [AUTO] Installing Git for Windows via winget...
        winget install -e --id Git.Git --accept-source-agreements --accept-package-agreements
        if exist "%ProgramFiles%\Git\cmd\git.exe" set "PATH=%ProgramFiles%\Git\cmd;%PATH%"
        if exist "%LocalAppData%\Programs\Git\cmd\git.exe" set "PATH=%LocalAppData%\Programs\Git\cmd;%PATH%"
    )
)

where git >nul 2>nul
if errorlevel 1 (
    color 0C
    echo.
    echo   [ERROR] Git is not installed! Download from: https://git-scm.com/download/win
    echo   Then double-click publish-to-github.bat again.
    echo.
    pause
    exit /b 1
)

where node >nul 2>nul
if errorlevel 1 (
    color 0C
    echo   [ERROR] Node.js 22+ is not installed!
    pause
    exit /b 1
)

chcp 65001 >nul
node index.js --publish
echo.
pause
