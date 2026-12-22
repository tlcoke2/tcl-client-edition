@echo off
setlocal
cd /d "%~dp0"
where node >nul 2>nul || (echo Node.js is required. && pause && exit /b 1)
echo Starting TCL Client Edition...
node server.mjs --open
pause
