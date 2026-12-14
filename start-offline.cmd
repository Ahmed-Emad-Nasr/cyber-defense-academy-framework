@echo off
setlocal
set "PORT=%~1"
if not defined PORT set "PORT=8765"
for /f "delims=0123456789" %%A in ("%PORT%") do (
  echo Port must contain digits only.
  pause
  exit /b 1
)

if not exist "%~dp0dist\index.html" (
  echo dist\index.html not found. Run "npm install" and "npm run build" first, or unzip the offline package here.
  pause
  exit /b 1
)

where node >nul 2>nul
if not errorlevel 1 (
  start "SOC Practice local server" cmd /k node "%~dp0offline-server.cjs" --port=%PORT%
) else (
  where py >nul 2>nul
  if not errorlevel 1 (
    start "SOC Practice local server" cmd /k py -3 -m http.server %PORT% --bind 127.0.0.1 --directory "%~dp0dist"
  ) else (
    where python >nul 2>nul
    if errorlevel 1 (
      echo Node.js or Python 3 is required for localhost mode. You can still open dist\index.html directly.
      pause
      exit /b 1
    )
    start "SOC Practice local server" cmd /k python -m http.server %PORT% --bind 127.0.0.1 --directory "%~dp0dist"
  )
)

timeout /t 2 /nobreak >nul
start "" "http://127.0.0.1:%PORT%/"
