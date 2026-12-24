@echo off
setlocal
rem Double-click to run. Builds the site the first time, then starts it and opens the browser.
rem Optional: start-offline.cmd 9000   (another port)
rem           start-offline.cmd check  (is every file complete? needs Node.js)
if /i "%~1"=="check" node "%~dp0offline-server.cjs" --check & if /i "%~1"=="check" pause & if /i "%~1"=="check" exit /b
set "PORT=%~1"
if not defined PORT set "PORT=8765"
for /f "delims=0123456789" %%A in ("%PORT%") do goto :badport

rem APP = the folder that holds offline-server.cjs next to the source or the built site
set "APP=%~dp0"
if exist "%~dp0dist\package.json" set "APP=%~dp0dist\"
if exist "%APP%dist\index.html" goto :serve

if not exist "%APP%package.json" goto :nosite
where node >nul 2>nul || goto :nonode
echo First run: building the site. This needs internet once and takes a few minutes...
pushd "%APP%"
call npm ci || goto :failed
call npm run build || goto :failed
popd

:serve
where node >nul 2>nul && goto :node
where py >nul 2>nul && set "PY=py -3" && goto :python
where python >nul 2>nul && set "PY=python" && goto :python
echo Node.js and Python were not found. Opening the files directly instead.
start "" "%APP%dist\index.html"
exit /b 0

:node
start "Academy server - close this window to stop" cmd /k node "%APP%offline-server.cjs" --port=%PORT%
goto :open

:python
start "Academy server - close this window to stop" cmd /k %PY% -m http.server %PORT% --bind 127.0.0.1 --directory "%APP%dist"

:open
timeout /t 2 /nobreak >nul
start "" "http://127.0.0.1:%PORT%/"
exit /b 0

:badport
echo Port must contain digits only.
goto :stop
:nosite
echo The site was not found next to this file.
goto :stop
:nonode
echo Node.js is needed to build the site the first time. Install it from https://nodejs.org then run this again.
goto :stop
:failed
popd
echo Build failed. Read the messages above.
:stop
pause
exit /b 1
