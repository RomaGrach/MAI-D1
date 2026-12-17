@echo off
setlocal
pushd "%~dp0lab\windows-x64" || exit /b 1
where py.exe >nul 2>nul
if errorlevel 1 (python -B -X utf8 show.py) else (py -3-64 -B -X utf8 show.py)
set "result=%errorlevel%"
popd
if not "%~1"=="--no-pause" pause
exit /b %result%
