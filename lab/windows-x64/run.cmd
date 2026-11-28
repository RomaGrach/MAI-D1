@echo off
where py.exe >nul 2>&1
if errorlevel 1 (
    python.exe -X utf8 "%~dp0lab.py" %*
) else (
    py.exe -3-64 -X utf8 "%~dp0lab.py" %*
)
set "MAI_EXIT=%errorlevel%"
echo.
pause
exit /b %MAI_EXIT%
