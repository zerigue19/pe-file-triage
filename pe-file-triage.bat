@echo off
rem pe-file-triage - drag and drop PE/EXE/DLL files onto this file to triage them.
rem Developer: Zeraig Amine - License: MIT
rem Static analysis only: the dropped file is never executed.
chcp 65001 >nul
setlocal
set "PYTHONUTF8=1"

if "%~1"=="" (
    echo Usage: drag one or more PE/EXE/DLL files onto pe-file-triage.bat
    echo Or run:  python pe_file_triage.py FILE [FILE ...] [--json] [--out PATH]
    echo.
    pause
    exit /b 2
)

where py >nul 2>&1
if %errorlevel%==0 (
    py -3 "%~dp0pe_file_triage.py" %*
) else (
    python "%~dp0pe_file_triage.py" %*
)
set "EXIT_CODE=%errorlevel%"

echo.
echo Exit code: %EXIT_CODE%  (0 = all files parsed as PE, 1 = a file failed)
pause
exit /b %EXIT_CODE%
