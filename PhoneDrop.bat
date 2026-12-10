@echo off
title PhoneDrop
where py >nul 2>nul && (py -3 "%~dp0phonedrop.py" %*) || (python "%~dp0phonedrop.py" %*)
if errorlevel 1 (
  echo.
  echo PhoneDrop needs Python 3. Install it from https://www.python.org/downloads/ ^(tick "Add python.exe to PATH"^).
)
pause
