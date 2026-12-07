@echo off
where pythonw.exe >nul 2>nul
if errorlevel 1 (
  python -B "%~dp0panel.py"
  if errorlevel 1 pause
) else (
  start "" pythonw.exe -B "%~dp0panel.py"
)
