@echo off
rem PcapAnalyzer: double-click this file to start it on Windows (needs Docker Desktop).
rem It runs start.ps1, which explains every step.
setlocal
title PcapAnalyzer
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0start.ps1"
set "status=%ERRORLEVEL%"
rem Keep the window open so an error can be read; PCAPANALYZER_NO_PAUSE=1 skips it.
if not "%status%"=="0" if not defined PCAPANALYZER_NO_PAUSE pause
exit /b %status%
