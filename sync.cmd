@echo off
chcp 65001 >nul
python "%~dp0scripts\sync.py" %*
if "%~1"=="" pause
