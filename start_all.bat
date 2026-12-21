@echo off
rem Opens the RX flowgraph and the web interface in two windows that stay open (so errors remain visible).
cd /d "%~dp0"
start "Mesh RX" /min cmd /k start_rx.bat
ping -n 16 127.0.0.1 >nul
start "Mesh Web" cmd /k start_web.bat
