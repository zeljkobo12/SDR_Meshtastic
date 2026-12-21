@echo off
rem LibreSDR setup: RX and TX flowgraphs (minimised) and the web interface. Errors stay visible in each window.
cd /d "%~dp0"
start "Mesh RX" /min cmd /k start_rx_libresdr.bat
start "Mesh TX" /min cmd /k start_tx_libresdr.bat
ping -n 16 127.0.0.1 >nul
start "Mesh Web" cmd /k start_web.bat
