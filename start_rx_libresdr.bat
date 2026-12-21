@echo off
rem Starts the headless RX flowgraph (LibreSDR at 192.168.3.56). Adjust RADIOCONDA if radioconda is installed elsewhere.
set "RADIOCONDA=%USERPROFILE%\radioconda"
call "%RADIOCONDA%\Scripts\activate.bat" "%RADIOCONDA%"
cd /d "%~dp0"
call grcc Meshtastic_EU_MediumFast_LibreSDR_local.grc -o "."
python -u run_rx_libresdr.py
