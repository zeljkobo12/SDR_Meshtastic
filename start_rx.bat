@echo off
rem Starts the headless RX flowgraph (local RTL-SDR). Adjust RADIOCONDA if radioconda is installed elsewhere.
set "RADIOCONDA=%USERPROFILE%\radioconda"
call "%RADIOCONDA%\Scripts\activate.bat" "%RADIOCONDA%"
cd /d "%~dp0"
call grcc Meshtastic_EU_MediumFast_RTL_local.grc -o "."
python -u run_rx.py >nul
