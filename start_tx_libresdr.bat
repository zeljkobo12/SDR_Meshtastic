@echo off
rem Starts the headless TX flowgraph (LibreSDR at 192.168.3.56). Change gain / frequency shift in tx_settings.json while it runs.
set "RADIOCONDA=%USERPROFILE%\radioconda"
call "%RADIOCONDA%\Scripts\activate.bat" "%RADIOCONDA%"
cd /d "%~dp0"
call grcc EU_MediumFast_TX_LibreSDR_headless.grc -o "."
python -u run_tx_libresdr.py
