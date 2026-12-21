@echo off
rem Starts the web interface. Use --host 0.0.0.0 (or the WireGuard IP) to reach it from other PCs; there is no login.
set "RADIOCONDA=%USERPROFILE%\radioconda"
call "%RADIOCONDA%\Scripts\activate.bat" "%RADIOCONDA%"
cd /d "%~dp0"
python -u mesh_web.py --host 0.0.0.0 --port 8080
