@echo off
rem Registers start_all_libresdr.bat to run when you log in to Windows. Run once. Remove with:  schtasks /delete /tn MeshSDR /f
schtasks /create /tn "MeshSDR" /tr "\"%~dp0start_all_libresdr.bat\"" /sc onlogon /rl limited /f
if errorlevel 1 (echo Failed - try running this file as administrator.) else (echo Done. MeshSDR will start at your next login. Test now with:  schtasks /run /tn MeshSDR)
pause
