@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"

set "HOST=0.0.0.0"
if not defined PORT set "PORT=8000"

echo.
echo  ===================================================================
echo    MODE RESEAU LOCAL : les joueurs doivent etre sur le meme Wi-Fi
echo    Adresse(s) a leur donner :
for /f "tokens=2 delims=:" %%a in ('ipconfig ^| findstr /c:"IPv4"') do (
    for /f "tokens=* delims= " %%b in ("%%a") do echo        http://%%b:%PORT%
)
echo.
echo    Si Windows demande l'acces au pare-feu : coche "Reseaux prives"
echo  ===================================================================
echo.

call run.bat
