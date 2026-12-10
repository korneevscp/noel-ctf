@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
title Operation Aurore - mode Internet

where ssh >nul 2>nul
if errorlevel 1 (
    echo [ERREUR] ssh introuvable.
    echo Parametres ^> Applications ^> Fonctionnalites facultatives ^> ajouter "Client OpenSSH"
    pause
    exit /b 1
)

if not defined PORT set "PORT=8000"
set "COOKIE_SECURE=1"
set "TRUST_PROXY=1"

if not defined ORGA_PASSWORD (
    if exist "orga\orga_password.txt" (
        set /p ORGA_PASSWORD=<"orga\orga_password.txt"
    ) else (
        set /p "ORGA_PASSWORD=Mot de passe orga (pour /orga) : "
    )
)

start "Operation Aurore - serveur" cmd /k call run.bat

timeout /t 8 /nobreak >nul

echo.
echo  ===================================================================
echo    Le lien public https://xxxx.lhr.life va s'afficher ci-dessous :
echo    c'est celui a donner aux joueurs.
echo    Si le tunnel coupe, il se relance tout seul (nouveau lien).
echo    Ferme cette fenetre pour couper l'acces Internet.
echo  ===================================================================
echo.

:tunnel
ssh -o StrictHostKeyChecking=accept-new -o ServerAliveInterval=30 -o ServerAliveCountMax=3 -R 80:localhost:%PORT% nokey@localhost.run
echo.
echo [!] Tunnel coupe, reconnexion dans 5 s... (Ctrl+C pour arreter)
timeout /t 5 /nobreak >nul
goto tunnel
