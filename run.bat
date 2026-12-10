@echo off
chcp 65001 >nul
setlocal
cd /d "%~dp0"
title Operation Aurore - Noel CTF

where python >nul 2>nul
if errorlevel 1 (
    echo [ERREUR] Python introuvable. Installe Python 3.10+ depuis python.org en cochant "Add to PATH".
    pause
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    echo [*] Creation de l'environnement virtuel...
    python -m venv .venv
    if errorlevel 1 ( echo [ERREUR] Creation du venv impossible. & pause & exit /b 1 )
)

echo [*] Installation des dependances...
".venv\Scripts\python.exe" -m pip install -q --upgrade pip
".venv\Scripts\python.exe" -m pip install -q -r requirements.txt
if errorlevel 1 ( echo [ERREUR] pip install a echoue. & pause & exit /b 1 )

if not defined CTF_SECRETS_FILE (
    if exist "orga\secrets.json" (
        set "CTF_SECRETS_FILE=%cd%\orga\secrets.json"
    ) else (
        echo [ATTENTION] orga\secrets.json introuvable : les flags ne seront pas configures.
    )
)

if not defined ORGA_PASSWORD (
    if exist "orga\orga_password.txt" (
        set /p ORGA_PASSWORD=<"orga\orga_password.txt"
    ) else (
        set /p "ORGA_PASSWORD=Mot de passe orga (pour /orga) : "
    )
)

if not defined HOST set "HOST=127.0.0.1"
if not defined PORT set "PORT=8000"

echo.
echo  ============================================
echo    OPERATION AURORE en ligne
echo    Joueurs : http://localhost:%PORT%
echo    Orga    : http://localhost:%PORT%/orga
echo    Ctrl+C pour arreter
echo  ============================================
echo.

start "" "http://localhost:%PORT%"
".venv\Scripts\python.exe" -m waitress --listen=%HOST%:%PORT% --threads=8 app:app

pause
