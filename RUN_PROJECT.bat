
@echo off
setlocal EnableExtensions EnableDelayedExpansion
title CyberLab AI - Advanced Project Launcher
color 0B

REM ============================================================
REM CYBERLAB AI - ADVANCED PROJECT LAUNCHER
REM Phishing Detection + AttackBox + Advanced SOC + Cyber Range
REM ============================================================

cd /d "%~dp0"

set "HOST=127.0.0.1"
set "PORT=8000"
set "BASE_URL=http://%HOST%:%PORT%"
set "VENV_PY=%CD%\.venv\Scripts\python.exe"
set "HASH_FILE=%CD%\.venv\requirements.hash"

echo.
echo ============================================================
echo                     CYBERLAB AI
echo ============================================================
echo AI-Powered Cybersecurity Simulator
echo OSINT-Based Phishing Detection
echo Custom AttackBox ^| Advanced SOC ^| Cyber Range
echo ============================================================
echo.

REM ============================================================
REM 1. CHECK PROJECT STRUCTURE
REM ============================================================

echo [1/9] Checking project structure...

for %%F in (
    "backend\main.py"
    "requirements.txt"
    "frontend\index.html"
    "frontend\advanced.html"
    "frontend\style.css"
    "frontend\script.js"
    "backend\attackbox_engine.py"
    "backend\advanced_range.py"
) do (
    if not exist "%%~F" (
        echo [ERROR] Missing file: %%~F
        goto :FAILED
    )
)

echo [OK] Project structure verified.
echo.

REM ============================================================
REM 2. CHECK ADVANCED SOC MODULES
REM ============================================================

echo [2/9] Checking Advanced SOC modules...

for %%F in (
    "backend\api\siem.py"
    "backend\api\attack_chain.py"
    "backend\api\osint_graph.py"
    "backend\api\digital_twin.py"
    "backend\api\soc_copilot.py"
    "frontend\js\siem.js"
    "frontend\js\attack_chain.js"
    "frontend\js\osint_graph.js"
    "frontend\js\digital_twin.js"
    "frontend\js\soc_copilot.js"
) do (
    if not exist "%%~F" (
        echo [ERROR] Missing module: %%~F
        goto :FAILED
    )
)

echo [OK] All Advanced SOC modules found.
echo.

REM ============================================================
REM 3. DETECT PYTHON
REM ============================================================

echo [3/9] Detecting Python...

set "PY="

where py >nul 2>&1

if not errorlevel 1 (
    py -3 --version >nul 2>&1
    if not errorlevel 1 set "PY=py -3"
)

if not defined PY (
    where python >nul 2>&1
    if not errorlevel 1 set "PY=python"
)

if not defined PY (
    echo [ERROR] Python not found.
    echo Install Python 3.10 or newer.
    goto :FAILED
)

%PY% --version

%PY% -c "import sys; sys.exit(0 if sys.version_info >= (3,10) else 1)"

if errorlevel 1 (
    echo [ERROR] Python 3.10 or newer required.
    goto :FAILED
)

echo [OK] Python detected.
echo.

REM ============================================================
REM 4. CREATE VIRTUAL ENVIRONMENT
REM ============================================================

echo [4/9] Preparing virtual environment...

if not exist "%VENV_PY%" (
    echo [INFO] Creating virtual environment...

    %PY% -m venv ".venv"

    if errorlevel 1 (
        echo [ERROR] Virtual environment creation failed.
        goto :FAILED
    )
)

"%VENV_PY%" --version

if errorlevel 1 goto :FAILED

echo [OK] Virtual environment ready.
echo.

REM ============================================================
REM 5. INSTALL AND VERIFY DEPENDENCIES
REM ============================================================

echo [5/9] Checking dependencies...

set "CURRENT_HASH="
set "SAVED_HASH="

for /f "tokens=1" %%H in ('certutil -hashfile "requirements.txt" SHA256 ^| findstr /r /c:"^[0-9A-Fa-f][0-9A-Fa-f]*$"') do (
    set "CURRENT_HASH=%%H"
)

if not defined CURRENT_HASH (
    echo [ERROR] Could not calculate requirements hash.
    goto :FAILED
)

if exist "%HASH_FILE%" (
    set /p SAVED_HASH=<"%HASH_FILE%"
)

if /I "!CURRENT_HASH!"=="!SAVED_HASH!" (
    echo [OK] Requirements unchanged.
) else (
    echo [INFO] Installing dependencies...

    "%VENV_PY%" -m pip install -r requirements.txt

    if errorlevel 1 (
        echo [ERROR] Dependency installation failed.
        goto :FAILED
    )

    >"%HASH_FILE%" echo(!CURRENT_HASH!

    echo [OK] Dependencies installed.
)

"%VENV_PY%" -c "import fastapi, uvicorn, pydantic"

if errorlevel 1 (
    echo [INFO] Required packages missing.
    echo [INFO] Reinstalling dependencies...

    "%VENV_PY%" -m pip install -r requirements.txt

    if errorlevel 1 (
        echo [ERROR] Dependency installation failed.
        goto :FAILED
    )

    "%VENV_PY%" -c "import fastapi, uvicorn, pydantic"

    if errorlevel 1 goto :FAILED
)

echo [OK] Dependencies verified.
echo.

REM ============================================================
REM 6. CHECK PHISHING ML MODEL
REM ============================================================

echo [6/9] Checking phishing ML model...

if exist "models\phishing_model.joblib" (
    echo [OK] Trained phishing model found.
    goto :MODEL_READY
)

echo [INFO] Phishing model not found.

if not exist "backend\train_model.py" (
    echo [ERROR] backend\train_model.py missing.
    goto :FAILED
)

set "DATASET_FOUND=0"

if exist "backend\data\PhiUSIIL_Phishing_URL_Dataset.csv" (
    set "DATASET_FOUND=1"
)

if exist "data\PhiUSIIL_Phishing_URL_Dataset.csv" (
    set "DATASET_FOUND=1"
)

if "!DATASET_FOUND!"=="0" (
    echo [ERROR] PhiUSIIL phishing dataset missing.
    goto :FAILED
)

echo [INFO] Training phishing detection model...

"%VENV_PY%" -m backend.train_model

if errorlevel 1 (
    echo [ERROR] Model training failed.
    goto :FAILED
)

if not exist "models\phishing_model.joblib" (
    echo [ERROR] Model file was not generated.
    goto :FAILED
)

echo [OK] Phishing model trained.

:MODEL_READY
echo.

REM ============================================================
REM 7. VERIFY BACKEND IMPORTS
REM ============================================================

echo [7/9] Checking backend engines...

"%VENV_PY%" -c "from backend import attackbox_engine, advanced_range; print('[OK] Training engines imported')"

if errorlevel 1 (
    echo [ERROR] Training engine import failed.
    goto :FAILED
)

"%VENV_PY%" -c "from backend.api import siem, attack_chain, osint_graph, digital_twin, soc_copilot; print('[OK] SOC routers imported')"

if errorlevel 1 (
    echo [ERROR] SOC module import failed.
    goto :FAILED
)

"%VENV_PY%" -c "from backend.main import app; print('[OK] FastAPI app imported')"

if errorlevel 1 (
    echo [ERROR] FastAPI application import failed.
    goto :FAILED
)

echo [OK] Backend imports successful.
echo.

REM ============================================================
REM 8. CHECK SERVER PORT
REM ============================================================

echo [8/9] Checking port %PORT%...

"%VENV_PY%" -c "import socket; s=socket.socket(); s.settimeout(2); result=s.connect_ex(('%HOST%',%PORT%)); s.close(); raise SystemExit(1 if result==0 else 0)"

if errorlevel 1 (
    echo [ERROR] Port %PORT% is already in use.
    echo Stop the existing server and try again.
    goto :FAILED
)

echo [OK] Port available.
echo.

REM ============================================================
REM 9. START APPLICATION
REM ============================================================

echo [9/9] Starting CyberLab AI...

echo.
echo ============================================================
echo                  CYBERLAB AI
echo ============================================================
echo.
echo Main Dashboard:
echo %BASE_URL%/
echo.
echo Advanced SOC:
echo %BASE_URL%/advanced
echo.
echo API Documentation:
echo %BASE_URL%/docs
echo.
echo SIEM Dashboard API:
echo %BASE_URL%/api/siem/stats
echo.
echo Advanced Cyber Range:
echo %BASE_URL%/api/range/catalog
echo.
echo Press CTRL+C to stop the server.
echo ============================================================
echo.

REM ============================================================
REM OPEN BROWSER AFTER SERVER IS READY
REM ============================================================

start "" /min powershell -NoProfile -ExecutionPolicy Bypass -Command "$u='%BASE_URL%/docs'; for($i=0;$i -lt 45;$i++){try{$r=Invoke-WebRequest -UseBasicParsing -Uri $u -TimeoutSec 2;if($r.StatusCode -eq 200){Start-Process '%BASE_URL%/';exit 0}}catch{};Start-Sleep -Seconds 1};exit 1"

REM ============================================================
REM RUN FASTAPI SERVER
REM ============================================================

echo [INFO] Launching FastAPI server...
echo.

"%VENV_PY%" -m uvicorn backend.main:app --host %HOST% --port %PORT%

if errorlevel 1 (
    echo [ERROR] CyberLab AI server exited with an error.
    goto :FAILED
)

echo.
echo [INFO] Server stopped normally.
goto :END

REM ============================================================
REM ERROR HANDLING
REM ============================================================

:FAILED

echo.
echo ============================================================
echo                   STARTUP FAILED
echo ============================================================
echo.
echo Review the error messages above.
echo.
pause
exit /b 1

:END

echo.
echo Thank you for using CyberLab AI.
pause
exit /b 0
