
@echo off
setlocal EnableExtensions EnableDelayedExpansion
title CyberLab AI - Advanced Project Launcher
color 0B

REM ============================================================
REM CYBERLAB AI - ADVANCED PROJECT LAUNCHER
REM Phishing Detection + AttackBox + Advanced SOC
REM Cyber Range + Research Experiments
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
echo Research Experiments ^| Evaluation Dashboard
echo ============================================================
echo.

REM ============================================================
REM 1. CHECK PROJECT STRUCTURE
REM ============================================================

echo [1/10] Checking project structure...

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

echo [OK] Main project structure verified.
echo.

REM ============================================================
REM 2. CHECK ADVANCED SOC MODULES
REM ============================================================

echo [2/10] Checking Advanced SOC modules...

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

echo [OK] Advanced SOC modules verified.
echo.

REM ============================================================
REM 3. CHECK EXISTING RESEARCH MODULES
REM ============================================================

echo [3/10] Checking Research modules...

for %%F in (
    "backend\research_engine.py"
    "backend\research_routes.py"
    "backend\research_correlation.py"
    "backend\research_data_generator.py"
    "backend\research_ground_truth.py"
    "backend\research_history.py"
    "backend\research_llm.py"
    "backend\research_metrics.py"
    "backend\research_optimizer.py"
    "backend\research_prompts.py"
    "backend\research_statistics.py"
) do (
    if not exist "%%~F" (
        echo [ERROR] Missing research module: %%~F
        goto :FAILED
    )
)

echo [OK] Existing Research modules verified.
echo.

REM ============================================================
REM 4. DETECT PYTHON
REM ============================================================

echo [4/10] Detecting Python...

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
REM 5. PREPARE VIRTUAL ENVIRONMENT
REM ============================================================

echo [5/10] Preparing virtual environment...

if not exist "%VENV_PY%" (
    echo [INFO] Creating virtual environment...

    %PY% -m venv ".venv"

    if errorlevel 1 goto :VENV_ERROR
)

if not exist "%VENV_PY%" (
    echo [ERROR] Virtual environment Python not found.
    goto :VENV_ERROR
)

"%VENV_PY%" --version

if errorlevel 1 goto :VENV_ERROR

echo [OK] Virtual environment ready.
echo.

REM ============================================================
REM 6. INSTALL AND VERIFY DEPENDENCIES
REM ============================================================

echo [6/10] Checking dependencies...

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

    "%VENV_PY%" -m pip install --upgrade pip

    if errorlevel 1 goto :DEPENDENCY_ERROR

    "%VENV_PY%" -m pip install -r requirements.txt

    if errorlevel 1 goto :DEPENDENCY_ERROR

    >"%HASH_FILE%" echo(!CURRENT_HASH!

    echo [OK] Dependencies installed.
)

REM ============================================================
REM VERIFY IMPORTANT PYTHON PACKAGES
REM ============================================================

"%VENV_PY%" -c "import fastapi, uvicorn, pydantic"
if errorlevel 1 (
    echo [INFO] Required packages missing. Reinstalling...

    "%VENV_PY%" -m pip install -r requirements.txt

    if errorlevel 1 goto :DEPENDENCY_ERROR

    "%VENV_PY%" -c "import fastapi, uvicorn, pydantic"
    if errorlevel 1 goto :DEPENDENCY_ERROR
)

echo [OK] Dependencies verified.
echo.

REM ============================================================
REM 7. CHECK PHISHING ML MODEL
REM ============================================================

echo [7/10] Checking phishing ML model...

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
REM 8. VERIFY BACKEND ENGINES, SOC AND RESEARCH
REM ============================================================

echo [8/10] Checking backend engines...

"%VENV_PY%" -c "from backend import attackbox_engine, advanced_range; print('[OK] Training engines imported')"

if errorlevel 1 goto :ENGINE_ERROR

echo.
echo [INFO] Checking Advanced SOC module imports...

"%VENV_PY%" -c "from backend.api import siem, attack_chain, osint_graph, digital_twin, soc_copilot; print('[OK] SOC modules imported')"

if errorlevel 1 goto :SOC_IMPORT_ERROR

echo.
echo [INFO] Checking existing Research imports...

"%VENV_PY%" -c "import backend.research_engine; import backend.research_routes; import backend.research_correlation; import backend.research_data_generator; import backend.research_ground_truth; import backend.research_history; import backend.research_llm; import backend.research_metrics; import backend.research_optimizer; import backend.research_prompts; import backend.research_statistics; print('[OK] Research modules imported')"

if errorlevel 1 goto :RESEARCH_IMPORT_ERROR

REM ============================================================
REM SIEM ROUTER
REM ============================================================

echo.
echo [INFO] Validating SIEM router...

"%VENV_PY%" -c "from fastapi import APIRouter; from backend.api.siem import router; assert isinstance(router, APIRouter); print('[OK] SIEM router validated')"

if errorlevel 1 goto :SIEM_ROUTER_ERROR

REM ============================================================
REM ATTACK CHAIN ROUTER
REM ============================================================

echo.
echo [INFO] Validating Attack Chain router...

"%VENV_PY%" -c "from fastapi import APIRouter; from backend.api.attack_chain import router; assert isinstance(router, APIRouter); print('[OK] Attack Chain router validated')"

if errorlevel 1 goto :ATTACK_CHAIN_ERROR

REM ============================================================
REM OSINT GRAPH ROUTER
REM ============================================================

echo.
echo [INFO] Validating OSINT router...

"%VENV_PY%" -c "from fastapi import APIRouter; from backend.api.osint_graph import router; assert isinstance(router, APIRouter); print('[OK] OSINT router validated')"

if errorlevel 1 goto :OSINT_ERROR

REM ============================================================
REM DIGITAL TWIN ROUTER
REM ============================================================

echo.
echo [INFO] Validating Digital Twin router...

"%VENV_PY%" -c "from fastapi import APIRouter; from backend.api.digital_twin import router; assert isinstance(router, APIRouter); print('[OK] Digital Twin router validated')"

if errorlevel 1 goto :TWIN_ERROR

REM ============================================================
REM SOC COPILOT ROUTER
REM ============================================================

echo.
echo [INFO] Validating SOC Copilot router...

"%VENV_PY%" -c "from fastapi import APIRouter; from backend.api.soc_copilot import router; assert isinstance(router, APIRouter); print('[OK] SOC Copilot router validated')"

if errorlevel 1 goto :COPILOT_ERROR

REM ============================================================
REM COMPLETE FASTAPI APPLICATION
REM ============================================================

echo.
echo [INFO] Importing complete FastAPI application...

"%VENV_PY%" -c "from backend.main import app; from fastapi import FastAPI; assert isinstance(app, FastAPI); print('[OK] FastAPI application imported')"

if errorlevel 1 goto :FASTAPI_ERROR

echo.
echo [OK] Backend validation successful.
echo.

REM ============================================================
REM 9. CHECK SERVER PORT
REM ============================================================

echo [9/10] Checking port %PORT%...

"%VENV_PY%" -c "import socket; s=socket.socket(); s.settimeout(2); result=s.connect_ex(('%HOST%',%PORT%)); s.close(); raise SystemExit(1 if result==0 else 0)"

if errorlevel 1 goto :PORT_ERROR

echo [OK] Port available.
echo.

REM ============================================================
REM 10. START APPLICATION
REM ============================================================

echo [10/10] Starting CyberLab AI...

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
echo Research modules:
echo Existing backend research modules verified
echo.
echo Press CTRL+C to stop the server.
echo ============================================================
echo.

REM ============================================================
REM OPEN BROWSER AFTER SERVER IS READY
REM ============================================================

start "" /min powershell -NoProfile -ExecutionPolicy Bypass -Command "$u='%BASE_URL%/docs'; for($i=0;$i-lt 45;$i++){try{$r=Invoke-WebRequest -UseBasicParsing -Uri $u -TimeoutSec 2;if($r.StatusCode -eq 200){Start-Process '%BASE_URL%/';exit 0}}catch{};Start-Sleep -Seconds 1};exit 1"

REM ============================================================
REM RUN FASTAPI SERVER
REM ============================================================

echo [INFO] Launching FastAPI server...
echo.

"%VENV_PY%" -m uvicorn backend.main:app --host %HOST% --port %PORT%

if errorlevel 1 goto :SERVER_ERROR

echo.
echo [INFO] Server stopped normally.
goto :END

REM ============================================================
REM ERROR HANDLERS
REM ============================================================

:VENV_ERROR
echo.
echo [ERROR] Virtual environment creation or validation failed.
goto :FAILED

:DEPENDENCY_ERROR
echo.
echo [ERROR] Dependency installation or verification failed.
goto :FAILED

:ENGINE_ERROR
echo.
echo [ERROR] Training engine import failed.
goto :FAILED

:SOC_IMPORT_ERROR
echo.
echo [ERROR] SOC module import failed.
goto :FAILED

:RESEARCH_IMPORT_ERROR
echo.
echo [ERROR] Existing Research module import failed.
echo Check backend research modules and their imports.
goto :FAILED

:SIEM_ROUTER_ERROR
echo.
echo [ERROR] SIEM router validation failed.
echo Check backend\api\siem.py
goto :FAILED

:ATTACK_CHAIN_ERROR
echo.
echo [ERROR] Attack Chain router validation failed.
echo Check backend\api\attack_chain.py
goto :FAILED

:OSINT_ERROR
echo.
echo [ERROR] OSINT router validation failed.
echo Check backend\api\osint_graph.py
goto :FAILED

:TWIN_ERROR
echo.
echo [ERROR] Digital Twin router validation failed.
echo Check backend\api\digital_twin.py
goto :FAILED

:COPILOT_ERROR
echo.
echo [ERROR] SOC Copilot router validation failed.
echo Check backend\api\soc_copilot.py
goto :FAILED

:FASTAPI_ERROR
echo.
echo [ERROR] Complete FastAPI application import failed.
echo Review the Python traceback above.
goto :FAILED

:PORT_ERROR
echo.
echo [ERROR] Port %PORT% is already in use.
echo Check whether another CyberLab AI server is running.
echo.
echo Run:
echo netstat -ano ^| findstr :%PORT%
goto :FAILED

:SERVER_ERROR
echo.
echo [ERROR] CyberLab AI server exited with an error.
goto :FAILED

REM ============================================================
REM STARTUP FAILED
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

REM ============================================================
REM NORMAL EXIT
REM ============================================================

:END
echo.
echo Thank you for using CyberLab AI.
pause
exit /b 0
