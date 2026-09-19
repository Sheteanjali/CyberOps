@echo off
setlocal

REM ============================================================
REM File Name: RUN_PROJECT.bat
REM Project: AI-Powered Cybersecurity Simulator with
REM          OSINT-Based Phishing Detection
REM Description:
REM Creates/uses a virtual environment, installs dependencies,
REM trains the phishing ML model if required, starts FastAPI,
REM and opens the CyberLab AI web application.
REM ============================================================

cd /d "%~dp0"


REM ------------------------------------------------------------
REM Detect Python
REM ------------------------------------------------------------

where py >nul 2>nul

if %errorlevel%==0 (
    set PY=py
) else (
    set PY=python
)

%PY% --version >nul 2>nul

if errorlevel 1 (
    echo.
    echo [ERROR] Python 3.10+ is required.
    echo Install Python and check "Add Python to PATH".
    echo.
    pause
    exit /b 1
)

echo [OK] Python detected.


REM ------------------------------------------------------------
REM Create Virtual Environment
REM ------------------------------------------------------------

if not exist ".venv" (

    echo.
    echo Creating virtual environment...

    %PY% -m venv .venv

    if errorlevel 1 (
        echo.
        echo [ERROR] Failed to create virtual environment.
        pause
        exit /b 1
    )
)


REM ------------------------------------------------------------
REM Activate Virtual Environment
REM ------------------------------------------------------------

call ".venv\Scripts\activate.bat"

if errorlevel 1 (
    echo.
    echo [ERROR] Failed to activate virtual environment.
    pause
    exit /b 1
)


REM ------------------------------------------------------------
REM Install Dependencies
REM ------------------------------------------------------------

echo.
echo Installing/updating required packages...

python -m pip install --upgrade pip >nul

pip install -r requirements.txt

if errorlevel 1 (
    echo.
    echo [ERROR] Package installation failed.
    echo Check your internet connection and requirements.txt.
    echo.
    pause
    exit /b 1
)


REM ------------------------------------------------------------
REM Check ML Model
REM ------------------------------------------------------------

if not exist "models\phishing_model.joblib" (

    echo.
    echo [INFO] Phishing ML model not found.

    if exist "data\PhiUSIIL_Phishing_URL_Dataset.csv" (

        echo.
        echo [INFO] Dataset found.
        echo [INFO] Training phishing detection model...
        echo.

        python -m backend.train_model

        if errorlevel 1 (
            echo.
            echo [ERROR] ML model training failed.
            pause
            exit /b 1
        )

        echo.
        echo [OK] ML model training completed.

    ) else (

        echo.
        echo [ERROR] Dataset not found:
        echo data\PhiUSIIL_Phishing_URL_Dataset.csv
        echo.
        echo Put the downloaded PhiUSIIL CSV file inside the data folder.
        echo.
        pause
        exit /b 1
    )
)


REM ------------------------------------------------------------
REM Open Browser
REM ------------------------------------------------------------

echo.
echo ============================================================
echo Starting CyberLab AI
echo ============================================================
echo.
echo URL: http://127.0.0.1:8000
echo.

start "" cmd /c "timeout /t 3 /nobreak >nul && start http://127.0.0.1:8000"


REM ------------------------------------------------------------
REM Start FastAPI Application
REM ------------------------------------------------------------

python app.py


REM ------------------------------------------------------------
REM Server Stopped
REM ------------------------------------------------------------

echo.
echo CyberLab AI server stopped.
pause