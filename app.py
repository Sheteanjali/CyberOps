# ============================================================
# File Name: run.py
# Project: AI-Powered Cybersecurity Simulator with
#          OSINT-Based Phishing Detection
# Description:
# Starts the FastAPI backend server using Uvicorn and makes
# the CyberLab AI web application available on localhost.
# ============================================================

import uvicorn


# ============================================================
# APPLICATION STARTUP
# ============================================================

if __name__ == "__main__":

    uvicorn.run(
        "backend.main:app",
        host="127.0.0.1",
        port=8000,
        reload=False
    )