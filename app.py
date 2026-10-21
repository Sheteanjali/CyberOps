
# ============================================================
# File Name: app.py
# Project: CyberLab AI
# Description:
# Starts the FastAPI backend and checks VirtualBox availability.
# Uses a dedicated CyberLab VM, not an existing personal VM.
# ============================================================

import os
import sys
import shutil
from pathlib import Path

import uvicorn


# ============================================================
# PROJECT CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parent

HOST = "127.0.0.1"
PORT = 8000

# Dedicated VM configuration
os.environ.setdefault("CYBERLAB_VM_MODE", "virtualbox")
os.environ.setdefault(
    "CYBERLAB_VM_NAME",
    "cyberlab-phishing-01"
)


# ============================================================
# CHECK VIRTUALBOX INSTALLATION
# ============================================================

def check_virtualbox():

    possible_paths = [
        Path(
            r"C:\Program Files\Oracle\VirtualBox"
            r"\VBoxManage.exe"
        ),
        Path(
            r"C:\Program Files (x86)\Oracle\VirtualBox"
            r"\VBoxManage.exe"
        )
    ]

    executable = shutil.which("VBoxManage")

    if executable:
        os.environ.setdefault(
            "CYBERLAB_VBOXMANAGE",
            executable
        )
        print("[OK] VirtualBox detected")
        return True

    for path in possible_paths:
        if path.is_file():
            os.environ.setdefault(
                "CYBERLAB_VBOXMANAGE",
                str(path)
            )
            print("[OK] VirtualBox detected")
            print(f"[INFO] Path: {path}")
            return True

    print("[WARNING] VirtualBox was not found.")
    print("[INFO] CyberBox and phishing analysis can still run.")
    print("[INFO] Real VM features will be unavailable.")

    return False


# ============================================================
# CHECK PROJECT FILES
# ============================================================

def check_project():

    backend = BASE_DIR / "backend"
    frontend = BASE_DIR / "frontend"

    if not backend.is_dir():
        print("[ERROR] Backend folder not found.")
        sys.exit(1)

    if not (frontend / "index.html").is_file():
        print("[ERROR] frontend/index.html not found.")
        sys.exit(1)

    print("[OK] Backend folder found")
    print("[OK] Frontend folder found")


# ============================================================
# APPLICATION STARTUP
# ============================================================

if __name__ == "__main__":

    print("=" * 55)
    print("         CYBERLAB AI - SECURITY PLATFORM")
    print("=" * 55)

    check_project()
    check_virtualbox()

    print()
    print("[INFO] Dedicated VM: cyberlab-phishing-01")
    print("[INFO] Existing personal VMs will not be selected.")
    print(f"[INFO] Website: http://{HOST}:{PORT}")
    print()

    uvicorn.run(
        "backend.main:app",
        host=HOST,
        port=PORT,
        reload=False
    )
