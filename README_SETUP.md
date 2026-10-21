# CyberLab AI — Dedicated VM update (Windows VirtualBox)

## What is included
- `backend/real_vm.py`: VirtualBox lifecycle bridge, **only** for `cyberlab-*` VMs; does not use your existing Kali VM.
- `frontend/index.html`, `script.js`, `style.css`: unified Guided CyberBox / Real Kali tabs; removes duplicate v24 VM card.
- `CREATE_CYBERLAB_VM.ps1`: creates a **new empty VM** with a dedicated disk from an installer ISO. You must provide a legitimate Linux ISO and complete OS installation.
- `RUN_CYBERLAB_VIRTUALBOX.bat`: optional launcher (place in existing project root).

## Installation
1. Back up your project. Copy the three frontend files to their existing served frontend/static locations; keep the original directory structure.
2. Replace `backend/real_vm.py` with this file. **You did not provide `main.py` or `app.py`**, so the existing VM routes/auth/session validation have not been modified or tested. They must call `real_vm.attach(session_id, module)`, `status`, `release`, `capabilities` with a validated lab session and authenticated owner.
3. Obtain a Linux installer ISO, then in PowerShell run:
   `powershell -ExecutionPolicy Bypass -File .\CREATE_CYBERLAB_VM.ps1 -IsoPath "C:\path\to\installer.iso"`
4. Start the newly created `cyberlab-phishing-01` VM and complete the OS installation manually. Shut down and detach the ISO afterwards.
5. Set `CYBERLAB_VM_MODE=virtualbox`, `CYBERLAB_VM_PHISHING=cyberlab-phishing-01`, and restart the Python server. Use the BAT launcher if it matches your project root.
6. Check `/api/vm/capabilities`; then test attach/status/release using your existing authenticated backend routes.

## Known limits (important)
- This package **does not** contain a Kali image, completed installed guest, browser noVNC desktop, or full backend integration. VM starts in a **separate VirtualBox GUI window**, not inside the web page.
- `main.py`/`app.py` is required to integrate the API securely. Do not place a bearer/admin token in JavaScript. Your previous VM API token error needs server-side authentication/session integration.
- The VM bridge keeps reservations in memory; it is local-development-only, not multi-user production isolation. No snapshot resets, guest grading, or per-student clone pool.
- A new VM created from an ISO is independent from your existing `kali-linux-2026.2-virtualbox-amd64` machine.
- The IP address is not returned by these APIs. Discover it inside the guest with `ip -br addr`.
