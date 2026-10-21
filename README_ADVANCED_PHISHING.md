# CyberLab AI — Advanced Phishing v23

New defensive capabilities:
- Email/header forensics and IOC extraction
- SPF/DKIM/DMARC result parsing from supplied headers
- Reply-To / Return-Path mismatch evidence
- Brand-lookalike, typosquatting and punycode triage
- Cross-sample phishing campaign correlation
- Existing passive OSINT + RDAP + TLS + TI + ML + XAI + risk + relationship graph + case/report pipeline preserved

## New API routes
- POST /api/phishing/email/analyze
- POST /api/phishing/brand/analyze
- POST /api/phishing/campaign/correlate
- GET /api/phishing/advanced/capabilities

## Run
Use your existing project environment. Place backend files in the backend package and frontend files in frontend. Then run the same FastAPI/Uvicorn command you already use.

Safety: passive/defensive investigation only. Similarity and shared infrastructure are evidence signals, not attacker attribution.
