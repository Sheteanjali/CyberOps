# AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection

Ready-to-run academic cybersecurity project that combines safe threat simulations with a defensive phishing-investigation workflow.

## Implemented modules

- Threat Dashboard with progress tracking
- Phishing Simulator with 18 fictional email examples
- Annotated phishing walkthrough
- AI Phishing Investigator
- Passive URL feature analysis
- DNS / IP OSINT analysis
- Random-Forest phishing probability
- Risk score and Low / Medium / High verdict
- Rule-grounded AI-style explanation and security recommendation
- Optional VirusTotal threat-intelligence lookup through `VT_API_KEY`
- Safe XSS simulator
- Safe SQL Injection simulator with mock/in-memory behavior only
- Password strength / entropy lab
- Malware scan-and-quarantine visualization
- Virus spread visualizer
- Ransomware fake lock-screen demo
- Social Engineering trainer with 12 scenarios
- Weak-password awareness module
- Data Leakage estimator
- 10-question final quiz
- Downloadable SVG certificate
- Light/dark theme and browser progress storage

## Important safety design

The simulator does not provide real malware, credential harvesting, exploitation, or attacks against external systems. XSS/SQLi/malware/ransomware modules are controlled educational demonstrations. The URL investigator performs passive parsing and DNS/IP lookups and does not automatically open the submitted website.

## Windows — easiest run

1. Install Python 3.10 or newer and enable **Add Python to PATH**.
2. Extract the ZIP.
3. Double-click `RUN_PROJECT.bat`.
4. On the first run the script creates `.venv` and installs requirements.
5. Browser opens at `http://127.0.0.1:8000`.

## Manual run

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux/macOS
# source .venv/bin/activate

pip install -r requirements.txt
python app.py
```

## Optional VirusTotal integration

The project works without any API key. For an additional threat-intelligence result, set a VirusTotal API key before starting:

Windows CMD:
```bat
set VT_API_KEY=YOUR_KEY_HERE
RUN_PROJECT.bat
```

PowerShell:
```powershell
$env:VT_API_KEY="YOUR_KEY_HERE"
.\RUN_PROJECT.bat
```

Do not commit API keys to GitHub.

## Project structure

```text
AI_Cybersecurity_Simulator_OSINT_FINAL/
├── app.py
├── RUN_PROJECT.bat
├── RUN_PROJECT.sh
├── requirements.txt
├── backend/
│   ├── main.py
│   ├── url_analyzer.py
│   ├── osint_analyzer.py
│   ├── ml_predictor.py
│   ├── risk_score.py
│   └── ai_explanation.py
├── frontend/
│   ├── index.html
│   ├── style.css
│   └── script.js
├── models/
└── data/
```

## Academic note about the ML model

The bundled Random Forest is an educational URL-feature model trained on generated feature distributions so that the project runs immediately without downloading a dataset. For a research-grade evaluation, replace it with a model trained and validated on a cited phishing dataset and report accuracy, precision, recall, F1-score, and confusion matrix.


## Reference-style implementation note

The user experience is inspired by the public Cybersecurity Threat Simulation Lab structure: dashboard + safe educational modules. This project is independently implemented and extends that concept with a FastAPI-based phishing investigator, passive OSINT, ML risk prediction, risk scoring, explanations, and optional threat-intelligence lookup.

### Synopsis mapping

- Cybersecurity Simulation -> implemented
- Phishing & OSINT Investigation -> implemented
- ML-Based Phishing Detection -> implemented
- Risk Score / Low-Medium-High Verdict -> implemented
- AI-style Explanation & Recommendation -> implemented
- Threat Intelligence -> optional VirusTotal integration
- Final Dashboard / Quiz / Certificate -> implemented
