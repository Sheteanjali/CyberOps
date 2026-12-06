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

## Optional SOC Copilot LLM

The SOC Copilot is evidence-grounded and works deterministically without an external provider. To enable optional generative analysis, configure one of:

- OpenAI-compatible API: set `OPENAI_API_KEY`, optionally `OPENAI_BASE_URL`, and `CYBERLAB_LLM_MODEL`.
- Local Ollama: set `CYBERLAB_OLLAMA_MODEL` (for example `llama3`) and optionally `CYBERLAB_OLLAMA_HOST`.

Then select **Optional configured LLM** in the Copilot panel. The provider is called only after the case evidence is collected, and responses are returned as structured findings plus analyst-verification steps. Missing configuration or provider failures gracefully fall back to deterministic evidence analysis. LLM output is advisory, is not a confirmed finding, and does not execute containment or response actions.

## Unified cases, phishing evidence, and migration

The operational case store is the SQLAlchemy-backed database at `backend/data/cyberlab.db` (or `CYBERLAB_DATABASE_URL` when configured). Phishing analysis creates a case and stores its result as evidence; the related SIEM event and alert use that same case ID. The analysis-derived event is labelled as derived data, not as a raw source log. Open **Advanced SOC → Cases** to view the unified case context, or use the **Investigate** link from a case or SIEM alert to open it in the Copilot workflow.

On database initialization, legacy cases are imported from `data/cases.sqlite3` (or the path set with `CYBERLAB_CASE_DB`). The importer opens the source read-only, preserves case IDs and timestamps, normalizes existing JSON evidence into evidence records without deleting the original case data, and records source fingerprints so repeat imports are idempotent. Existing SIEM events are directly linked to a case only when their associated alerts agree on one case; ambiguous associations are not guessed. If a legacy ID already exists in the canonical store with different or unmarked data, initialization stops with an explicit conflict rather than overwriting either case. Keep a restorable backup of both SQLite databases before first startup after upgrading.

The relevant APIs are `GET /api/cases`, `GET /api/cases/{case_id}`, and `GET /api/cases/{case_id}/context`. The context endpoint is assembled from persisted case-linked records; absent source timestamps or evidence are represented as missing rather than inferred. External OSINT and LLM results are only present when available from their configured providers.

## Unified application navigation

The routes `/`, `/advanced`, and `/research` now serve one shared application shell with navigation for Overview, Detection & Alerts, Cases & Investigation, Threat Intelligence, Response & Cyber Range, and Learning Academy. Existing practical-learning and SOC pages are retained as same-origin embedded workspaces for their existing views; the Learning Academy navigation opens its independent education platform instead. Research remains available under Detection & Alerts. Simulation and research data remain clearly distinguished from live production security activity.

## Independent CyberLab Academy

The **Learning Academy** navigation opens the separate `/static/academy.html` education platform rather than embedding SOC or command-lab screens. Its ten progressive levels contain 20 plain-language lessons with definitions, examples, interactive concept flows, comparison cards, matching activities, knowledge checks, explanations, bookmarks, a glossary, and a continue-learning path. Lesson completion is saved only after answering and submitting the lesson check. Progress, best scores, quiz attempts, bookmarks, and the last lesson are stored in that browser's local storage; they are not synced to an account or backend. The pre-existing practical-lab curriculum and APIs remain untouched and are not used by the Academy.

## Phase 6 controlled incident response

The case workspace supports a defensive response plan linked to an open case and, optionally, one of its linked alerts. The existing SOC Copilot can provide a case-aware explanation when configured; without it, recommendations use a deterministic fallback. Plans require an analyst approval label before execution, and the label is explicitly not authenticated. The allowlisted actions only write a `SIMULATION_ONLY` result to the existing case response history and timeline; they do not change endpoints, accounts, files, firewalls, or networks. Simulation verification and a documented plan/case closure are recorded in the same workflow.

The API is available under `POST/GET /api/cases/{case_id}/response-plans` and `GET /api/response-plans/{plan_id}`, with `POST` actions at `/approve`, `/reject`, `/execute`, `/verify`, and `/close`. No new database table or migration is required. This is a controlled workflow simulation, not live incident response, authenticated approval, or proof that real systems are protected.

## Phase 3 alert triage

The SIEM API now exposes persisted alert detail and filtering by status, severity, detection source, case and event. Supported actions are acknowledge, assignment labels, escalation, resolution with a reason, case linking and case creation. Assignment is a non-authenticated workflow label; authentication is not implemented. Alert lifecycle entries are stored in the existing alert history and advanced audit table.

The `/api/analyze` endpoint accepts `external_enrichment_consent`. External DNS/RDAP/TLS/threat-intelligence enrichment is not performed unless it is true. URL lexical and trained-model analysis remains available separately. Private, loopback, reserved, link-local and multicast destinations are rejected. Existing model probabilities are preserved without automatic overrides. Known reserved domains such as `example.com` and `example.org` require analyst review because the current Random Forest can return a false-positive phishing probability.

## Phase 3.1 phishing-analysis alert policy

The Random Forest maps class `0` to Legitimate and class `1` to Phishing. Its `predict_proba` output is a model score, not a calibrated probability of real-world maliciousness; the displayed Likely Benign / Suspicious / Likely Phishing labels use the model's existing 40% and 70% cutoffs. The hybrid risk score combines 60% non-ML evidence points and 40% model output, so that score is also not used alone to create or assign severity to a phishing-analysis alert.

The event and full model/risk results are retained whether or not an alert is raised. `PHISH-ANALYSIS-001` creates an alert only when one of these conditions is met:

- An available threat-intelligence lookup reports at least one malicious engine: Low for 1–4 reports, Medium for 5 or more.
- An available lookup reports suspicious engines and at least one non-model evidence family is present: Low.
- At least two non-model evidence families contribute at least 30 points: Low.

Otherwise the event is retained with a `no_alert` decision. Model labels—including Likely Phishing and Suspicious—and the hybrid risk score alone do not qualify. This rule does not automatically assign High severity; analysts may triage or escalate through the existing lifecycle. Evidence-family thresholds are deterministic heuristics, not externally validated criteria or statistical independence claims. VirusTotal results remain provider-reported findings and require analyst verification.

Alert evidence records the decision, reason, rule reference, source category, event/analysis reference and timestamps. Existing synthetic records are preserved; their linked event payload is used to label them Synthetic/demo in the SIEM alert list and detail. Retries that reuse the same event ID or phishing evidence reference in the same case reuse the matching alert; distinct event or evidence references are not merged. `/api/analyze` also accepts an optional `Idempotency-Key` header (1-128 characters). Reusing a key for the same normalized URL returns the original persisted result and does not create another case, event or alert; reusing the key for a different normalized URL returns HTTP 409. A separately submitted `/api/analyze` request without a key creates a new analysis reference and is treated as a new investigation, even for the same URL.

The additive SQLite foundation includes nullable case-type and legacy-source fields, event source/ingest timestamps and metadata, normalized `case_evidence` and `case_timeline_entries` records, plus `case_response_history` and `case_reports` tables. Timeline entries preserve source timestamps separately from their database-recorded time and link only to records with an explicit, valid relationship. For pre-existing SIEM rows, the legacy `timestamp` value is retained as event time; because the historical ingest time was not stored, the migration records its own normalization time and labels that limitation in `source_metadata`. Legacy import runs and failures are recorded in `data_migration_runs`. Phase 6 uses `case_response_history` and `case_timeline_entries` for controlled simulation records; `case_reports` remains a schema foundation. Existing Digital Twin actions are not assigned to cases when no case link exists, and the migration log is not an immutable audit system. The legacy database remains read-only and is not deleted.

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

## SOC alert-correlation research

Open **Advanced SOC → Research** or visit `http://127.0.0.1:8000/research` to configure synthetic event volume, noise, scenario, severity, duplicate rate, random seed, repeat count, match threshold, and correlation-factor weights. The dashboard compares independent-alert, time-window, rule-based, and proposed weighted correlation. Proposed link explanations include observed host/user, indicator, source/destination, severity, repeated-fingerprint, relationship, sequence, and time evidence. Group details include event timelines, retained duplicate evidence, transparent synthetic priority factors, and a link to the existing SIEM Cases view; generated research groups are not persisted as operational cases.

The research engine reports one-to-one incident precision/recall/F1 and incident false-positive/false-negative counts alongside the original pairwise metrics, case-count and duplicate reduction, runtime, bootstrap intervals, paired statistical comparisons, and configurable robustness sweeps. Experiments save effective configuration, algorithm versions, random seeds, dataset fingerprints, and history. The `backend/research_*` modules contain generation, correlation, evaluation, statistics, and persistence logic; endpoints are in `backend/api/research.py`; focused tests are under `tests/test_research_*.py`.

Research API endpoints and metric definitions are documented in [RESEARCH_METHODOLOGY.md](./RESEARCH_METHODOLOGY.md). Research results are synthetic and are not a claim of production SOC performance. History is kept in `backend/research_experiment_history.json`, independently of the application's SQLite databases.

Install the test-only dependencies and run the automated suite from the project root with:

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```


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
