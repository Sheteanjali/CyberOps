# CyberLab AI — Advanced Module Integration

## What this package contains

5 backend API routers, 5 backend services, 5 frontend JS modules, SQLite persistence models, and 3 starter tests. **These are new-module implementations, not replacements for your existing CyberLab dashboard, phishing models, CyberBox or 110 labs.**

## Installation

1. **Back up your project first.** Copy the files into the matching folders, preserving the paths. Review any nonempty files before overwriting them.
2. Ensure `backend/models/__init__.py` exists. This is a NEW package and is different from the project-root `models/` directory holding `phishing_model.joblib`.
3. Install: `python -m pip install "sqlalchemy>=2.0,<3" "fastapi>=0.100" "pydantic>=2" pytest httpx`.
4. From the project root, initialize tables: `python -c "from backend.database import init_db; init_db(); print('DB OK')"`.
5. Your uploaded `backend/main.py` already includes the SIEM router. **Do not add it twice.** Add the four missing routers to `backend/main.py` after `app = FastAPI(...)` and before startup finishes:

```python
from .api.attack_chain import router as attack_chain_router
from .api.osint_graph import router as osint_graph_router
from .api.digital_twin import router as digital_twin_router
from .api.soc_copilot import router as soc_copilot_router

app.include_router(attack_chain_router)
app.include_router(osint_graph_router)
app.include_router(digital_twin_router)
app.include_router(soc_copilot_router)
```

6. Add these scripts to `frontend/advanced.html` **once**, immediately before `</body>` (or load them through the existing script loader):

```html
<script src="/static/js/siem.js" defer></script>
<script src="/static/js/attack_chain.js" defer></script>
<script src="/static/js/osint_graph.js" defer></script>
<script src="/static/js/digital_twin.js" defer></script>
<script src="/static/js/soc_copilot.js" defer></script>
```

7. Wire into existing UI containers without changing its design. Examples:

```js
CyberLabSIEM.mount(document.querySelector('#your-siem-container'));
CyberLabDigitalTwin.mount(document.querySelector('#your-twin-container'));
// A real SIEM case UUID is required for these three:
CyberLabAttackChain.mount(document.querySelector('#your-chain-container'), caseId);
CyberLabOSINTGraph.mount(document.querySelector('#your-intelligence-container'), caseId);
CyberLabSOCCopilot.mount(document.querySelector('#your-copilot-container'), caseId);
```

**Important:** `#your-...-container` are placeholders, NOT verified IDs in your existing HTML. Do not paste these calls until you choose the actual elements/navigation. The uploaded main.py contains its own legacy case engine. These new case IDs are separate; the routes above work with SIEM cases only. Reconciliation with the legacy case engine is a later integration task.

## API smoke test

Start with your existing `RUN_PROJECT.bat`, then open `/docs` and test:

- `POST /api/siem/demo/seed` (synthetic data only)
- `GET /api/siem/stats`
- `GET /api/siem/events`
- `GET /api/siem/alerts`
- `GET /api/siem/cases` (copy a case UUID)
- `GET /api/cases/{case_id}/chain`
- `GET /api/intelligence/{case_id}/graph`
- `POST /api/copilot/ask` with `{ "case_id": "<SIEM case UUID>", "question": "What happened?" }`
- `POST /api/twin/sessions` with `{ "name": "Demo" }`
- `GET /api/twin/{session_id}/state`
- `POST /api/twin/{session_id}/actions` with `{ "asset_id": "workstation", "action": "isolate" }`

Run tests from project root: `python -m pytest tests/test_siem.py tests/test_attack_chain.py tests/test_digital_twin.py -q`.

## Scope and limits

- All seeded activity is synthetic. The digital twin only changes simulated state.
- The intelligence graph visualizes indicators observed in SIEM logs; it does not make external OSINT requests. Your existing phishing OSINT engine remains separate.
- The copilot uses a deterministic evidence summary, **not** a hosted LLM. It does not execute containment actions.
- The Attack Chain shows heuristic associations, not proven causality.
- SQLAlchemy `create_all()` creates missing tables but does not migrate existing tables. Back up any existing `cyberlab.db` before applying schema changes.
- The included frontend modules are functional DOM widgets but need actual HTML container/navigation wiring in your existing advanced.html. No claims of full end-to-end integration without testing in your project.
