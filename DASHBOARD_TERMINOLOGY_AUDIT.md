# Dashboard Terminology Audit

## Scope

This audit covers visible text in `frontend/unified.html`, `frontend/unified.js`, `frontend/advanced.html`, `frontend/index.html`, `frontend/script.js`, `frontend/academy.html`, `frontend/academy.js`, and related CSS labels. Recommendations do not require API or database renaming.

## Recommended overall title

**Recommended title:** CyberLab Investigation and Training Platform

**Recommended subtitle:** URL detection, SIEM-style event analysis, case investigation, evidence custody, controlled response simulation, research experiments and cybersecurity education

This title accurately covers the implemented platform while avoiding unsupported claims of live SOC operations or real incident automation.

## Terminology table

| Current visible name | Recommended name | Actual functionality | Reason for change | Implementation status |
|---|---|---|---|---|
| CyberLab AI | CyberLab Investigation and Training Platform | Mixed detection, investigation, simulation and learning platform | “AI” is not accurate for every module; deterministic Copilot fallback exists but external LLM is optional | PARTIALLY IMPLEMENTED |
| Security workspace | Investigation and training workspace | Unified shell across operational and education views | More precise about the actual scope | IMPLEMENTED AND RUNTIME VERIFIED |
| Overview | Security Overview | Stored event/alert/case summary | Existing heading is concise but should identify it as stored/synthetic data | IMPLEMENTED AND RUNTIME VERIFIED |
| Security overview | Security Overview | Stored dashboard metrics | Capitalization/style consistency | IMPLEMENTED AND RUNTIME VERIFIED |
| Detection & alerts | Detection and Alerts | URL analysis and SIEM alert data | Ampersands are less clear in formal navigation | IMPLEMENTED AND RUNTIME VERIFIED |
| Cases & investigation | Cases and Investigations | Shared case/workspace APIs | Clearer formal terminology | IMPLEMENTED AND RUNTIME VERIFIED |
| Threat intelligence | Threat Intelligence and OSINT | OSINT graph and provider-backed lookups | Names actual methods rather than a vague broad domain | PARTIALLY IMPLEMENTED |
| Response & cyber range | Controlled Response and Cyber Range | Simulation-only response plans and synthetic range | Clearly says real response is not performed | SIMULATION ONLY |
| Learning academy | Cybersecurity Learning Center | Independent static learning curriculum | Matches the requested user-facing education concept | IMPLEMENTED AND RUNTIME VERIFIED |
| Learning academy | Cybersecurity Learning Center | Ten levels and browser-local progress | Avoid “academy” ambiguity and signal a standalone education workspace | IMPLEMENTED AND RUNTIME VERIFIED |
| AI / OSINT analysis | URL and OSINT Investigation | URL features, ML, DNS/TLS and optional provider results | It contains AI-style ML, but external LLM is not guaranteed | PARTIALLY IMPLEMENTED |
| AI / SOC Copilot | SOC Investigation Assistant | Deterministic evidence-grounded assistant with optional LLM | “AI” may imply a real LLM call; the fallback is deterministic | PARTIALLY IMPLEMENTED |
| SOC Copilot | SOC Investigation Assistant | Evidence-grounded case summary and investigation prompts | More accurate if no configured LLM is present | PARTIALLY IMPLEMENTED |
| Security Dashboard | Stored Security Overview | Dashboard cards backed by SIEM and case APIs | “Security Dashboard” is vague and may imply real telemetry | IMPLEMENTED AND RUNTIME VERIFIED |
| Total Events | Stored Security Events | Count of persisted events | Distinguishes stored data from live ingestion | IMPLEMENTED AND RUNTIME VERIFIED |
| Active Alerts | Open Alerts | Alerts not resolved/closed | Standard alert terminology | IMPLEMENTED AND RUNTIME VERIFIED |
| Open Cases | Open Investigation Cases | Count of persisted cases | Avoid ambiguity with closed, resolved or legacy cases | IMPLEMENTED AND RUNTIME VERIFIED |
| High Risk Events | High/Critical Risk Events | Count of events in high/critical severity buckets | Explicitly states both levels | IMPLEMENTED AND RUNTIME VERIFIED |
| SIEM Monitoring | SIEM-style Event Monitoring | Event and alert storage/query UI | The platform does not integrate a production SIEM | PARTIALLY IMPLEMENTED |
| Threat Hunting | Evidence Search and Hunt | Rule-based filtering and SIEM event search | “Hunt” is valid but more precise with stored evidence | IMPLEMENTED AND RUNTIME VERIFIED |
| Investigate Cases | Open Case Workspace | Navigate to case management | Clearer action | IMPLEMENTED AND RUNTIME VERIFIED |
| OSINT Analysis | Case and Indicator OSINT | Indicator graph and OSINT functions | Avoids implying an external global intelligence feed | PARTIALLY IMPLEMENTED |
| Cyber Range | Controlled Cyber Range | Synthetic scenarios and defensive decisions | Clearly denotes no real-world range operations | SIMULATION ONLY |
| Digital Twin | Synthetic Environment Simulator | Persistent synthetic session and defensive actions | “Digital Twin” can imply a live replica | SIMULATION ONLY |
| Dynamic Cyber Range | Controlled Scenario Cyber Range | Synthetic incident scenarios, evidence and experiments | “Dynamic” is too vague | SIMULATION ONLY |
| CyberLab AttackBox | Isolated Training Session | Backend-authoritative mock terminal/training session | Existing commands may execute only inside mock lab logic | SIMULATION ONLY |
| Kali CyberLab | Synthetic Kali-style Training Environment | Mock terminal labels and lab commands | Do not imply an actual Kali operating system or host | SIMULATION ONLY |
| Run | Execute Training Command | Validated command in a mock lab session | Standardize “Run” where no real operation occurs | SIMULATION ONLY |
| Practical Labs | Guided Defensive Learning Scenarios | Mock/educational learning content | “Practical” is acceptable only if explicitly isolated | SIMULATION ONLY |
| Generate Demo Events | Generate Synthetic Demo Events | Creates synthetic SIEM events | Prevents mistaken interpretation of real telemetry | SIMULATION ONLY |
| Load Synthetic Demo | Load Synthetic Demo Data | Loads demo SIEM records | Clear and accurate | SIMULATION ONLY |
| Research | Synthetic Security Research | Experiment catalog, generated data and correlation | Existing research operates on synthetic data | SIMULATION ONLY |
| Research Dashboard | Synthetic Research Dashboard | Experiment configuration and history | Avoids claiming real-world research infrastructure | SIMULATION ONLY |
| SOC Alert Correlation Experiment | Synthetic SOC Alert Correlation Study | Correlation algorithms tested against generated events | “Experiment” is not misleading if synthetic is prominent | SIMULATION ONLY |
| Investigation Reports | Investigation Report Export | Generated case/report output | “Report” should not imply real compliance/admissibility | IMPLEMENTED AND RUNTIME VERIFIED |
| Generate Report | Generate Investigation Report | Creates report content from stored case context | Add source/synthetic qualification | IMPLEMENTED AND RUNTIME VERIFIED |
| Chain of Custody | Evidence Chain of Custody | Hash-linked custody record history | “Chain” already clear; qualify as application-level | IMPLEMENTED AND RUNTIME VERIFIED |
| SHA-256 | Evidence SHA-256 Verification | Hash actual stored bytes | “SHA-256” is useful and standard | IMPLEMENTED AND RUNTIME VERIFIED |
| Integrity Verified | File Integrity Verified | Calculated hash matches registered hash | “Integrity” must refer to file hash, not legal integrity | IMPLEMENTED AND RUNTIME VERIFIED |
| Unverified analyst label | Unverified Analyst Identity Label | Free-text actor label only | Already accurate; keep on approval/history UI | NOT APPLICABLE |
| Approved | Approval Recorded | Analyst-label approval in database | No authenticated analyst approval | PARTIALLY IMPLEMENTED |
| Execute | Execute Controlled Simulation | Starts simulation-only response | Must never say real execute or contain | SIMULATION ONLY |
| Passed | Simulated Verification Passed | Verification of the synthetic result | Distinguish from real containment verification | SIMULATION ONLY |
| Failed | Simulated Verification Failed | Synthetic result mismatch or forced failure | Standard status | SIMULATION ONLY |
| Closed | Case Closed | Case status update | Fine as a workflow status | IMPLEMENTED AND RUNTIME VERIFIED |
| Advanced | Advanced Scenario | Advanced-range or defensive scenario | “Advanced” is vague | SIMULATION ONLY |
| Tools | Security Training Modules | Tool groups in legacy learning page | “Tools” does not communicate actual learning purpose | PARTIALLY IMPLEMENTED |
| Engine | Analysis Service | Internal service implementation | Backend/internal term, not a dashboard label | NOT APPLICABLE |
| Module 1 | Cybersecurity Fundamentals | First Academy level | Module-number terminology is vague | IMPLEMENTED AND RUNTIME VERIFIED |
| Console | Interactive Training Interface | Legacy training workspace | “Console” can imply shell access | SIMULATION ONLY |
| Workspace | Investigation Workspace | Main section shell | Fine when combined with a specific operation name | IMPLEMENTED AND RUNTIME VERIFIED |

## Complete navigation structure

Recommended:

1. Security Overview
2. Detection and Alerts
   - URL and Model Analysis
   - SIEM-style Event Monitoring
   - Stored Alert Triage
   - Evidence Search and Hunt
3. Cases and Investigations
   - Investigation Case List
   - Case Timeline and Evidence
   - Chain of Custody
   - SOC Investigation Assistant
   - Investigation Reports
4. Threat Intelligence and OSINT
   - Indicator Search
   - OSINT Relationship Graph
   - Provider Configuration Status
5. Controlled Simulations
   - Synthetic Environment Simulator
   - Controlled Scenario Cyber Range
   - Isolated Training Sessions
   - Simulated Response Plans
6. Synthetic Research
   - Alert Correlation Studies
   - Detector Experiments
   - Experiment History
7. Cybersecurity Learning Center
   - Curriculum
   - Module Lessons
   - Knowledge Checks
   - Glossary
   - Saved Lessons
   - Learning Progress

This should keep education visually and semantically separate from operations.

## Recommended card and metric names

| Generic metric | Recommended metric |
|---|---|
| Total Events | Stored Security Events |
| Active Alerts | Open Alerts |
| Open Cases | Open Investigation Cases |
| High Risk Events | High/Critical Stored Events |
| Users | Users with a persisted analyst label |
| Risk | Deterministic or synthetic risk indicator |
| Confidence | Model confidence or heuristic confidence |
| Lab completion | Training scenario completion |
| AI score | ML/model score or deterministic score; do not call it AI unless an LLM ran |

## Recommended buttons and actions

- “Analyze URL” instead of “Analyze a URL” where a URL field is present.
- “Create Investigation Case”.
- “Acknowledge Alert”.
- “Assign Unverified Analyst Label”.
- “Escalate Alert”.
- “Resolve Alert”.
- “Register Evidence Reference”.
- “Upload Evidence File”.
- “Verify File Integrity”.
- “View Custody Chain”.
- “Record Handling Activity”.
- “Create Response Plan”.
- “Record Approval”.
- “Record Rejection”.
- “Execute Controlled Simulation”.
- “Verify Simulated Outcome”.
- “Close Investigation Case”.
- “Ask Deterministic Investigation Assistant”.
- “Ask Configured LLM” only when an LLM is configured and runtime available.
- “Run Synthetic Experiment”.
- “Start Scenario Simulation”.
- “Start with Fundamentals” for learning.

## Consistent status terminology

Use:

- Alert: New, Acknowledged, Under Investigation, Escalated, Resolved.
- Case: Open, In Progress, Pending, Resolved, Closed.
- Evidence: Registered, Published, Verified, Integrity Mismatch, Unavailable.
- Custody: Verified, Chain Count Mismatch, Record Modified, Record Missing.
- Response: Proposed, Approved, Rejected, Executing, Executed, Verified, Failed, Closed.
- Verification: Passed, Failed, Not Verified.
- AI/LLM: Deterministic Analysis, LLM Generated, Fallback Analysis, Provider Unavailable.

## Confusing, duplicate or misleading terms

- “AI” is used beside analysis, labs and Copilot even when no LLM call occurred.
- “Security Dashboard” could imply live production telemetry, although the browser displayed stored or empty data.
- “Open Cases” and “Open Cases 11” combine legacy and modern case sources.
- “Advanced” is used for both an advanced HTML shell, range, and API module without one clear meaning.
- “Learning academy” in the shell is independent of the legacy “Learning Modules” picker, creating two learning architectures.
- “CyberLab AI” includes AttackBox, range, and mock learning names that are not live operational systems.
- “Demo”, “mock”, “synthetic”, “simulation”, and “test” must not be hidden behind “Run”, “Monitor”, “Investigate” or “Contain”.

## Incomplete and simulation-only feature naming

Names that must not be used:

- Live SOC
- Real-Time SOC
- Real incident response
- Endpoint isolation
- Account disablement
- Firewall blocking
- Live malware detection
- Forensic-grade chain
- Authenticated analyst
- AI fine-tuned model
- Live threat intelligence feed
- Production SIEM
- Deployed Digital Twin

Approved naming for current scope:

- Stored SIEM-style events
- Deterministic investigation assistant
- Optional external LLM assistance
- Application-level evidence custody
- Simulated endpoint isolation
- Simulated containment
- Synthetic Digital Twin
- Synthetic training range
- Browser-local Learning Academy progress

## Names that should remain

- URL and phishing analysis
- SIEM-style event monitoring
- Investigation case
- Evidence
- Chain of custody
- Stored timeline
- OSINT indicator graph
- Cybersecurity Learning Center
- Knowledge check
- Glossary
- Controlled response plan

## Naming changes with highest presentation priority

1. Replace “CyberLab AI” with a title that describes the platform as a training and investigation platform.
2. Prefix every Digital Twin, range, AttackBox, demo, and incident-response execution label with “Synthetic” or “Simulation”.
3. Rename “SOC Copilot” to “SOC Investigation Assistant” until a configured LLM is actually runtime-verified.
4. Replace “Security Dashboard” with “Stored Security Overview” or “Security Investigation Overview”.
5. Rename “SIEM Monitoring” to “SIEM-style Event Monitoring”.
6. Rename “Advanced” and “Tools” to specific feature names.
7. Clearly label legacy 110-lab content as “Legacy Training Modules” if it remains in the navigation.
8. Remove/replace “AI / OSINT Analysis” until the external provider and model behavior are visible and accurate.
