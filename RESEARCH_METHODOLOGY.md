# SOC Alert Correlation and Alert Fatigue Reduction

## Scope and safety

The SOC research module uses locally generated synthetic events and predefined incident labels. It does not collect production telemetry, contact external systems, or perform security actions. Synthetic research groups remain in the research experiment history; they are not inserted into the operational SQLite SIEM tables or presented as persisted cases. The investigation panel links to the existing Cases view for operational case management.

## Reproducibility and generated data

Each saved experiment receives a unique `experiment_id`. Its `run_id` fingerprints the complete effective configuration, engine and algorithm versions, and the per-repeat dataset fingerprints. Each repeat uses `seed + repeat_index`; every algorithm in a repeat receives the same event list. The generated dataset fingerprint is SHA-256 over the deterministically serialized event data, including its evaluation labels. The labels themselves are not correlation features.

Synthetic events are timestamped in UTC from a fixed starting time. A configured event volume is exact. The generator assigns `round(event_volume * noise_level)` independent noise events and uses the remainder for incident events. The incident portion is divided into groups of two to four events before duplicate replays are added. If there are fewer than two incident events, they are treated as noise. Event volume is limited to 20–2,000 by the API, noise level to 0–0.9, repeats to 1–30, and duplicate rate to 0–0.3. The default duplicate rate is 0.05 of the non-noise incident events, rounded to the nearest integer; if the remaining incident data cannot form at least one two-event incident, duplication is skipped. Duplicate replays retain the configured event volume and share an observable alert fingerprint with their source event.

Events include synthetic host/user, source/destination, severity, indicator, event type, sequence, and optional session or related-event evidence. Actor identifiers use the reserved `.invalid` domain. Event identifiers and indicator values are seeded random values rather than encodings of the ground-truth incident ID. The generator still deliberately creates within-incident overlap and incidental collisions so that false joins and misses can be measured.

Supported scenarios are `mixed`, `phishing`, `credential_compromise`, `lateral_movement`, `data_exfiltration`, and `ransomware_simulation`. Severity can be mixed or fixed to low, medium, high, or critical. The default mixed severity distribution weights are low 0.40, medium 0.30, high 0.20, and critical 0.10.

## Correlation algorithms

All methods return a complete partition of the input events. Correlated groups are candidate analyst groups, not confirmed incidents. Connected components make accepted pairwise links transitive. Ground-truth `incident_id` and noise labels are never read by the correlation functions.

1. **Independent alerts**: Every event is a separate workload group; this is the no-correlation baseline.
2. **Time-window baseline**: Link events that share a host and are within the configured time window. It does not require user or indicator agreement.
3. **Rule-based baseline**: Link events in the window only when they share a host and also share a user or indicator.
4. **Proposed weighted correlation**: Require a compatible scenario context and the configured time window, then score observed evidence. The score is `sum(weight_i * similarity_i) / sum(configured weights)`; a pair is linked when it meets the configured threshold. Similarity values range from zero to one:
   - host and user: exact normalized identifier match;
   - indicator: token-set Jaccard similarity;
   - source/destination: same endpoint or a source-to-destination flow match;
   - event type: exact type match;
   - severity: ordinal proximity across info/low/medium/high/critical;
   - relationship: an explicit related-event reference or shared session/process/connection/flow/correlation identifier;
   - frequency: identical alert fingerprint, representing a repeated alert signature;
   - sequence: adjacent sequence indices in the same scenario context and chronological order;
   - time: `max(0, 1 - delta_minutes / window_minutes)` inside the allowed window (1 for same-time events when the window is zero).

Default proposed weights are host 0.16, user 0.10, indicator 0.18, source/destination 0.12, event type 0.06, severity 0.03, relationship 0.12, frequency 0.08, sequence 0.08, and time 0.07. Weights can be changed through the API and Advanced SOC controls; they are normalized by their total. The legacy `identity_weights` API parameter remains supported for older callers. Every stored evidence link reports the accepted pair, factor values, weighted contributions, score, and textual reason. A score is a heuristic association measure, not a calibrated probability.

Evidence explanations are capped at 10,000 stored links per experiment payload to bound history size. Aggregate link counts and scores are still computed from all accepted links, and truncation is identified in the result. The JSON export retains the complete event index and all stored edge details.

## Evaluation formulas

Let a positive pair be two events assigned to the same ground-truth incident, and a predicted positive pair be two events placed in the same predicted group.

- **Pairwise precision** = TP / (TP + FP), with zero returned when there are no predicted pairs.
- **Pairwise recall** = TP / (TP + FN), with zero returned when there are no ground-truth pairs.
- **Pairwise F1** = 2 × precision × recall / (precision + recall), with zero returned when both inputs are zero.
- **Pairwise false-positive rate** = FP / (all possible event pairs − ground-truth positive pairs). This is a pairwise grouping rate, not an alert classification rate.
- **Incident matching**: A predicted group can match a ground-truth incident when it contains at least two of that incident's events and covers at least the configured fraction of the ground-truth incident (default 0.50). Candidate matches are assigned using a deterministic maximum-cardinality one-to-one bipartite matching; an incident and a predicted group can each be used at most once.
- **Incident precision** = matched predicted groups / all predicted groups. Unmatched predicted groups are incident false positives.
- **Incident recall** = matched ground-truth incidents / all ground-truth incidents. Unmatched ground-truth incidents are incident false negatives; missed incident rate = false negatives / ground-truth incidents.
- **Incident F1** uses the incident precision and recall formulas above. The existing `precision`, `recall`, and `f1` keys remain pairwise aliases for API compatibility; explicit `incident_*` and `pairwise_*` keys are provided. The dashboard and reports label both levels.
- **Case-count reduction (%)** = `100 * (1 - predicted group count / raw alert count)`. It measures group count, not analyst time saved.
- **Duplicate-alert reduction (%)** = `100 * repeated fingerprints collapsed within predicted groups / raw alert count`. This is algorithm-specific: identical fingerprints in separate groups are not suppressed. Duplicate events remain in the event timeline and evidence links.
- **Processing time (ms)** is measured around the correlation call only using a local monotonic clock. Generation, metric computation, explanation serialization, persistence, and report creation are excluded.

The experiment returns counts, per-repeat metrics, incident false positives/negatives, per-algorithm unique/suppressed alert counts, dataset-level duplicate counts, and confidence intervals. The group investigation view includes event timelines, duplicate signatures, link evidence, and a transparent priority score. The priority heuristic combines maximum event severity (mapped to 0/25/50/75/100), unique alert volume (saturates at five), indicator relevance (100 for a repeated indicator, 25 for a single observed indicator, otherwise zero), mean accepted-link score, presence of relationship evidence, and presence of sequence evidence. Default weights are 35%, 15%, 15%, 20%, 10%, and 5%, respectively. Weights can be configured; the fixed bands are low (<35), medium (35–59.99), high (60–79.99), and critical (80–100). The score is not a probability, validated risk estimate, or incident confirmation.

## Statistical analysis

Each algorithm's reported metric mean is computed across repeated datasets. A 95% percentile bootstrap interval is computed from repeat-level values using 2,000 deterministic resamples. Comparisons are paired because algorithms see the same seeded dataset on each repeat. For every algorithm pair and requested incident, pairwise, false-positive, reduction, and runtime metric, the output reports the mean difference (algorithm B minus A), a bootstrap interval for that difference, Cohen's dz (mean paired difference divided by the sample standard deviation of paired differences), and a two-sided paired sign-flip permutation p-value. The sign-flip test is enumerated exactly for up to 16 pairs and uses 2,000 seeded Monte Carlo sign flips for larger samples.

P-values are unadjusted across the many algorithm/metric comparisons. Statistical significance should not be claimed from a single p-value or a small number of repeats. Cohen's dz is undefined when paired differences have zero sample standard deviation and is reported as null. Processing-time intervals are descriptive and hardware/load dependent.

## Robustness and sensitivity

The sweep endpoint evaluates a Cartesian product of selected event volumes, noise levels, scenarios, time windows, and proposed similarity thresholds. A sweep is capped at 50 parameter combinations and an estimated 500,000 repeated events. Correlation/priority weights, duplicate rate, and incident-match threshold are held at the selected values for each sweep. All configurations use the specified base seed and repeat count. Results represent only the submitted grid; they do not justify extrapolation to untested conditions.

## API and outputs

- `GET /api/research/health`
- `GET /api/research/experiments` and `GET /api/research/catalog`
- `POST /api/research/soc-correlation/run`
- `POST /api/research/soc-correlation/sweep`
- `GET /api/research/soc-correlation/history`
- `GET /api/research/soc-correlation/export/{experiment_id}?format=json|csv|report`

The existing Advanced SOC research page includes experiment controls, configurable correlation weights, algorithm comparison tables, incident and pairwise metrics, confidence intervals, paired statistical results, an SVG graph, robustness sweeps, experiment history, and JSON/CSV/Markdown downloads. A group investigation panel shows first-repeat synthetic timelines, duplicate fingerprints, accepted edge explanations, and priority factors. It links to the existing Cases view but does not create database cases for generated research events. Sweep results store aggregate measurements and do not include event-level drill-down.

Experiment history is stored in `backend/research_experiment_history.json`; this file is separate from application SQLite databases. Each single comparison stores a status, effective configuration, random seeds, dataset fingerprints, algorithm versions, all repeat-level metric values, and group-level details for the first repeat.

## Limitations

- Results are based on synthetic scenarios, not a validated or representative production SOC dataset.
- Synthetic event patterns, incident labels, severities, sequences, and identity overlaps are simplified and may favor or disadvantage particular rules.
- Incident match coverage and minimum overlap are explicit research conventions, not universal SOC definitions.
- Pairwise and incident metrics do not measure analyst workload, operational alert fatigue, case quality, or downstream response outcomes.
- Alert reduction counts groups, not work effort or severity-weighted analyst minutes; duplicate reduction uses generated fingerprints.
- Heuristic correlation and priority scores are not calibrated probabilities.
- Runtime measurements vary by machine, interpreter, and system load.
- Bootstrap intervals and permutation p-values have limited interpretation with very few repeats, and no multiple-comparison correction is applied.
- No claim of production effectiveness, causal improvement, or real-world detection coverage should be inferred.
