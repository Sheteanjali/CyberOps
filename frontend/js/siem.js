
/**
 * CyberLab AI - Advanced SIEM Dashboard
 * File: frontend/js/siem.js
 *
 * Backend:
 * POST /api/siem/ingest
 * GET  /api/siem/events
 * GET  /api/siem/hunt
 * POST /api/siem/hunt
 * GET  /api/siem/alerts
 * GET  /api/siem/cases
 * GET  /api/siem/stats
 * GET  /api/siem/rules
 * POST /api/siem/demo/seed
 *
 * Additional investigation integrations:
 * GET  /api/cases/{case_id}/chain
 * GET  /api/intelligence/{case_id}/graph
 * POST /api/copilot/ask
 *
 * Uses actual backend records.
 * Does not fabricate alerts, events, or case evidence.
 */

(() => {
    "use strict";

    // ========================================================
    // CONFIGURATION
    // ========================================================

    const CONFIG = {
        apiBase: "/api/siem",
        timeout: 20000,
        refreshInterval: 15000,
        defaultLimit: 100,
        maxLimit: 500,
        maxDisplayRows: 300,
    };

    const STATE = {
        initialized: false,
        loading: false,
        autoRefresh: false,
        refreshTimer: null,
        activeTab: "events",

        events: [],
        alerts: [],
        cases: [],
        rules: [],
        stats: {},

        selectedEvent: null,
        selectedAlert: null,
        selectedCase: null,

        eventSearch: "",
        eventType: "",
        sourceIP: "",

        huntQuery: "",
        huntResults: [],

        lastUpdated: null,
        requestController: null,
        loadVersion: 0,
    };

    // ========================================================
    // DOM HELPERS
    // ========================================================

    const $ = (id) => document.getElementById(id);

    function el(tag, className = "", value = null) {
        const node = document.createElement(tag);

        if (className) {
            node.className = className;
        }

        if (value !== null && value !== undefined) {
            node.textContent = String(value);
        }

        return node;
    }

    function clear(target) {
        if (target) {
            target.replaceChildren();
        }
    }

    function setText(id, value) {
        const target = $(id);

        if (target) {
            target.textContent = String(value);
        }
    }

    function safe(value, fallback = "—") {
        if (value === null || value === undefined) {
            return fallback;
        }

        return String(value);
    }

    function formatDate(value) {
        if (!value) return "Unknown";

        const date = new Date(value);

        if (Number.isNaN(date.getTime())) {
            return String(value);
        }

        return date.toLocaleString();
    }

    function showMessage(message, type = "info") {
        const target = $("siem-message");

        if (!target) return;

        target.textContent = message;
        target.dataset.type = type;
    }

    function formatJSON(value) {
        try {
            return JSON.stringify(value, null, 2);
        } catch {
            return String(value);
        }
    }

    function getId(record) {
        return String(
            record?.id ??
            record?.event_id ??
            record?.alert_id ??
            record?.case_id ??
            ""
        );
    }

    function normalizeList(result, keys = []) {
        if (Array.isArray(result)) {
            return result;
        }

        if (!result || typeof result !== "object") {
            return [];
        }

        for (const key of keys) {
            if (Array.isArray(result[key])) {
                return result[key];
            }
        }

        return [];
    }

    function addDetail(container, label, value) {
        const row = el("div", "siem-detail-row");

        row.append(
            el("strong", "", `${label}: `),
            el("span", "", safe(value))
        );

        container.appendChild(row);
    }

    function createButton(label, handler, className = "") {
        const button = el(
            "button",
            className || "siem-button",
            label
        );

        button.type = "button";
        button.addEventListener("click", handler);

        return button;
    }

    // ========================================================
    // API CLIENT
    // ========================================================

    async function apiRequest(
        path,
        {
            method = "GET",
            body = undefined,
            params = null,
            signal = undefined,
        } = {}
    ) {
        const url = new URL(
            `${CONFIG.apiBase}${path}`,
            window.location.origin
        );

        if (params) {
            for (const [key, value] of Object.entries(params)) {
                if (
                    value !== null &&
                    value !== undefined &&
                    value !== ""
                ) {
                    url.searchParams.set(key, String(value));
                }
            }
        }

        const controller = new AbortController();

        const timeout = setTimeout(
            () => controller.abort(),
            CONFIG.timeout
        );

        const abortFromParent = () => controller.abort();

        if (signal) {
            if (signal.aborted) {
                controller.abort();
            } else {
                signal.addEventListener(
                    "abort",
                    abortFromParent,
                    { once: true }
                );
            }
        }

        try {
            const response = await fetch(url, {
                method,
                headers: {
                    Accept: "application/json",
                    ...(body !== undefined
                        ? {
                              "Content-Type":
                                  "application/json",
                          }
                        : {}),
                },
                body:
                    body !== undefined
                        ? JSON.stringify(body)
                        : undefined,
                signal: controller.signal,
            });

            let result = null;

            try {
                result = await response.json();
            } catch {
                // Empty response body.
            }

            if (!response.ok) {
                const detail = result?.detail;

                let errorMessage =
                    typeof detail === "string"
                        ? detail
                        : `HTTP ${response.status}`;

                if (Array.isArray(detail)) {
                    errorMessage = detail
                        .map(
                            (item) =>
                                item.msg || "Validation error"
                        )
                        .join("; ");
                }

                throw new Error(errorMessage);
            }

            return result;
        } catch (error) {
            if (error.name === "AbortError") {
                if (signal?.aborted) {
                    throw error;
                }

                throw new Error(
                    "Request timed out. Check backend connection."
                );
            }

            throw error;
        } finally {
            clearTimeout(timeout);

            if (signal) {
                signal.removeEventListener(
                    "abort",
                    abortFromParent
                );
            }
        }
    }

    // ========================================================
    // SIEM DATA FETCHING
    // ========================================================

    async function fetchEvents(signal) {
        const result = await apiRequest("/events", {
            params: {
                limit: CONFIG.defaultLimit,
                event_type: STATE.eventType,
                source_ip: STATE.sourceIP,
                q: STATE.eventSearch,
            },
            signal,
        });

        return normalizeList(result, [
            "events",
            "items",
            "results",
        ]);
    }

    async function fetchAlerts(signal) {
        const result = await apiRequest("/alerts", {
            params: {
                limit: CONFIG.defaultLimit,
            },
            signal,
        });

        return normalizeList(result, [
            "alerts",
            "items",
            "results",
        ]);
    }

    async function fetchCases(signal) {
        const result = await apiRequest("/cases", {
            params: {
                limit: CONFIG.defaultLimit,
            },
            signal,
        });

        return normalizeList(result, [
            "cases",
            "items",
            "results",
        ]);
    }

    async function fetchRules(signal) {
        const result = await apiRequest("/rules", {
            signal,
        });

        return normalizeList(result, [
            "rules",
            "items",
            "results",
        ]);
    }

    async function fetchStats(signal) {
        const result = await apiRequest("/stats", {
            signal,
        });

        return result && typeof result === "object"
            ? result
            : {};
    }

    // ========================================================
    // LOAD DASHBOARD
    // ========================================================

    async function loadDashboard(silent = false) {
        if (STATE.loading) return;

        STATE.loading = true;

        const version = ++STATE.loadVersion;

        const controller = new AbortController();
        STATE.requestController = controller;

        updateControls();

        if (!silent) {
            showMessage("Loading SIEM dashboard...");
        }

        try {
            const results = await Promise.allSettled([
                fetchEvents(controller.signal),
                fetchAlerts(controller.signal),
                fetchCases(controller.signal),
                fetchRules(controller.signal),
                fetchStats(controller.signal),
            ]);

            if (version !== STATE.loadVersion) {
                return;
            }

            const keys = [
                "events",
                "alerts",
                "cases",
                "rules",
                "stats",
            ];

            let successCount = 0;
            const errors = [];

            results.forEach((result, index) => {
                if (result.status === "fulfilled") {
                    STATE[keys[index]] = result.value;
                    successCount++;
                } else {
                    errors.push(
                        `${keys[index]}: ${
                            result.reason?.message ||
                            "Request failed"
                        }`
                    );
                }
            });

            STATE.lastUpdated = new Date();

            renderAll();

            if (errors.length) {
                showMessage(
                    `Loaded ${successCount}/5 data sources. ` +
                    errors.join(" | "),
                    "warning"
                );
            } else if (!silent) {
                showMessage(
                    "SIEM dashboard updated successfully.",
                    "success"
                );
            }

            setText(
                "siem-last-updated",
                formatDate(STATE.lastUpdated)
            );
        } catch (error) {
            if (error.name !== "AbortError") {
                showMessage(
                    error.message,
                    "error"
                );
            }
        } finally {
            if (version === STATE.loadVersion) {
                STATE.loading = false;
                STATE.requestController = null;
                updateControls();
            }
        }
    }

    // ========================================================
    // DASHBOARD STATISTICS
    // ========================================================

    function extractMetric(
        object,
        keys,
        fallback
    ) {
        for (const key of keys) {
            const value = object?.[key];

            if (
                typeof value === "number" &&
                Number.isFinite(value)
            ) {
                return value;
            }
        }

        return fallback;
    }

    function renderStats() {
        const stats = STATE.stats || {};

        const metrics = [
            {
                id: "siem-total-events",
                label: "Total Events",
                value: extractMetric(
                    stats,
                    ["total_events", "events", "event_count"],
                    STATE.events.length
                ),
            },
            {
                id: "siem-total-alerts",
                label: "Security Alerts",
                value: extractMetric(
                    stats,
                    ["total_alerts", "alerts", "alert_count"],
                    STATE.alerts.length
                ),
            },
            {
                id: "siem-total-cases",
                label: "Investigation Cases",
                value: extractMetric(
                    stats,
                    ["total_cases", "cases", "case_count"],
                    STATE.cases.length
                ),
            },
            {
                id: "siem-total-rules",
                label: "Detection Rules",
                value: STATE.rules.length,
            },
        ];

        metrics.forEach((metric) => {
            setText(metric.id, metric.value);
        });

        const container = $("siem-statistics");

        if (!container) return;

        clear(container);

        metrics.forEach((metric) => {
            const card = el(
                "div",
                "siem-stat-card"
            );

            card.append(
                el("strong", "", metric.value),
                el("span", "", metric.label)
            );

            container.appendChild(card);
        });
    }

    // ========================================================
    // EVENT TABLE
    // ========================================================

    function createTable(headers, records, rowBuilder) {
        const table = el("table", "siem-table");

        const thead = el("thead");
        const headingRow = el("tr");

        headers.forEach((header) => {
            headingRow.appendChild(
                el("th", "", header)
            );
        });

        thead.appendChild(headingRow);

        const tbody = el("tbody");

        records.forEach((record) => {
            tbody.appendChild(
                rowBuilder(record)
            );
        });

        table.append(thead, tbody);

        return table;
    }

    function cell(value) {
        return el("td", "", safe(value));
    }

    function renderEvents() {
        const container = $("siem-events");

        if (!container) return;

        clear(container);

        const records = STATE.events.slice(
            0,
            CONFIG.maxDisplayRows
        );

        if (!records.length) {
            container.appendChild(
                el(
                    "p",
                    "siem-empty",
                    "No SIEM events found."
                )
            );
            return;
        }

        const table = createTable(
            [
                "Timestamp",
                "Event Type",
                "Source IP",
                "Username",
                "Hostname",
                "Actions",
            ],
            records,
            (record) => {
                const row = el("tr");

                row.append(
                    cell(formatDate(record.timestamp)),
                    cell(record.event_type),
                    cell(record.source_ip),
                    cell(record.username),
                    cell(record.hostname)
                );

                const actionCell = el("td");

                actionCell.appendChild(
                    createButton(
                        "Inspect",
                        () => inspectEvent(record),
                        "siem-table-action"
                    )
                );

                row.appendChild(actionCell);

                return row;
            }
        );

        container.appendChild(table);
    }

    // ========================================================
    // EVENT INSPECTOR
    // ========================================================

    function inspectEvent(record) {
        STATE.selectedEvent = record;

        const container = $("siem-event-inspector");

        if (!container) return;

        clear(container);

        container.appendChild(
            el("h3", "", "Security Event Evidence")
        );

        addDetail(
            container,
            "Event ID",
            getId(record)
        );

        addDetail(
            container,
            "Timestamp",
            formatDate(record.timestamp)
        );

        addDetail(
            container,
            "Event Type",
            record.event_type
        );

        addDetail(
            container,
            "Source IP",
            record.source_ip
        );

        addDetail(
            container,
            "Username",
            record.username
        );

        addDetail(
            container,
            "Hostname",
            record.hostname
        );

        const heading = el(
            "h4",
            "",
            "Original Event Payload"
        );

        const pre = el(
            "pre",
            "siem-json",
            formatJSON(record)
        );

        container.append(heading, pre);
    }

    // ========================================================
    // ALERT TABLE
    // ========================================================

    function renderAlerts() {
        const container = $("siem-alerts");

        if (!container) return;

        clear(container);

        const records = STATE.alerts.slice(
            0,
            CONFIG.maxDisplayRows
        );

        if (!records.length) {
            container.appendChild(
                el(
                    "p",
                    "siem-empty",
                    "No detection alerts found."
                )
            );
            return;
        }

        container.appendChild(
            createTable(
                [
                    "Alert ID",
                    "Rule",
                    "Severity",
                    "Event ID",
                    "Case ID",
                    "Actions",
                ],
                records,
                (record) => {
                    const row = el("tr");

                    row.append(
                        cell(getId(record)),
                        cell(
                            record.rule_name ||
                            record.rule_id
                        ),
                        cell(record.severity),
                        cell(record.event_id),
                        cell(record.case_id)
                    );

                    const actionCell = el("td");

                    actionCell.appendChild(
                        createButton(
                            "Inspect",
                            () => inspectAlert(record),
                            "siem-table-action"
                        )
                    );

                    row.appendChild(actionCell);

                    return row;
                }
            )
        );
    }

    function inspectAlert(record) {
        STATE.selectedAlert = record;

        const container = $("siem-alert-inspector");

        if (!container) return;

        clear(container);

        container.appendChild(
            el("h3", "", "Security Alert Details")
        );

        const pre = el(
            "pre",
            "siem-json",
            formatJSON(record)
        );

        container.appendChild(pre);

        if (record.case_id) {
            container.appendChild(
                createButton(
                    "Open Investigation Case",
                    () => selectCaseById(record.case_id)
                )
            );
        }
    }

    // ========================================================
    // INVESTIGATION CASES
    // ========================================================

    function renderCases() {
        const container = $("siem-cases");

        if (!container) return;

        clear(container);

        const records = STATE.cases.slice(
            0,
            CONFIG.maxDisplayRows
        );

        if (!records.length) {
            container.appendChild(
                el(
                    "p",
                    "siem-empty",
                    "No investigation cases available."
                )
            );
            return;
        }

        container.appendChild(
            createTable(
                [
                    "Case ID",
                    "Title",
                    "Severity",
                    "Status",
                    "Actions",
                ],
                records,
                (record) => {
                    const row = el("tr");

                    row.append(
                        cell(getId(record)),
                        cell(record.title),
                        cell(record.severity),
                        cell(record.status)
                    );

                    const actionCell = el("td");

                    actionCell.appendChild(
                        createButton(
                            "Investigate",
                            () => inspectCase(record),
                            "siem-table-action"
                        )
                    );

                    row.appendChild(actionCell);

                    return row;
                }
            )
        );
    }

    function selectCaseById(caseId) {
        const id = String(caseId);

        const record = STATE.cases.find(
            (item) => getId(item) === id
        );

        if (record) {
            inspectCase(record);
        } else {
            STATE.selectedCase = {
                id,
            };

            renderCaseInspector();
        }
    }

    function inspectCase(record) {
        STATE.selectedCase = record;
        renderCaseInspector();
    }

    function renderCaseInspector() {
        const container = $("siem-case-inspector");

        if (!container) return;

        clear(container);

        const record = STATE.selectedCase;

        if (!record) {
            container.appendChild(
                el(
                    "p",
                    "",
                    "Select an investigation case."
                )
            );
            return;
        }

        const caseId = getId(record);

        container.appendChild(
            el(
                "h3",
                "",
                record.title || "Investigation Case"
            )
        );

        addDetail(container, "Case ID", caseId);
        addDetail(container, "Severity", record.severity);
        addDetail(container, "Status", record.status);

        const actions = el(
            "div",
            "siem-case-actions"
        );

        actions.append(
            createButton(
                "Attack Chain",
                () => openAttackChain(caseId)
            ),
            createButton(
                "OSINT Graph",
                () => openOSINTGraph(caseId)
            ),
            createButton(
                "SOC Copilot",
                () => openSOCCopilot(caseId)
            )
        );

        container.appendChild(actions);

        container.appendChild(
            el(
                "pre",
                "siem-json",
                formatJSON(record)
            )
        );
    }

    // ========================================================
    // INVESTIGATION INTEGRATION
    // ========================================================

    function openAttackChain(caseId) {
        if (
            window.CyberLabAttackChain &&
            typeof window.CyberLabAttackChain.load === "function"
        ) {
            window.CyberLabAttackChain.load(caseId);
            return;
        }

        showMessage(
            "Attack Chain module is not loaded on this page.",
            "warning"
        );
    }

    function openOSINTGraph(caseId) {
        if (
            window.CyberLabOSINTGraph &&
            typeof window.CyberLabOSINTGraph.load === "function"
        ) {
            window.CyberLabOSINTGraph.load(caseId);
            return;
        }

        showMessage(
            "OSINT Graph module is not loaded on this page.",
            "warning"
        );
    }

    function openSOCCopilot(caseId) {
        if (
            window.CyberLabSOCCopilot &&
            typeof window.CyberLabSOCCopilot.loadCase === "function"
        ) {
            window.CyberLabSOCCopilot.loadCase(caseId);
            return;
        }

        showMessage(
            "SOC Copilot module is not loaded on this page.",
            "warning"
        );
    }

    // ========================================================
    // DETECTION RULES
    // ========================================================

    function renderRules() {
        const container = $("siem-rules");

        if (!container) return;

        clear(container);

        if (!STATE.rules.length) {
            container.appendChild(
                el(
                    "p",
                    "",
                    "No detection rules available."
                )
            );
            return;
        }

        container.appendChild(
            createTable(
                [
                    "Rule ID",
                    "Rule Name",
                    "MITRE Technique",
                    "MITRE Tactic",
                ],
                STATE.rules,
                (rule) => {
                    const row = el("tr");

                    row.append(
                        cell(rule.id),
                        cell(rule.name),
                        cell(rule.technique),
                        cell(rule.tactic)
                    );

                    return row;
                }
            )
        );
    }

    // ========================================================
    // THREAT HUNTING
    // ========================================================

    async function runHunt(query) {
        const normalized = String(query || "").trim();

        if (!normalized) {
            showMessage(
                "Enter a threat hunting query.",
                "error"
            );
            return;
        }

        showMessage(
            "Searching locally ingested SIEM events..."
        );

        try {
            const result = await apiRequest("/hunt", {
                method: "POST",
                body: {
                    query: normalized,
                    limit: CONFIG.defaultLimit,
                },
            });

            STATE.huntQuery = normalized;

            STATE.huntResults = normalizeList(
                result,
                [
                    "events",
                    "results",
                    "matches",
                    "items",
                ]
            );

            renderHuntResults();

            showMessage(
                `Threat hunt completed: ` +
                `${STATE.huntResults.length} matching events.`,
                "success"
            );
        } catch (error) {
            showMessage(
                error.message,
                "error"
            );
        }
    }

    function renderHuntResults() {
        const container = $("siem-hunt-results");

        if (!container) return;

        clear(container);

        if (!STATE.huntResults.length) {
            container.appendChild(
                el(
                    "p",
                    "",
                    "No matching events found."
                )
            );
            return;
        }

        container.appendChild(
            createTable(
                [
                    "Timestamp",
                    "Event Type",
                    "Source IP",
                    "Username",
                    "Actions",
                ],
                STATE.huntResults,
                (record) => {
                    const row = el("tr");

                    row.append(
                        cell(formatDate(record.timestamp)),
                        cell(record.event_type),
                        cell(record.source_ip),
                        cell(record.username)
                    );

                    const actions = el("td");

                    actions.appendChild(
                        createButton(
                            "Inspect",
                            () => inspectEvent(record)
                        )
                    );

                    row.appendChild(actions);

                    return row;
                }
            )
        );
    }

    // ========================================================
    // EVENT INGESTION
    // ========================================================

    async function ingestEvent(payload) {
        if (!payload || typeof payload !== "object") {
            throw new Error(
                "Event payload must be a JSON object."
            );
        }

        const result = await apiRequest("/ingest", {
            method: "POST",
            body: payload,
        });

        await loadDashboard(true);

        return result;
    }

    async function ingestFromInput() {
        const input = $("siem-ingest-json");

        if (!input) return;

        let payload;

        try {
            payload = JSON.parse(input.value);
        } catch {
            showMessage(
                "Invalid JSON event payload.",
                "error"
            );
            return;
        }

        try {
            const result = await ingestEvent(payload);

            const alertCount = Array.isArray(
                result?.alerts
            )
                ? result.alerts.length
                : 0;

            showMessage(
                `Event ingested successfully. ` +
                `${alertCount} alert(s) generated.`,
                "success"
            );
        } catch (error) {
            showMessage(
                error.message,
                "error"
            );
        }
    }

    // ========================================================
    // DEMO DATA SEEDING
    // ========================================================

    async function seedDemo() {
        const confirmed = window.confirm(
            "Create synthetic SIEM demonstration events?"
        );

        if (!confirmed) return;

        try {
            const result = await apiRequest(
                "/demo/seed",
                {
                    method: "POST",
                }
            );

            await loadDashboard(true);

            showMessage(
                "Synthetic demonstration data created.",
                "success"
            );

            return result;
        } catch (error) {
            showMessage(
                error.message,
                "error"
            );
        }
    }

    // ========================================================
    // EXPORT
    // ========================================================

    function downloadFile(content, filename, mime) {
        const blob = new Blob([content], {
            type: mime,
        });

        const url = URL.createObjectURL(blob);

        const anchor = document.createElement("a");

        anchor.href = url;
        anchor.download = filename;

        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();

        setTimeout(() => {
            URL.revokeObjectURL(url);
        }, 1000);
    }

    function exportJSON(type = "events") {
        const data = STATE[type];

        if (!Array.isArray(data)) {
            showMessage(
                "Invalid export dataset.",
                "error"
            );
            return;
        }

        downloadFile(
            JSON.stringify(data, null, 2),
            `siem-${type}.json`,
            "application/json"
        );
    }

    function csvEscape(value) {
        let string =
            typeof value === "object" && value !== null
                ? JSON.stringify(value)
                : safe(value, "");

        // Prevent spreadsheet formula injection.
        if (/^\s*[=+\-@\t\r]/.test(string)) {
            string = "'" + string;
        }

        return `"${string.replaceAll('"', '""')}"`;
    }

    function exportCSV(type = "events") {
        const data = STATE[type];

        if (!Array.isArray(data) || !data.length) {
            showMessage(
                "No records available for CSV export.",
                "error"
            );
            return;
        }

        const columns = [
            ...new Set(
                data.flatMap((record) =>
                    Object.keys(record || {})
                )
            ),
        ];

        const rows = [
            columns,
            ...data.map((record) =>
                columns.map(
                    (column) => record[column]
                )
            ),
        ];

        const csv = rows
            .map((row) => row.map(csvEscape).join(","))
            .join("\r\n");

        downloadFile(
            csv,
            `siem-${type}.csv`,
            "text/csv;charset=utf-8"
        );
    }

    // ========================================================
    // AUTO REFRESH
    // ========================================================

    function stopAutoRefresh() {
        if (STATE.refreshTimer) {
            clearInterval(STATE.refreshTimer);
            STATE.refreshTimer = null;
        }
    }

    function startAutoRefresh() {
        stopAutoRefresh();

        STATE.autoRefresh = true;

        STATE.refreshTimer = setInterval(
            () => {
                if (!document.hidden) {
                    loadDashboard(true);
                }
            },
            CONFIG.refreshInterval
        );
    }

    // ========================================================
    // TAB NAVIGATION
    // ========================================================

    function switchTab(tab) {
        STATE.activeTab = tab;

        document
            .querySelectorAll("[data-siem-tab]")
            .forEach((button) => {
                const active =
                    button.dataset.siemTab === tab;

                button.classList.toggle(
                    "active",
                    active
                );

                button.setAttribute(
                    "aria-selected",
                    String(active)
                );
            });

        document
            .querySelectorAll("[data-siem-panel]")
            .forEach((panel) => {
                panel.hidden =
                    panel.dataset.siemPanel !== tab;
            });
    }

    // ========================================================
    // RENDER
    // ========================================================

    function renderAll() {
        renderStats();
        renderEvents();
        renderAlerts();
        renderCases();
        renderRules();
        renderHuntResults();
        renderCaseInspector();
    }

    function updateControls() {
        const refreshButton = $("siem-refresh");

        if (refreshButton) {
            refreshButton.disabled = STATE.loading;
        }
    }

    // ========================================================
    // INITIALIZATION
    // ========================================================

    function init() {
        if (STATE.initialized) return;

        const root = $("siem-root");

        if (!root) return;

        STATE.initialized = true;

        $("siem-refresh")?.addEventListener(
            "click",
            () => loadDashboard()
        );

        $("siem-seed-demo")?.addEventListener(
            "click",
            seedDemo
        );

        $("siem-ingest")?.addEventListener(
            "click",
            ingestFromInput
        );

        $("siem-hunt")?.addEventListener(
            "click",
            () => runHunt($("siem-hunt-query")?.value)
        );

        $("siem-hunt-query")?.addEventListener(
            "keydown",
            (event) => {
                if (event.key === "Enter") {
                    runHunt(event.target.value);
                }
            }
        );

        $("siem-search")?.addEventListener(
            "input",
            (event) => {
                STATE.eventSearch =
                    event.target.value.trim();

                loadDashboard(true);
            }
        );

        $("siem-event-type")?.addEventListener(
            "change",
            (event) => {
                STATE.eventType = event.target.value;
                loadDashboard(true);
            }
        );

        $("siem-source-ip")?.addEventListener(
            "change",
            (event) => {
                STATE.sourceIP =
                    event.target.value.trim();

                loadDashboard(true);
            }
        );

        $("siem-auto-refresh")?.addEventListener(
            "change",
            (event) => {
                if (event.target.checked) {
                    startAutoRefresh();
                } else {
                    STATE.autoRefresh = false;
                    stopAutoRefresh();
                }
            }
        );

        $("siem-export-events")?.addEventListener(
            "click",
            () => exportJSON("events")
        );

        $("siem-export-alerts")?.addEventListener(
            "click",
            () => exportJSON("alerts")
        );

        $("siem-export-cases")?.addEventListener(
            "click",
            () => exportJSON("cases")
        );

        $("siem-export-csv")?.addEventListener(
            "click",
            () => exportCSV("events")
        );

        document
            .querySelectorAll("[data-siem-tab]")
            .forEach((button) => {
                button.addEventListener(
                    "click",
                    () => {
                        switchTab(
                            button.dataset.siemTab
                        );
                    }
                );
            });

        switchTab(STATE.activeTab);
        loadDashboard();
    }

    // ========================================================
    // PUBLIC API
    // ========================================================

    window.CyberLabSIEM = {
        init,
        refresh: loadDashboard,
        runHunt,
        ingestEvent,
        seedDemo,
        inspectEvent,
        inspectAlert,
        inspectCase,
        selectCaseById,
        openAttackChain,
        openOSINTGraph,
        openSOCCopilot,
        exportJSON,
        exportCSV,
        startAutoRefresh,
        stopAutoRefresh,
        getState: () => ({
            events: STATE.events,
            alerts: STATE.alerts,
            cases: STATE.cases,
            rules: STATE.rules,
            stats: STATE.stats,
            selectedCase: STATE.selectedCase,
            lastUpdated: STATE.lastUpdated,
        }),
    };

    if (document.readyState === "loading") {
        document.addEventListener(
            "DOMContentLoaded",
            init
        );
    } else {
        init();
    }

    window.addEventListener(
        "beforeunload",
        stopAutoRefresh
    );
})();
