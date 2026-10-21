
/**
 * CyberLab AI - Advanced Digital Twin Cyber Range
 *
 * Backend endpoints:
 * POST /api/twin/sessions
 * GET  /api/twin/{session_id}/state
 * POST /api/twin/{session_id}/actions
 *
 * This module only simulates defensive operations.
 * No actual host or network commands are executed.
 */

(() => {
    "use strict";

    const API_BASE = "/api/twin";

    const CONFIG = {
        refreshInterval: 10000,
        requestTimeout: 15000,
        maxTimelineItems: 100,
    };

    const STATE = {
        sessionId: null,
        organization: null,
        data: null,
        loading: false,
        actionPending: false,
        autoRefresh: false,
        refreshTimer: null,
        selectedAsset: null,
        initialized: false,
    };

    const ACTIONS = [
        {
            id: "isolate",
            label: "Isolate Asset",
            description: "Simulate network isolation",
        },
        {
            id: "patch",
            label: "Patch Asset",
            description: "Simulate security patching",
        },
        {
            id: "restore",
            label: "Restore Asset",
            description: "Simulate endpoint recovery",
        },
        {
            id: "monitor",
            label: "Enable Monitoring",
            description: "Simulate security monitoring",
        },
    ];

    // ========================================================
    // DOM UTILITIES
    // ========================================================

    function $(id) {
        return document.getElementById(id);
    }

    function createElement(tag, className = "", text = "") {
        const el = document.createElement(tag);

        if (className) {
            el.className = className;
        }

        if (text !== null && text !== undefined) {
            el.textContent = String(text);
        }

        return el;
    }

    function clear(element) {
        if (element) {
            element.replaceChildren();
        }
    }

    function setText(id, value) {
        const target = $(id);

        if (target) {
            target.textContent = String(value);
        }
    }

    function showMessage(message, type = "info") {
        const target = $("twin-message");

        if (!target) return;

        target.textContent = message;
        target.dataset.type = type;
    }

    function formatNumber(value, fallback = 0) {
        const number = Number(value);

        return Number.isFinite(number)
            ? number
            : fallback;
    }

    function formatDate(value) {
        if (!value) return "Unknown time";

        const date = new Date(value);

        return Number.isNaN(date.getTime())
            ? String(value)
            : date.toLocaleString();
    }

    // ========================================================
    // API CLIENT
    // ========================================================

    async function apiRequest(path, options = {}) {
        const controller = new AbortController();

        const timeout = setTimeout(
            () => controller.abort(),
            CONFIG.requestTimeout
        );

        try {
            const response = await fetch(
                `${API_BASE}${path}`,
                {
                    method: options.method || "GET",
                    headers: {
                        Accept: "application/json",
                        ...(options.body
                            ? {
                                  "Content-Type":
                                      "application/json",
                              }
                            : {}),
                    },
                    body: options.body
                        ? JSON.stringify(options.body)
                        : undefined,
                    signal: controller.signal,
                }
            );

            let result = null;

            try {
                result = await response.json();
            } catch {
                result = null;
            }

            if (!response.ok) {
                const detail = result?.detail;

                let message =
                    typeof detail === "string"
                        ? detail
                        : `Request failed (${response.status})`;

                if (Array.isArray(detail)) {
                    message = detail
                        .map(
                            (item) =>
                                item.msg ||
                                "Validation error"
                        )
                        .join("; ");
                }

                throw new Error(message);
            }

            return result;
        } catch (error) {
            if (error.name === "AbortError") {
                throw new Error(
                    "Request timed out. Check backend connection."
                );
            }

            throw error;
        } finally {
            clearTimeout(timeout);
        }
    }

    // ========================================================
    // SESSION MANAGEMENT
    // ========================================================

    async function createSession(name) {
        if (STATE.loading || STATE.actionPending) {
            return;
        }

        const organization = String(
            name || "Training Organization"
        ).trim();

        if (
            organization.length < 2 ||
            organization.length > 150
        ) {
            showMessage(
                "Organization name must contain 2–150 characters.",
                "error"
            );
            return;
        }

        STATE.loading = true;

        showMessage(
            "Creating isolated simulation session..."
        );

        try {
            const result = await apiRequest(
                "/sessions",
                {
                    method: "POST",
                    body: {
                        name: organization,
                    },
                }
            );

            if (!result?.session_id || !result?.state) {
                throw new Error(
                    "Invalid session response from backend."
                );
            }

            STATE.sessionId = result.session_id;
            STATE.organization = result.name;
            STATE.data = result.state;
            STATE.selectedAsset = null;

            setText(
                "twin-session-id",
                STATE.sessionId
            );

            renderAll();

            showMessage(
                "Simulation session created successfully.",
                "success"
            );

            if (STATE.autoRefresh) {
                startAutoRefresh();
            }
        } catch (error) {
            showMessage(
                error.message,
                "error"
            );
        } finally {
            STATE.loading = false;
            updateControls();
        }
    }

    async function loadSession(sessionId) {
        if (STATE.loading || STATE.actionPending) {
            return;
        }

        const id = String(sessionId || "").trim();

        if (!id) {
            showMessage(
                "Enter a valid simulation session ID.",
                "error"
            );
            return;
        }

        STATE.loading = true;

        showMessage(
            "Loading simulation state..."
        );

        try {
            const result = await apiRequest(
                `/${encodeURIComponent(id)}/state`
            );

            if (!result?.state) {
                throw new Error(
                    "Invalid simulation state response."
                );
            }

            STATE.sessionId = result.session_id;
            STATE.organization = result.name;
            STATE.data = result.state;

            if (
                !STATE.data.assets?.some(
                    (asset) =>
                        asset.id === STATE.selectedAsset
                )
            ) {
                STATE.selectedAsset = null;
            }

            renderAll();

            showMessage(
                "Simulation state loaded.",
                "success"
            );
        } catch (error) {
            showMessage(
                error.message,
                "error"
            );
        } finally {
            STATE.loading = false;
            updateControls();
        }
    }

    // ========================================================
    // DEFENSIVE ACTIONS
    // ========================================================

    function canPerformAction(asset, action) {
        if (!asset) return false;

        if (action === "isolate") {
            return !asset.isolated;
        }

        if (action === "patch") {
            return !asset.patched;
        }

        if (action === "restore") {
            return Boolean(
                asset.isolated && asset.compromised
            );
        }

        if (action === "monitor") {
            return !asset.monitored;
        }

        return false;
    }

    async function performAction(assetId, action) {
        if (!STATE.sessionId || !STATE.data) {
            showMessage(
                "Create or load a simulation first.",
                "error"
            );
            return;
        }

        if (STATE.actionPending || STATE.loading) {
            return;
        }

        const asset = STATE.data.assets?.find(
            (item) => item.id === assetId
        );

        if (!asset) {
            showMessage(
                "Selected asset not found.",
                "error"
            );
            return;
        }

        if (!canPerformAction(asset, action)) {
            showMessage(
                "This action is unavailable for the selected asset.",
                "error"
            );
            return;
        }

        STATE.actionPending = true;
        updateControls();

        showMessage(
            `Applying simulated ${action} action...`
        );

        try {
            const result = await apiRequest(
                `/${encodeURIComponent(
                    STATE.sessionId
                )}/actions`,
                {
                    method: "POST",
                    body: {
                        asset_id: assetId,
                        action,
                    },
                }
            );

            if (!result?.state) {
                throw new Error(
                    "Backend did not return updated state."
                );
            }

            STATE.data = result.state;

            renderAll();

            showMessage(
                `${action.toUpperCase()} completed in simulation.`,
                "success"
            );
        } catch (error) {
            showMessage(
                error.message,
                "error"
            );
        } finally {
            STATE.actionPending = false;
            updateControls();
        }
    }

    // ========================================================
    // ASSET STATUS
    // ========================================================

    function assetStatus(asset) {
        if (asset.compromised && asset.isolated) {
            return {
                label: "Contained",
                color: "#f59e0b",
            };
        }

        if (asset.compromised) {
            return {
                label: "Compromised",
                color: "#ef4444",
            };
        }

        if (asset.isolated) {
            return {
                label: "Isolated",
                color: "#f59e0b",
            };
        }

        if (asset.patched) {
            return {
                label: "Patched",
                color: "#10b981",
            };
        }

        return {
            label: "Operational",
            color: "#3b82f6",
        };
    }

    // ========================================================
    // DASHBOARD METRICS
    // ========================================================

    function renderMetrics() {
        const data = STATE.data;

        if (!data) return;

        setText(
            "twin-attacker-progress",
            `${formatNumber(data.attacker_progress)}%`
        );

        setText(
            "twin-defender-score",
            `${formatNumber(data.defender_score)}`
        );

        const assets = data.assets || [];

        const compromised = assets.filter(
            (asset) => asset.compromised
        ).length;

        const isolated = assets.filter(
            (asset) => asset.isolated
        ).length;

        const patched = assets.filter(
            (asset) => asset.patched
        ).length;

        setText(
            "twin-total-assets",
            assets.length
        );

        setText(
            "twin-compromised-assets",
            compromised
        );

        setText(
            "twin-isolated-assets",
            isolated
        );

        setText(
            "twin-patched-assets",
            patched
        );

        setText(
            "twin-security-posture",
            data.security_posture?.score ?? "N/A"
        );

        setText(
            "twin-risk-level",
            data.risk_assessment?.level ?? "Unknown"
        );

        const attackerBar = $("twin-attacker-bar");

        if (attackerBar) {
            attackerBar.style.width =
                `${Math.max(
                    0,
                    Math.min(
                        100,
                        formatNumber(
                            data.attacker_progress
                        )
                    )
                )}%`;
        }

        const defenderBar = $("twin-defender-bar");

        if (defenderBar) {
            defenderBar.style.width =
                `${Math.max(
                    0,
                    Math.min(
                        100,
                        formatNumber(
                            data.defender_score
                        )
                    )
                )}%`;
        }
    }

    // ========================================================
    // INFRASTRUCTURE TOPOLOGY
    // ========================================================

    function renderTopology() {
        const container = $("twin-topology");

        if (!container) return;

        clear(container);

        const assets = STATE.data?.assets || [];

        if (!assets.length) {
            container.appendChild(
                createElement(
                    "p",
                    "twin-empty",
                    "No simulation assets available."
                )
            );
            return;
        }

        const grid = createElement(
            "div",
            "twin-asset-grid"
        );

        grid.style.display = "grid";
        grid.style.gridTemplateColumns =
            "repeat(auto-fit, minmax(200px, 1fr))";
        grid.style.gap = "16px";

        assets.forEach((asset) => {
            const status = assetStatus(asset);

            const card = createElement(
                "button",
                "twin-asset-card"
            );

            card.type = "button";

            card.style.padding = "18px";
            card.style.borderRadius = "14px";
            card.style.textAlign = "left";
            card.style.cursor = "pointer";
            card.style.background = "#ffffff";
            card.style.border =
                `2px solid ${
                    STATE.selectedAsset === asset.id
                        ? "#2563eb"
                        : "#e2e8f0"
                }`;

            const heading = createElement(
                "strong",
                "",
                asset.name
            );

            heading.style.display = "block";
            heading.style.marginBottom = "10px";

            const badge = createElement(
                "span",
                "",
                status.label
            );

            badge.style.display = "inline-block";
            badge.style.padding = "5px 10px";
            badge.style.borderRadius = "20px";
            badge.style.color = "#ffffff";
            badge.style.background = status.color;
            badge.style.fontSize = "12px";

            const details = createElement(
                "p",
                "",
                `Criticality: ${
                    asset.criticality || "Unknown"
                }`
            );

            details.style.marginTop = "12px";
            details.style.fontSize = "13px";
            details.style.color = "#475569";

            card.append(
                heading,
                badge,
                details
            );

            card.addEventListener("click", () => {
                STATE.selectedAsset = asset.id;
                renderTopology();
                renderAssetDetails();
            });

            grid.appendChild(card);
        });

        container.appendChild(grid);
    }

    // ========================================================
    // SELECTED ASSET DETAILS
    // ========================================================

    function renderAssetDetails() {
        const container = $("twin-asset-details");

        if (!container) return;

        clear(container);

        const asset = STATE.data?.assets?.find(
            (item) => item.id === STATE.selectedAsset
        );

        if (!asset) {
            container.appendChild(
                createElement(
                    "p",
                    "",
                    "Select an asset to inspect and apply defensive actions."
                )
            );
            return;
        }

        container.appendChild(
            createElement(
                "h3",
                "",
                asset.name
            )
        );

        const properties = [
            ["Asset ID", asset.id],
            ["Type", asset.type || "Unknown"],
            ["Criticality", asset.criticality || "Unknown"],
            ["Compromised", asset.compromised ? "Yes" : "No"],
            ["Isolated", asset.isolated ? "Yes" : "No"],
            ["Patched", asset.patched ? "Yes" : "No"],
            ["Monitored", asset.monitored ? "Yes" : "No"],
        ];

        properties.forEach(([label, value]) => {
            const row = createElement(
                "div",
                "twin-property"
            );

            row.append(
                createElement(
                    "strong",
                    "",
                    `${label}: `
                ),
                createElement(
                    "span",
                    "",
                    value
                )
            );

            container.appendChild(row);
        });

        const actionsContainer = createElement(
            "div",
            "twin-actions"
        );

        actionsContainer.style.display = "flex";
        actionsContainer.style.flexWrap = "wrap";
        actionsContainer.style.gap = "10px";
        actionsContainer.style.marginTop = "20px";

        ACTIONS.forEach((action) => {
            const button = createElement(
                "button",
                "twin-action-button",
                action.label
            );

            button.type = "button";

            button.disabled =
                STATE.actionPending ||
                STATE.loading ||
                !canPerformAction(
                    asset,
                    action.id
                );

            button.title = action.description;

            button.style.padding = "10px 14px";
            button.style.borderRadius = "8px";
            button.style.border = "none";
            button.style.background =
                button.disabled
                    ? "#cbd5e1"
                    : "#2563eb";
            button.style.color = "#ffffff";
            button.style.cursor =
                button.disabled
                    ? "not-allowed"
                    : "pointer";

            button.addEventListener(
                "click",
                () => performAction(
                    asset.id,
                    action.id
                )
            );

            actionsContainer.appendChild(button);
        });

        container.appendChild(actionsContainer);
    }

    // ========================================================
    // INCIDENT TIMELINE
    // ========================================================

    function renderTimeline() {
        const container = $("twin-timeline");

        if (!container) return;

        clear(container);

        const timeline = STATE.data?.timeline || [];

        if (!timeline.length) {
            container.appendChild(
                createElement(
                    "p",
                    "",
                    "No simulation events recorded."
                )
            );
            return;
        }

        timeline
            .slice(-CONFIG.maxTimelineItems)
            .reverse()
            .forEach((entry, index) => {
                const item = createElement(
                    "div",
                    "twin-timeline-item"
                );

                const message =
                    typeof entry === "string"
                        ? entry
                        : entry.message ||
                          JSON.stringify(entry);

                item.append(
                    createElement(
                        "strong",
                        "",
                        `Event ${
                            timeline.length - index
                        }`
                    ),
                    createElement(
                        "p",
                        "",
                        message
                    )
                );

                container.appendChild(item);
            });
    }

    // ========================================================
    // ACTION HISTORY
    // ========================================================

    function renderActionHistory() {
        const container = $("twin-action-history");

        if (!container) return;

        clear(container);

        const actions =
            STATE.data?.actions_taken || [];

        if (!actions.length) {
            container.appendChild(
                createElement(
                    "p",
                    "",
                    "No defensive actions recorded."
                )
            );
            return;
        }

        [...actions]
            .reverse()
            .forEach((action) => {
                const item = createElement(
                    "div",
                    "twin-history-item"
                );

                item.append(
                    createElement(
                        "strong",
                        "",
                        String(
                            action.action || "Unknown"
                        ).toUpperCase()
                    ),
                    createElement(
                        "p",
                        "",
                        `Asset: ${action.asset_id}`
                    ),
                    createElement(
                        "small",
                        "",
                        formatDate(action.timestamp)
                    )
                );

                container.appendChild(item);
            });
    }

    // ========================================================
    // RENDER ALL
    // ========================================================

    function renderAll() {
        renderMetrics();
        renderTopology();
        renderAssetDetails();
        renderTimeline();
        renderActionHistory();

        setText(
            "twin-session-id",
            STATE.sessionId || "Not started"
        );

        setText(
            "twin-organization",
            STATE.organization || "Training Organization"
        );

        updateControls();
    }

    // ========================================================
    // CONTROL STATE
    // ========================================================

    function updateControls() {
        const createButton = $("twin-create");
        const loadButton = $("twin-load");
        const refreshButton = $("twin-refresh");

        if (createButton) {
            createButton.disabled =
                STATE.loading ||
                STATE.actionPending;
        }

        if (loadButton) {
            loadButton.disabled =
                STATE.loading ||
                STATE.actionPending;
        }

        if (refreshButton) {
            refreshButton.disabled =
                STATE.loading ||
                STATE.actionPending ||
                !STATE.sessionId;
        }
    }

    // ========================================================
    // REFRESH SESSION
    // ========================================================

    async function refreshSession(silent = false) {
        if (
            !STATE.sessionId ||
            STATE.loading ||
            STATE.actionPending
        ) {
            return;
        }

        try {
            const result = await apiRequest(
                `/${encodeURIComponent(
                    STATE.sessionId
                )}/state`
            );

            if (!result?.state) {
                throw new Error(
                    "Invalid state response."
                );
            }

            STATE.data = result.state;
            STATE.organization = result.name;

            renderAll();

            if (!silent) {
                showMessage(
                    "Simulation refreshed.",
                    "success"
                );
            }
        } catch (error) {
            if (!silent) {
                showMessage(
                    error.message,
                    "error"
                );
            }
        }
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

        if (!STATE.autoRefresh) return;

        STATE.refreshTimer = setInterval(
            () => {
                refreshSession(true);
            },
            CONFIG.refreshInterval
        );
    }

    // ========================================================
    // INITIALIZATION
    // ========================================================

    function init() {
        if (STATE.initialized) return;

        const root = $("digital-twin-root");

        if (!root) return;

        STATE.initialized = true;

        const organizationInput = $(
            "twin-organization-input"
        );

        const sessionInput = $(
            "twin-session-input"
        );

        const createButton = $("twin-create");
        const loadButton = $("twin-load");
        const refreshButton = $("twin-refresh");
        const autoRefreshCheckbox = $(
            "twin-auto-refresh"
        );

        if (createButton) {
            createButton.addEventListener(
                "click",
                () => {
                    createSession(
                        organizationInput?.value
                    );
                }
            );
        }

        if (loadButton) {
            loadButton.addEventListener(
                "click",
                () => {
                    loadSession(
                        sessionInput?.value
                    );
                }
            );
        }

        if (refreshButton) {
            refreshButton.addEventListener(
                "click",
                () => refreshSession()
            );
        }

        if (autoRefreshCheckbox) {
            autoRefreshCheckbox.addEventListener(
                "change",
                (event) => {
                    STATE.autoRefresh =
                        event.target.checked;

                    if (STATE.autoRefresh) {
                        startAutoRefresh();
                    } else {
                        stopAutoRefresh();
                    }
                }
            );
        }

        const params = new URLSearchParams(
            window.location.search
        );

        const sessionId =
            params.get("session_id") ||
            params.get("twin_session");

        if (sessionId) {
            if (sessionInput) {
                sessionInput.value = sessionId;
            }

            loadSession(sessionId);
        }

        updateControls();
    }

    // ========================================================
    // PUBLIC API
    // ========================================================

    window.CyberLabDigitalTwin = {
        init,
        createSession,
        loadSession,
        refreshSession,
        performAction,
        startAutoRefresh,
        stopAutoRefresh,
        getState: () => ({
            sessionId: STATE.sessionId,
            organization: STATE.organization,
            data: STATE.data,
            selectedAsset: STATE.selectedAsset,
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
