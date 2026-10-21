
/**
 * CyberLab AI - Advanced SOC Copilot
 * File: frontend/js/soc_copilot.js
 *
 * Backend endpoints:
 * POST /api/copilot/ask
 * POST /api/copilot/batch
 * POST /api/copilot/investigate
 * GET  /api/copilot/cases/{case_id}/summary
 * GET  /api/copilot/questions
 * GET  /api/copilot/capabilities
 * GET  /api/copilot/health
 *
 * Evidence-grounded deterministic SOC assistant.
 * No external LLM is assumed or called by this frontend.
 */

(() => {
    "use strict";

    // ========================================================
    // CONFIGURATION
    // ========================================================

    const CONFIG = {
        apiBase: "/api/copilot",
        timeout: 25000,
        maxHistory: 100,
        maxQuestionLength: 1000,
        minQuestionLength: 3,
    };

    const ANALYSIS_TYPES = [
        {
            id: "summary",
            label: "Case Summary",
            question: "Summarize this investigation case.",
        },
        {
            id: "timeline",
            label: "Incident Timeline",
            question: "What is the chronological timeline of this incident?",
        },
        {
            id: "attack_chain",
            label: "Attack Chain",
            question: "Explain the observed attack chain and correlations.",
        },
        {
            id: "mitre",
            label: "MITRE ATT&CK",
            question: "Which MITRE ATT&CK techniques are mapped to this case?",
        },
        {
            id: "indicators",
            label: "Indicators",
            question: "What indicators are associated with this case?",
        },
        {
            id: "risk",
            label: "Risk Assessment",
            question: "Assess the risk and severity of this investigation.",
        },
        {
            id: "recommendations",
            label: "Recommendations",
            question: "What defensive actions should analysts consider?",
        },
        {
            id: "evidence",
            label: "Evidence Review",
            question: "What evidence supports this investigation?",
        },
    ];

    const STATE = {
        initialized: false,
        caseId: "",
        loading: false,
        history: [],
        lastResponse: null,
        capabilities: null,
        questions: [],
        activeAnalysis: "summary",
        requestController: null,
        requestVersion: 0,
    };

    // ========================================================
    // DOM UTILITIES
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

    function clear(node) {
        if (node) node.replaceChildren();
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

        return Number.isNaN(date.getTime())
            ? String(value)
            : date.toLocaleString();
    }

    function showMessage(message, type = "info") {
        const target = $("copilot-message");

        if (!target) return;

        target.textContent = message;
        target.dataset.type = type;
    }

    function createButton(label, handler, className = "") {
        const button = el(
            "button",
            className || "copilot-button",
            label
        );

        button.type = "button";
        button.addEventListener("click", handler);

        return button;
    }

    function normalizeCaseId(value) {
        return String(value || "").trim();
    }

    function validateCaseId(value) {
        const id = normalizeCaseId(value);

        if (!/^[A-Za-z0-9_-]{8,80}$/.test(id)) {
            throw new Error(
                "Case ID must contain 8–80 letters, numbers, hyphens or underscores."
            );
        }

        return id;
    }

    // ========================================================
    // API CLIENT
    // ========================================================

    async function apiRequest(
        path,
        {
            method = "GET",
            body = undefined,
            signal = undefined,
        } = {}
    ) {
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
            const response = await fetch(
                `${CONFIG.apiBase}${path}`,
                {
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
                }
            );

            let result = null;

            try {
                result = await response.json();
            } catch {
                // Empty or non-JSON response.
            }

            if (!response.ok) {
                const detail = result?.detail;

                let errorMessage =
                    typeof detail === "string"
                        ? detail
                        : `Request failed (${response.status})`;

                if (Array.isArray(detail)) {
                    errorMessage = detail
                        .map(
                            (item) =>
                                item.msg ||
                                "Validation error"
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
                    "SOC Copilot request timed out."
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
    // CASE MANAGEMENT
    // ========================================================

    function loadCase(caseId) {
        try {
            const id = validateCaseId(caseId);

            if (STATE.caseId !== id) {
                STATE.history = [];
                STATE.lastResponse = null;
            }

            STATE.caseId = id;

            const input = $("copilot-case-id");

            if (input) {
                input.value = id;
            }

            setText(
                "copilot-active-case",
                id
            );

            renderHistory();
            renderEvidence();
            renderRisk();
            renderIndicators();
            renderTimeline();

            showMessage(
                `Investigation case ${id} selected.`,
                "success"
            );

            return id;
        } catch (error) {
            showMessage(
                error.message,
                "error"
            );

            return null;
        }
    }

    // ========================================================
    // ASK SOC COPILOT
    // ========================================================

    async function ask(question) {
        const normalized = String(
            question || ""
        ).trim();

        if (!STATE.caseId) {
            showMessage(
                "Select a SIEM investigation case first.",
                "error"
            );
            return null;
        }

        if (
            normalized.length < CONFIG.minQuestionLength ||
            normalized.length > CONFIG.maxQuestionLength
        ) {
            showMessage(
                "Question must contain 3–1000 characters.",
                "error"
            );
            return null;
        }

        if (STATE.loading) return null;

        STATE.loading = true;
        updateControls();

        showMessage(
            "Analyzing available SIEM evidence..."
        );

        const version = ++STATE.requestVersion;

        const controller = new AbortController();
        STATE.requestController = controller;

        try {
            const result = await apiRequest(
                "/ask",
                {
                    method: "POST",
                    body: {
                        case_id: STATE.caseId,
                        question: normalized,
                    },
                    signal: controller.signal,
                }
            );

            if (version !== STATE.requestVersion) {
                return null;
            }

            addHistory({
                question: normalized,
                response: result,
                timestamp: new Date().toISOString(),
            });

            STATE.lastResponse = result;

            renderAll();

            showMessage(
                "Evidence-based analysis completed.",
                "success"
            );

            return result;
        } catch (error) {
            if (version === STATE.requestVersion) {
                showMessage(
                    error.message,
                    "error"
                );
            }

            return null;
        } finally {
            if (version === STATE.requestVersion) {
                STATE.loading = false;
                STATE.requestController = null;
                updateControls();
            }
        }
    }

    // ========================================================
    // PRESET INVESTIGATIONS
    // ========================================================

    async function investigate(analysisType) {
        if (!STATE.caseId) {
            showMessage(
                "Select a case before running an investigation.",
                "error"
            );
            return null;
        }

        const preset = ANALYSIS_TYPES.find(
            (item) => item.id === analysisType
        );

        if (!preset) {
            showMessage(
                "Unknown investigation type.",
                "error"
            );
            return null;
        }

        if (STATE.loading) return null;

        STATE.loading = true;
        updateControls();

        showMessage(
            `Running ${preset.label} analysis...`
        );

        try {
            const result = await apiRequest(
                "/investigate",
                {
                    method: "POST",
                    body: {
                        case_id: STATE.caseId,
                        analysis_type: analysisType,
                    },
                }
            );

            STATE.activeAnalysis = analysisType;
            STATE.lastResponse = result;

            addHistory({
                question: preset.question,
                response: result,
                timestamp: new Date().toISOString(),
            });

            renderAll();

            showMessage(
                `${preset.label} completed.`,
                "success"
            );

            return result;
        } catch (error) {
            showMessage(
                error.message,
                "error"
            );

            return null;
        } finally {
            STATE.loading = false;
            updateControls();
        }
    }

    // ========================================================
    // BATCH INVESTIGATION
    // ========================================================

    async function runBatch(questions) {
        if (!STATE.caseId) {
            showMessage(
                "Select a case first.",
                "error"
            );
            return null;
        }

        if (!Array.isArray(questions)) {
            throw new Error(
                "Questions must be an array."
            );
        }

        const normalized = questions
            .map((question) =>
                String(question).trim()
            )
            .filter(
                (question) =>
                    question.length >= 3 &&
                    question.length <= 1000
            )
            .slice(0, 10);

        if (!normalized.length) {
            showMessage(
                "Provide at least one valid question.",
                "error"
            );
            return null;
        }

        if (STATE.loading) return null;

        STATE.loading = true;
        updateControls();

        showMessage(
            "Running batch investigation..."
        );

        try {
            const result = await apiRequest(
                "/batch",
                {
                    method: "POST",
                    body: {
                        case_id: STATE.caseId,
                        questions: normalized,
                    },
                }
            );

            const answers =
                Array.isArray(result)
                    ? result
                    : result?.answers ||
                      result?.results ||
                      [];

            if (Array.isArray(answers)) {
                answers.forEach((response, index) => {
                    addHistory({
                        question:
                            response.question ||
                            normalized[index] ||
                            "Investigation question",
                        response,
                        timestamp:
                            new Date().toISOString(),
                    });
                });

                if (answers.length) {
                    STATE.lastResponse =
                        answers[answers.length - 1];
                }
            }

            renderAll();

            showMessage(
                "Batch investigation completed.",
                "success"
            );

            return result;
        } catch (error) {
            showMessage(
                error.message,
                "error"
            );

            return null;
        } finally {
            STATE.loading = false;
            updateControls();
        }
    }

    // ========================================================
    // HISTORY MANAGEMENT
    // ========================================================

    function addHistory(entry) {
        STATE.history.push(entry);

        if (STATE.history.length > CONFIG.maxHistory) {
            STATE.history = STATE.history.slice(
                -CONFIG.maxHistory
            );
        }
    }

    function clearHistory() {
        STATE.history = [];
        STATE.lastResponse = null;

        renderAll();

        showMessage(
            "Local conversation history cleared.",
            "success"
        );
    }

    // ========================================================
    // CHAT RENDERING
    // ========================================================

    function renderHistory() {
        const container = $("copilot-chat");

        if (!container) return;

        clear(container);

        if (!STATE.history.length) {
            container.appendChild(
                el(
                    "p",
                    "copilot-empty",
                    "Select a case and ask a question about its SIEM evidence."
                )
            );
            return;
        }

        STATE.history.forEach((entry) => {
            const userMessage = el(
                "div",
                "copilot-chat-message copilot-user-message"
            );

            userMessage.append(
                el("strong", "", "SOC Analyst"),
                el("p", "", entry.question)
            );

            const assistantMessage = el(
                "div",
                "copilot-chat-message copilot-assistant-message"
            );

            const response = entry.response || {};

            assistantMessage.append(
                el("strong", "", "CyberLab SOC Copilot"),
                el(
                    "p",
                    "",
                    response.answer ||
                    "No analysis response available."
                )
            );

            const evidenceCount = Array.isArray(
                response.evidence_event_ids
            )
                ? response.evidence_event_ids.length
                : 0;

            const meta = el(
                "div",
                "copilot-response-meta"
            );

            meta.append(
                el(
                    "span",
                    "",
                    `Evidence events: ${evidenceCount}`
                ),
                el(
                    "span",
                    "",
                    `Analysis: ${
                        response.question_category ||
                        "summary"
                    }`
                )
            );

            assistantMessage.appendChild(meta);

            if (response.uncertainty) {
                assistantMessage.appendChild(
                    el(
                        "small",
                        "copilot-uncertainty",
                        response.uncertainty
                    )
                );
            }

            if (Array.isArray(response.recommendations)) {
                const heading = el(
                    "h4",
                    "",
                    "Analyst Recommendations"
                );

                const list = el("ul");

                response.recommendations.forEach(
                    (recommendation) => {
                        list.appendChild(
                            el("li", "", recommendation)
                        );
                    }
                );

                assistantMessage.append(
                    heading,
                    list
                );
            }

            container.append(
                userMessage,
                assistantMessage
            );
        });

        container.scrollTop =
            container.scrollHeight;
    }

    // ========================================================
    // EVIDENCE PANEL
    // ========================================================

    function renderEvidence() {
        const container = $("copilot-evidence");

        if (!container) return;

        clear(container);

        const response = STATE.lastResponse;

        if (!response) {
            container.appendChild(
                el(
                    "p",
                    "",
                    "Evidence will appear after an investigation."
                )
            );
            return;
        }

        const evidenceIds =
            response.evidence_event_ids || [];

        container.appendChild(
            el(
                "h3",
                "",
                `Supporting Evidence (${evidenceIds.length})`
            )
        );

        if (!evidenceIds.length) {
            container.appendChild(
                el(
                    "p",
                    "",
                    "No SIEM event evidence is associated with this response."
                )
            );
        }

        evidenceIds.forEach((id) => {
            const item = el(
                "div",
                "copilot-evidence-item"
            );

            item.append(
                el("strong", "", "Event ID"),
                el("code", "", id)
            );

            container.appendChild(item);
        });

        if (response.evidence_summary) {
            const pre = el(
                "pre",
                "copilot-json",
                JSON.stringify(
                    response.evidence_summary,
                    null,
                    2
                )
            );

            container.appendChild(pre);
        }

        container.appendChild(
            el(
                "p",
                "copilot-evidence-notice",
                "Correlation is heuristic. Validate findings against original source logs."
            )
        );
    }

    // ========================================================
    // RISK ASSESSMENT
    // ========================================================

    function renderRisk() {
        const container = $("copilot-risk");

        if (!container) return;

        clear(container);

        const risk =
            STATE.lastResponse?.risk_assessment;

        if (!risk) {
            container.appendChild(
                el(
                    "p",
                    "",
                    "Risk assessment is not available."
                )
            );
            return;
        }

        container.appendChild(
            el("h3", "", "Risk Assessment")
        );

        for (const [key, value] of Object.entries(risk)) {
            const row = el(
                "div",
                "copilot-risk-row"
            );

            row.append(
                el(
                    "strong",
                    "",
                    `${key.replaceAll("_", " ")}: `
                ),
                el(
                    "span",
                    "",
                    typeof value === "object"
                        ? JSON.stringify(value)
                        : value
                )
            );

            container.appendChild(row);
        }
    }

    // ========================================================
    // INDICATORS OF COMPROMISE
    // ========================================================

    function renderIndicators() {
        const container = $("copilot-indicators");

        if (!container) return;

        clear(container);

        const indicators =
            STATE.lastResponse?.indicators;

        if (!indicators) {
            container.appendChild(
                el(
                    "p",
                    "",
                    "No indicator analysis available."
                )
            );
            return;
        }

        container.appendChild(
            el(
                "h3",
                "",
                "Observed Security Indicators"
            )
        );

        if (Array.isArray(indicators)) {
            indicators.forEach((indicator) => {
                container.appendChild(
                    el(
                        "div",
                        "copilot-indicator-item",
                        typeof indicator === "object"
                            ? JSON.stringify(indicator)
                            : indicator
                    )
                );
            });
        } else if (typeof indicators === "object") {
            for (const [type, values] of Object.entries(indicators)) {
                container.appendChild(
                    el(
                        "h4",
                        "",
                        type.replaceAll("_", " ")
                    )
                );

                const list = el("ul");

                const items = Array.isArray(values)
                    ? values
                    : [values];

                items.forEach((value) => {
                    list.appendChild(
                        el(
                            "li",
                            "",
                            typeof value === "object"
                                ? JSON.stringify(value)
                                : value
                        )
                    );
                });

                container.appendChild(list);
            }
        }

        container.appendChild(
            el(
                "p",
                "copilot-evidence-notice",
                "Observed indicators are not automatically confirmed malicious."
            )
        );
    }

    // ========================================================
    // INCIDENT TIMELINE
    // ========================================================

    function renderTimeline() {
        const container = $("copilot-timeline");

        if (!container) return;

        clear(container);

        const timeline =
            STATE.lastResponse?.timeline;

        if (!Array.isArray(timeline) || !timeline.length) {
            container.appendChild(
                el(
                    "p",
                    "",
                    "No timeline events available."
                )
            );
            return;
        }

        container.appendChild(
            el("h3", "", "Incident Timeline")
        );

        timeline.forEach((event, index) => {
            const item = el(
                "div",
                "copilot-timeline-item"
            );

            if (typeof event === "string") {
                item.textContent = event;
            } else {
                item.append(
                    el(
                        "strong",
                        "",
                        event.event_type ||
                        event.label ||
                        `Event ${index + 1}`
                    ),
                    el(
                        "small",
                        "",
                        formatDate(event.timestamp)
                    ),
                    el(
                        "p",
                        "",
                        event.description ||
                        event.summary ||
                        ""
                    )
                );
            }

            container.appendChild(item);
        });
    }

    // ========================================================
    // MITRE ATT&CK PANEL
    // ========================================================

    function renderMITRE() {
        const container = $("copilot-mitre");

        if (!container) return;

        clear(container);

        const techniques =
            STATE.lastResponse?.mitre_techniques || [];

        if (!techniques.length) {
            container.appendChild(
                el(
                    "p",
                    "",
                    "No MITRE ATT&CK techniques mapped."
                )
            );
            return;
        }

        container.appendChild(
            el(
                "h3",
                "",
                "MITRE ATT&CK Mapping"
            )
        );

        techniques.forEach((technique) => {
            const value =
                typeof technique === "string"
                    ? technique
                    : technique.id ||
                      technique.technique ||
                      JSON.stringify(technique);

            container.appendChild(
                el(
                    "span",
                    "copilot-mitre-badge",
                    value
                )
            );
        });
    }

    // ========================================================
    // SUGGESTED QUESTIONS
    // ========================================================

    function renderSuggestedQuestions() {
        const container = $("copilot-suggestions");

        if (!container) return;

        clear(container);

        ANALYSIS_TYPES.forEach((item) => {
            const button = createButton(
                item.label,
                () => investigate(item.id),
                "copilot-suggestion-button"
            );

            button.title = item.question;

            container.appendChild(button);
        });
    }

    // ========================================================
    // CAPABILITIES
    // ========================================================

    async function loadCapabilities() {
        try {
            const result = await apiRequest(
                "/capabilities"
            );

            STATE.capabilities = result;

            const container = $("copilot-capabilities");

            if (container) {
                clear(container);

                container.appendChild(
                    el(
                        "pre",
                        "copilot-json",
                        JSON.stringify(result, null, 2)
                    )
                );
            }
        } catch {
            // Optional metadata endpoint.
        }
    }

    // ========================================================
    // AVAILABLE QUESTIONS
    // ========================================================

    async function loadQuestions() {
        try {
            const result = await apiRequest(
                "/questions"
            );

            STATE.questions = Array.isArray(result)
                ? result
                : result?.questions || [];

        } catch {
            STATE.questions = [];
        }
    }

    // ========================================================
    // EXPORT REPORT
    // ========================================================

    function exportReport() {
        if (!STATE.caseId || !STATE.history.length) {
            showMessage(
                "Run an investigation before exporting.",
                "error"
            );
            return;
        }

        const report = {
            title: "CyberLab AI SOC Investigation Report",
            case_id: STATE.caseId,
            generated_at: new Date().toISOString(),
            analysis_engine:
                "deterministic_evidence_summary",
            external_llm_called: false,
            actions_executed: false,
            history: STATE.history,
            notice:
                "Findings are based on locally ingested SIEM evidence. Analyst verification is required.",
        };

        const blob = new Blob(
            [JSON.stringify(report, null, 2)],
            {
                type: "application/json",
            }
        );

        const url = URL.createObjectURL(blob);

        const link = document.createElement("a");

        link.href = url;
        link.download =
            `soc-investigation-${STATE.caseId}.json`;

        document.body.appendChild(link);
        link.click();
        link.remove();

        setTimeout(
            () => URL.revokeObjectURL(url),
            1000
        );
    }

    // ========================================================
    // RENDER ALL
    // ========================================================

    function renderAll() {
        renderHistory();
        renderEvidence();
        renderRisk();
        renderIndicators();
        renderTimeline();
        renderMITRE();

        setText(
            "copilot-active-case",
            STATE.caseId || "No case selected"
        );
    }

    // ========================================================
    // CONTROLS
    // ========================================================

    function updateControls() {
        const ids = [
            "copilot-ask",
            "copilot-analyze",
            "copilot-batch",
        ];

        ids.forEach((id) => {
            const button = $(id);

            if (button) {
                button.disabled = STATE.loading;
            }
        });
    }

    // ========================================================
    // INITIALIZATION
    // ========================================================

    function init() {
        if (STATE.initialized) return;

        const root = $("soc-copilot-root");

        if (!root) return;

        STATE.initialized = true;

        const caseInput = $("copilot-case-id");
        const questionInput = $("copilot-question");

        $("copilot-load-case")?.addEventListener(
            "click",
            () => loadCase(caseInput?.value)
        );

        caseInput?.addEventListener(
            "keydown",
            (event) => {
                if (event.key === "Enter") {
                    loadCase(event.target.value);
                }
            }
        );

        $("copilot-ask")?.addEventListener(
            "click",
            () => ask(questionInput?.value)
        );

        questionInput?.addEventListener(
            "keydown",
            (event) => {
                if (
                    event.key === "Enter" &&
                    !event.shiftKey
                ) {
                    event.preventDefault();
                    ask(event.target.value);
                }
            }
        );

        $("copilot-analyze")?.addEventListener(
            "click",
            () => {
                const select = $("copilot-analysis-type");

                investigate(
                    select?.value || "summary"
                );
            }
        );

        $("copilot-batch")?.addEventListener(
            "click",
            () => {
                const questions = ANALYSIS_TYPES.map(
                    (item) => item.question
                );

                runBatch(questions);
            }
        );

        $("copilot-clear")?.addEventListener(
            "click",
            clearHistory
        );

        $("copilot-export")?.addEventListener(
            "click",
            exportReport
        );

        renderSuggestedQuestions();

        loadCapabilities();
        loadQuestions();

        const params = new URLSearchParams(
            window.location.search
        );

        const initialCase =
            params.get("case_id") ||
            params.get("case");

        if (initialCase) {
            loadCase(initialCase);
        }

        renderAll();
        updateControls();
    }

    // ========================================================
    // PUBLIC API
    // ========================================================

    window.CyberLabSOCCopilot = {
        init,
        loadCase,
        ask,
        investigate,
        runBatch,
        clearHistory,
        exportReport,
        getState: () => ({
            caseId: STATE.caseId,
            history: STATE.history,
            lastResponse: STATE.lastResponse,
            capabilities: STATE.capabilities,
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
})();
