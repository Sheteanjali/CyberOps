
/**
 * CyberLab AI - Advanced Attack Chain Reconstruction
 *
 * Backend:
 * GET /api/cases/{case_id}/chain
 *
 * Features:
 * - Real SIEM case integration
 * - Interactive SVG attack graph
 * - Chronological attack timeline
 * - MITRE ATT&CK technique display
 * - Event evidence inspection
 * - Search and event filtering
 * - Zoom and pan
 * - JSON export
 * - Responsive rendering
 * - Safe DOM rendering
 *
 * IMPORTANT:
 * Graph relationships are investigative hypotheses,
 * not proof of attack causality.
 */

(() => {
    "use strict";

    // ========================================================
    // CONFIGURATION
    // ========================================================

    const CONFIG = {
        apiBase: "/api/cases",
        maxGraphNodes: 100,
        maxGraphEdges: 150,
        nodeRadius: 22,
        columnWidth: 210,
        rowHeight: 125,
        minZoom: 0.35,
        maxZoom: 3,
    };

    const STATE = {
        caseId: null,
        chain: null,
        selectedNode: null,
        search: "",
        filter: "all",
        zoom: 1,
        panX: 0,
        panY: 0,
        loading: false,
        requestController: null,
    };

    const COLORS = {
        "Initial Access": "#6366f1",
        "Execution": "#f59e0b",
        "Persistence": "#8b5cf6",
        "Privilege Escalation": "#ec4899",
        "Defense Evasion": "#ef4444",
        "Credential Access": "#f97316",
        "Discovery": "#06b6d4",
        "Lateral Movement": "#a855f7",
        "Collection": "#14b8a6",
        "Command and Control": "#0ea5e9",
        "Exfiltration": "#dc2626",
        "Impact": "#b91c1c",
        "Unknown": "#64748b",
    };

    // ========================================================
    // DOM HELPERS
    // ========================================================

    function element(tag, className, text) {
        const el = document.createElement(tag);

        if (className) {
            el.className = className;
        }

        if (text !== undefined && text !== null) {
            el.textContent = String(text);
        }

        return el;
    }

    function svgElement(tag, attributes = {}) {
        const el = document.createElementNS(
            "http://www.w3.org/2000/svg",
            tag
        );

        Object.entries(attributes).forEach(([key, value]) => {
            el.setAttribute(key, String(value));
        });

        return el;
    }

    function getRoot() {
        return document.getElementById("attack-chain-root");
    }

    function clear(el) {
        if (el) {
            el.replaceChildren();
        }
    }

    function showMessage(message, type = "info") {
        const target = document.getElementById(
            "attack-chain-message"
        );

        if (!target) return;

        target.textContent = message;
        target.dataset.type = type;
    }

    function formatDate(value) {
        if (!value) return "Unknown";

        const date = new Date(value);

        if (Number.isNaN(date.getTime())) {
            return String(value);
        }

        return date.toLocaleString();
    }

    function safeString(value, fallback = "Unknown") {
        if (value === null || value === undefined) {
            return fallback;
        }

        return String(value);
    }

    // ========================================================
    // API INTEGRATION
    // ========================================================

    async function fetchChain(caseId) {
        const normalized = String(caseId || "").trim();

        if (!normalized) {
            throw new Error("Please enter a SIEM case ID.");
        }

        if (STATE.requestController) {
            STATE.requestController.abort();
        }

        const controller = new AbortController();
        STATE.requestController = controller;

        const url =
            `${CONFIG.apiBase}/` +
            `${encodeURIComponent(normalized)}/chain`;

        const response = await fetch(url, {
            method: "GET",
            headers: {
                Accept: "application/json",
            },
            signal: controller.signal,
        });

        if (!response.ok) {
            if (response.status === 404) {
                throw new Error(
                    "Investigation case not found."
                );
            }

            throw new Error(
                `Unable to load attack chain (${response.status}).`
            );
        }

        const data = await response.json();

        if (
            !data ||
            !Array.isArray(data.nodes) ||
            !Array.isArray(data.edges)
        ) {
            throw new Error(
                "Invalid attack chain response."
            );
        }

        return data;
    }

    // ========================================================
    // GRAPH DATA
    // ========================================================

    function filteredNodes() {
        if (!STATE.chain) return [];

        const query = STATE.search.toLowerCase();

        return STATE.chain.nodes
            .filter((node) => {
                const tactic =
                    node.mitre_tactic || "Unknown";

                if (
                    STATE.filter !== "all" &&
                    tactic !== STATE.filter
                ) {
                    return false;
                }

                if (!query) return true;

                const searchable = [
                    node.id,
                    node.label,
                    node.source_ip,
                    node.hostname,
                    node.username,
                    node.mitre_tactic,
                    node.mitre_technique,
                ]
                    .filter(Boolean)
                    .join(" ")
                    .toLowerCase();

                return searchable.includes(query);
            })
            .slice(0, CONFIG.maxGraphNodes);
    }

    function filteredEdges(nodes) {
        if (!STATE.chain) return [];

        const ids = new Set(
            nodes.map((node) => String(node.id))
        );

        return STATE.chain.edges
            .filter(
                (edge) =>
                    ids.has(String(edge.source)) &&
                    ids.has(String(edge.target))
            )
            .slice(0, CONFIG.maxGraphEdges);
    }

    function getNodeColor(node) {
        return COLORS[node.mitre_tactic] || COLORS.Unknown;
    }

    function getTactics() {
        if (!STATE.chain) return [];

        return [
            ...new Set(
                STATE.chain.nodes
                    .map(
                        (node) =>
                            node.mitre_tactic || "Unknown"
                    )
            ),
        ].sort();
    }

    // ========================================================
    // GRAPH LAYOUT
    // ========================================================

    function buildLayout(nodes) {
        const ordered = [...nodes].sort((a, b) => {
            const aTime = Date.parse(a.timestamp || "");
            const bTime = Date.parse(b.timestamp || "");

            const aValid = Number.isFinite(aTime);
            const bValid = Number.isFinite(bTime);

            if (aValid && bValid && aTime !== bTime) {
                return aTime - bTime;
            }

            if (aValid !== bValid) {
                return aValid ? -1 : 1;
            }

            return String(a.id).localeCompare(
                String(b.id)
            );
        });

        const columns = Math.max(
            1,
            Math.min(5, Math.ceil(Math.sqrt(ordered.length)))
        );

        const positions = new Map();

        ordered.forEach((node, index) => {
            const col = index % columns;
            const row = Math.floor(index / columns);

            positions.set(String(node.id), {
                x: 110 + col * CONFIG.columnWidth,
                y: 90 + row * CONFIG.rowHeight,
            });
        });

        return {
            positions,
            width:
                Math.max(1, columns) *
                CONFIG.columnWidth +
                40,
            height:
                Math.max(
                    1,
                    Math.ceil(ordered.length / columns)
                ) *
                CONFIG.rowHeight +
                60,
        };
    }

    // ========================================================
    // SVG GRAPH RENDERING
    // ========================================================

    function renderGraph() {
        const container = document.getElementById(
            "attack-chain-graph"
        );

        if (!container) return;

        clear(container);

        const nodes = filteredNodes();
        const edges = filteredEdges(nodes);

        if (!nodes.length) {
            container.appendChild(
                element(
                    "p",
                    "ac-empty",
                    "No matching events found."
                )
            );
            return;
        }

        const layout = buildLayout(nodes);

        const svg = svgElement("svg", {
            viewBox:
                `0 0 ${layout.width} ${layout.height}`,
            width: "100%",
            height: "100%",
            role: "img",
            "aria-label": "Attack chain relationship graph",
        });

        svg.style.minHeight = "440px";
        svg.style.background = "#0f172a";
        svg.style.borderRadius = "14px";
        svg.style.touchAction = "none";
        svg.style.cursor = "grab";

        const viewport = svgElement("g");

        const edgeLayer = svgElement("g");
        const nodeLayer = svgElement("g");

        viewport.append(edgeLayer, nodeLayer);
        svg.appendChild(viewport);

        function applyTransform() {
            viewport.setAttribute(
                "transform",
                `translate(${STATE.panX} ${STATE.panY}) ` +
                `scale(${STATE.zoom})`
            );
        }

        // ----------------------------------------------------
        // EDGES
        // ----------------------------------------------------

        edges.forEach((edge) => {
            const source = layout.positions.get(
                String(edge.source)
            );

            const target = layout.positions.get(
                String(edge.target)
            );

            if (!source || !target) return;

            const line = svgElement("line", {
                x1: source.x,
                y1: source.y,
                x2: target.x,
                y2: target.y,
                stroke: "#64748b",
                "stroke-width": 1.5,
                "stroke-dasharray":
                    edge.inferred === false ? "0" : "5 5",
                opacity: 0.65,
            });

            const title = svgElement("title");
            title.textContent =
                edge.reason ||
                "Inferred event relationship";

            line.appendChild(title);
            edgeLayer.appendChild(line);
        });

        // ----------------------------------------------------
        // NODES
        // ----------------------------------------------------

        nodes.forEach((node) => {
            const position = layout.positions.get(
                String(node.id)
            );

            if (!position) return;

            const group = svgElement("g", {
                transform:
                    `translate(${position.x} ${position.y})`,
                tabindex: "0",
                role: "button",
                "aria-label":
                    `Inspect ${safeString(node.label)}`,
            });

            group.style.cursor = "pointer";

            const circle = svgElement("circle", {
                r: CONFIG.nodeRadius,
                fill: getNodeColor(node),
                stroke:
                    STATE.selectedNode === String(node.id)
                        ? "#ffffff"
                        : "#cbd5e1",
                "stroke-width":
                    STATE.selectedNode === String(node.id)
                        ? 4
                        : 1.5,
            });

            const number = svgElement("text", {
                x: 0,
                y: 5,
                "text-anchor": "middle",
                "font-size": 12,
                "font-weight": "700",
                fill: "#ffffff",
            });

            number.textContent = String(
                nodes.indexOf(node) + 1
            );

            const label = svgElement("text", {
                x: 0,
                y: 43,
                "text-anchor": "middle",
                "font-size": 11,
                fill: "#e2e8f0",
            });

            const shortLabel = safeString(
                node.label
            ).slice(0, 25);

            label.textContent = shortLabel;

            const tactic = svgElement("text", {
                x: 0,
                y: 59,
                "text-anchor": "middle",
                "font-size": 10,
                fill: "#94a3b8",
            });

            tactic.textContent = safeString(
                node.mitre_tactic,
                "Unmapped"
            ).slice(0, 26);

            group.append(
                circle,
                number,
                label,
                tactic
            );

            group.addEventListener("click", () => {
                selectNode(node.id);
            });

            group.addEventListener("keydown", (event) => {
                if (
                    event.key === "Enter" ||
                    event.key === " "
                ) {
                    event.preventDefault();
                    selectNode(node.id);
                }
            });

            nodeLayer.appendChild(group);
        });

        // ----------------------------------------------------
        // ZOOM
        // ----------------------------------------------------

        svg.addEventListener(
            "wheel",
            (event) => {
                event.preventDefault();

                const factor =
                    event.deltaY < 0 ? 1.1 : 0.9;

                STATE.zoom = Math.max(
                    CONFIG.minZoom,
                    Math.min(
                        CONFIG.maxZoom,
                        STATE.zoom * factor
                    )
                );

                applyTransform();
            },
            { passive: false }
        );

        // ----------------------------------------------------
        // PAN
        // ----------------------------------------------------

        let dragging = false;
        let lastX = 0;
        let lastY = 0;

        svg.addEventListener(
            "pointerdown",
            (event) => {
                if (event.target.closest("g[role='button']")) {
                    return;
                }

                dragging = true;
                lastX = event.clientX;
                lastY = event.clientY;

                svg.setPointerCapture(event.pointerId);
                svg.style.cursor = "grabbing";
            }
        );

        svg.addEventListener(
            "pointermove",
            (event) => {
                if (!dragging) return;

                const rect = svg.getBoundingClientRect();

                const scaleX =
                    layout.width / rect.width;

                const scaleY =
                    layout.height / rect.height;

                STATE.panX +=
                    (event.clientX - lastX) * scaleX;

                STATE.panY +=
                    (event.clientY - lastY) * scaleY;

                lastX = event.clientX;
                lastY = event.clientY;

                applyTransform();
            }
        );

        function stopDragging() {
            dragging = false;
            svg.style.cursor = "grab";
        }

        svg.addEventListener(
            "pointerup",
            stopDragging
        );

        svg.addEventListener(
            "pointercancel",
            stopDragging
        );

        applyTransform();
        container.appendChild(svg);
    }

    // ========================================================
    // NODE EVIDENCE INSPECTOR
    // ========================================================

    function selectNode(nodeId) {
        STATE.selectedNode = String(nodeId);

        renderGraph();
        renderEvidence();
    }

    function addDetail(parent, label, value) {
        const row = element(
            "div",
            "ac-detail-row"
        );

        const heading = element(
            "strong",
            "",
            label + ": "
        );

        const content = element(
            "span",
            "",
            safeString(value)
        );

        row.append(heading, content);
        parent.appendChild(row);
    }

    function renderEvidence() {
        const container = document.getElementById(
            "attack-chain-evidence"
        );

        if (!container) return;

        clear(container);

        if (!STATE.chain || !STATE.selectedNode) {
            container.appendChild(
                element(
                    "p",
                    "",
                    "Select an event to inspect its evidence."
                )
            );
            return;
        }

        const node = STATE.chain.nodes.find(
            (item) =>
                String(item.id) === STATE.selectedNode
        );

        if (!node) return;

        container.appendChild(
            element(
                "h3",
                "",
                safeString(node.label)
            )
        );

        addDetail(
            container,
            "Event ID",
            node.id
        );

        addDetail(
            container,
            "Timestamp",
            formatDate(node.timestamp)
        );

        addDetail(
            container,
            "Source IP",
            node.source_ip
        );

        addDetail(
            container,
            "Username",
            node.username
        );

        addDetail(
            container,
            "Hostname",
            node.hostname
        );

        addDetail(
            container,
            "MITRE Tactic",
            node.mitre_tactic
        );

        addDetail(
            container,
            "MITRE Technique",
            node.mitre_technique
        );

        const evidenceHeading = element(
            "h4",
            "",
            "Original SIEM Evidence"
        );

        const pre = element(
            "pre",
            "ac-evidence-json"
        );

        pre.textContent = JSON.stringify(
            node.evidence || {},
            null,
            2
        );

        container.append(
            evidenceHeading,
            pre
        );
    }

    // ========================================================
    // TIMELINE
    // ========================================================

    function renderTimeline() {
        const container = document.getElementById(
            "attack-chain-timeline"
        );

        if (!container) return;

        clear(container);

        const nodes = filteredNodes().sort(
            (a, b) =>
                (Date.parse(a.timestamp) || 0) -
                (Date.parse(b.timestamp) || 0)
        );

        if (!nodes.length) {
            container.appendChild(
                element(
                    "p",
                    "",
                    "No timeline events available."
                )
            );
            return;
        }

        nodes.forEach((node) => {
            const item = element(
                "button",
                "ac-timeline-item"
            );

            item.type = "button";

            const time = element(
                "small",
                "",
                formatDate(node.timestamp)
            );

            const label = element(
                "strong",
                "",
                safeString(node.label)
            );

            const tactic = element(
                "span",
                "",
                safeString(
                    node.mitre_tactic,
                    "Unmapped"
                )
            );

            item.append(
                time,
                label,
                tactic
            );

            item.addEventListener(
                "click",
                () => selectNode(node.id)
            );

            container.appendChild(item);
        });
    }

    // ========================================================
    // SUMMARY
    // ========================================================

    function renderSummary() {
        const container = document.getElementById(
            "attack-chain-summary"
        );

        if (!container) return;

        clear(container);

        if (!STATE.chain) return;

        const nodes = STATE.chain.nodes;
        const edges = STATE.chain.edges;

        const techniques = new Set(
            nodes
                .map(
                    (node) =>
                        node.mitre_technique
                )
                .filter(Boolean)
        );

        const metrics = [
            ["Events", nodes.length],
            ["Relationships", edges.length],
            ["MITRE Techniques", techniques.size],
        ];

        metrics.forEach(([label, value]) => {
            const card = element(
                "div",
                "ac-metric"
            );

            card.append(
                element("strong", "", value),
                element("span", "", label)
            );

            container.appendChild(card);
        });

        if (STATE.chain.caution) {
            container.appendChild(
                element(
                    "p",
                    "ac-caution",
                    STATE.chain.caution
                )
            );
        }
    }

    // ========================================================
    // FILTERS
    // ========================================================

    function renderFilters() {
        const select = document.getElementById(
            "attack-chain-filter"
        );

        if (!select) return;

        clear(select);

        const options = [
            "all",
            ...getTactics(),
        ];

        options.forEach((value) => {
            const option = element(
                "option",
                "",
                value === "all"
                    ? "All MITRE Tactics"
                    : value
            );

            option.value = value;
            select.appendChild(option);
        });

        select.value = STATE.filter;
    }

    // ========================================================
    // EXPORT
    // ========================================================

    function exportJSON() {
        if (!STATE.chain) {
            showMessage(
                "Load an investigation first.",
                "error"
            );
            return;
        }

        const content = JSON.stringify(
            STATE.chain,
            null,
            2
        );

        const blob = new Blob(
            [content],
            { type: "application/json" }
        );

        const url = URL.createObjectURL(blob);

        const anchor = document.createElement("a");

        anchor.href = url;
        anchor.download =
            `attack-chain-${STATE.caseId}.json`;

        document.body.appendChild(anchor);
        anchor.click();
        anchor.remove();

        URL.revokeObjectURL(url);
    }

    // ========================================================
    // LOAD INVESTIGATION
    // ========================================================

    async function load(caseId) {
        if (STATE.loading) return;

        STATE.loading = true;

        showMessage(
            "Loading investigation evidence..."
        );

        try {
            const chain = await fetchChain(caseId);

            STATE.caseId = String(caseId).trim();
            STATE.chain = chain;
            STATE.selectedNode = null;
            STATE.zoom = 1;
            STATE.panX = 0;
            STATE.panY = 0;
            STATE.search = "";
            STATE.filter = "all";

            const searchInput = document.getElementById(
                "attack-chain-search"
            );

            if (searchInput) {
                searchInput.value = "";
            }

            renderFilters();
            renderAll();

            showMessage(
                `Loaded ${chain.nodes.length} events and ` +
                `${chain.edges.length} relationships.`,
                "success"
            );
        } catch (error) {
            if (error.name !== "AbortError") {
                showMessage(
                    error.message ||
                    "Unable to load investigation.",
                    "error"
                );
            }
        } finally {
            STATE.loading = false;
        }
    }

    // ========================================================
    // RENDER ALL
    // ========================================================

    function renderAll() {
        renderSummary();
        renderGraph();
        renderTimeline();
        renderEvidence();
    }

    // ========================================================
    // INITIALIZATION
    // ========================================================

    function init() {
        const root = getRoot();

        if (!root) {
            return;
        }

        const caseInput = document.getElementById(
            "attack-chain-case-id"
        );

        const loadButton = document.getElementById(
            "attack-chain-load"
        );

        const searchInput = document.getElementById(
            "attack-chain-search"
        );

        const filterSelect = document.getElementById(
            "attack-chain-filter"
        );

        const exportButton = document.getElementById(
            "attack-chain-export"
        );

        const resetButton = document.getElementById(
            "attack-chain-reset"
        );

        if (loadButton) {
            loadButton.addEventListener(
                "click",
                () => load(caseInput?.value)
            );
        }

        if (caseInput) {
            caseInput.addEventListener(
                "keydown",
                (event) => {
                    if (event.key === "Enter") {
                        load(caseInput.value);
                    }
                }
            );
        }

        if (searchInput) {
            searchInput.addEventListener(
                "input",
                (event) => {
                    STATE.search =
                        event.target.value.trim();

                    renderGraph();
                    renderTimeline();
                }
            );
        }

        if (filterSelect) {
            filterSelect.addEventListener(
                "change",
                (event) => {
                    STATE.filter =
                        event.target.value;

                    renderGraph();
                    renderTimeline();
                }
            );
        }

        if (exportButton) {
            exportButton.addEventListener(
                "click",
                exportJSON
            );
        }

        if (resetButton) {
            resetButton.addEventListener(
                "click",
                () => {
                    STATE.zoom = 1;
                    STATE.panX = 0;
                    STATE.panY = 0;

                    renderGraph();
                }
            );
        }

        const params = new URLSearchParams(
            window.location.search
        );

        const initialCase =
            params.get("case_id") ||
            params.get("case");

        if (initialCase) {
            if (caseInput) {
                caseInput.value = initialCase;
            }

            load(initialCase);
        }
    }

    // ========================================================
    // PUBLIC API
    // ========================================================

    window.CyberLabAttackChain = {
        init,
        load,
        render: renderAll,
        exportJSON,
        getState: () => ({
            caseId: STATE.caseId,
            chain: STATE.chain,
            selectedNode: STATE.selectedNode,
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
