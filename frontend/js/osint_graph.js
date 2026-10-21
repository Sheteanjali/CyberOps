
/**
 * CyberLab AI - Advanced OSINT Intelligence Graph
 * File: frontend/js/osint_graph.js
 *
 * Backend:
 * GET /api/intelligence/{case_id}/graph
 *
 * Uses actual SIEM evidence only.
 * No fabricated intelligence or live OSINT lookups.
 */

(() => {
    "use strict";

    const CONFIG = {
        apiBase: "/api/intelligence",
        maxNodes: 500,
        maxEdges: 1000,
        nodeRadius: 19,
        minZoom: 0.3,
        maxZoom: 3,
        timeout: 20000,
    };

    const TYPES = {
        event: { color: "#6366f1", label: "Security Event" },
        ip: { color: "#2563eb", label: "IP Address" },
        domain: { color: "#059669", label: "Domain" },
        url: { color: "#d97706", label: "URL" },
        email: { color: "#db2777", label: "Email" },
        hash: { color: "#7c3aed", label: "File Hash" },
        host: { color: "#0891b2", label: "Hostname" },
        user: { color: "#475569", label: "Username" },
    };

    const STATE = {
        initialized: false,
        caseId: "",
        data: null,
        selectedId: null,
        search: "",
        filter: "all",
        zoom: 1,
        panX: 0,
        panY: 0,
        positions: new Map(),
        loading: false,
        controller: null,
        requestId: 0,
    };

    // ========================================================
    // DOM HELPERS
    // ========================================================

    const $ = (id) => document.getElementById(id);

    function el(tag, className = "", value = null) {
        const element = document.createElement(tag);

        if (className) element.className = className;

        if (value !== null && value !== undefined) {
            element.textContent = String(value);
        }

        return element;
    }

    function svgEl(tag, attrs = {}) {
        const element = document.createElementNS(
            "http://www.w3.org/2000/svg",
            tag
        );

        for (const [key, value] of Object.entries(attrs)) {
            element.setAttribute(key, String(value));
        }

        return element;
    }

    function clear(target) {
        if (target) target.replaceChildren();
    }

    function text(id, value) {
        const target = $(id);
        if (target) target.textContent = String(value);
    }

    function message(value, type = "info") {
        const target = $("osint-message");

        if (target) {
            target.textContent = value;
            target.dataset.type = type;
        }
    }

    function safe(value, fallback = "Unknown") {
        return value === null || value === undefined
            ? fallback
            : String(value);
    }

    function short(value, length = 24) {
        const string = safe(value);
        return string.length > length
            ? string.slice(0, length - 1) + "…"
            : string;
    }

    function normalizeId(value) {
        return String(value ?? "").trim();
    }

    function getType(type) {
        return TYPES[type] || {
            color: "#64748b",
            label: safe(type, "Other"),
        };
    }

    // ========================================================
    // API
    // ========================================================

    async function fetchGraph(caseId) {
        const id = normalizeId(caseId);

        if (!id) {
            throw new Error("Please enter a SIEM case ID.");
        }

        if (STATE.controller) {
            STATE.controller.abort();
        }

        const controller = new AbortController();
        STATE.controller = controller;

        const timeout = setTimeout(
            () => controller.abort(),
            CONFIG.timeout
        );

        try {
            const response = await fetch(
                `${CONFIG.apiBase}/${encodeURIComponent(id)}/graph`,
                {
                    method: "GET",
                    headers: { Accept: "application/json" },
                    signal: controller.signal,
                }
            );

            let result = null;

            try {
                result = await response.json();
            } catch {
                // The API may return an empty or invalid body.
            }

            if (!response.ok) {
                if (response.status === 404) {
                    throw new Error(
                        "SIEM investigation case not found."
                    );
                }

                const detail = result?.detail;

                throw new Error(
                    typeof detail === "string"
                        ? detail
                        : `Graph request failed (${response.status}).`
                );
            }

            if (
                !result ||
                !Array.isArray(result.nodes) ||
                !Array.isArray(result.edges)
            ) {
                throw new Error(
                    "Backend returned an invalid graph structure."
                );
            }

            return result;
        } catch (error) {
            if (error.name === "AbortError") {
                throw new Error(
                    "Graph request cancelled or timed out."
                );
            }

            throw error;
        } finally {
            clearTimeout(timeout);

            if (STATE.controller === controller) {
                STATE.controller = null;
            }
        }
    }

    // ========================================================
    // GRAPH DATA
    // ========================================================

    function visibleNodes() {
        if (!STATE.data) return [];

        const query = STATE.search.toLowerCase();

        return STATE.data.nodes
            .filter((node) => {
                if (
                    STATE.filter !== "all" &&
                    node.type !== STATE.filter
                ) {
                    return false;
                }

                if (!query) return true;

                const searchable = [
                    node.id,
                    node.label,
                    node.type,
                    JSON.stringify(node.attributes || {}),
                ]
                    .filter(Boolean)
                    .join(" ")
                    .toLowerCase();

                return searchable.includes(query);
            })
            .slice(0, CONFIG.maxNodes);
    }

    function visibleEdges(nodes) {
        if (!STATE.data) return [];

        const ids = new Set(
            nodes.map((node) => String(node.id))
        );

        return STATE.data.edges
            .filter(
                (edge) =>
                    ids.has(String(edge.source)) &&
                    ids.has(String(edge.target))
            )
            .slice(0, CONFIG.maxEdges);
    }

    function getAvailableTypes() {
        if (!STATE.data) return [];

        return [...new Set(
            STATE.data.nodes.map((node) => node.type)
        )].sort();
    }

    function connectedEdges(nodeId) {
        if (!STATE.data) return [];

        return STATE.data.edges.filter(
            (edge) =>
                String(edge.source) === String(nodeId) ||
                String(edge.target) === String(nodeId)
        );
    }

    function connectedNodes(nodeId) {
        if (!STATE.data) return [];

        const ids = new Set();

        connectedEdges(nodeId).forEach((edge) => {
            ids.add(String(edge.source));
            ids.add(String(edge.target));
        });

        ids.delete(String(nodeId));

        return STATE.data.nodes.filter(
            (node) => ids.has(String(node.id))
        );
    }

    // ========================================================
    // GRAPH LAYOUT
    // ========================================================

    function createLayout(nodes) {
        const positions = new Map();

        const grouped = new Map();

        nodes.forEach((node) => {
            const type = node.type || "other";

            if (!grouped.has(type)) {
                grouped.set(type, []);
            }

            grouped.get(type).push(node);
        });

        const groups = [...grouped.entries()];

        const width = Math.max(
            900,
            groups.length * 240
        );

        const largestGroup = Math.max(
            1,
            ...groups.map(([, items]) => items.length)
        );

        const height = Math.max(
            600,
            Math.ceil(largestGroup / 3) * 110 + 150
        );

        groups.forEach(([type, items], groupIndex) => {
            const centerX =
                130 + groupIndex * 240;

            items.forEach((node, index) => {
                const column = index % 3;
                const row = Math.floor(index / 3);

                const x =
                    centerX + (column - 1) * 65;

                const y =
                    110 + row * 110;

                positions.set(String(node.id), {
                    x,
                    y,
                    type,
                });
            });
        });

        return {
            positions,
            width,
            height,
        };
    }

    // ========================================================
    // SVG GRAPH
    // ========================================================

    function renderGraph() {
        const container = $("osint-graph");

        if (!container) return;

        clear(container);

        const nodes = visibleNodes();
        const edges = visibleEdges(nodes);

        if (!nodes.length) {
            container.appendChild(
                el(
                    "p",
                    "osint-empty",
                    "No matching intelligence entities found."
                )
            );
            return;
        }

        const layout = createLayout(nodes);

        STATE.positions = layout.positions;

        const svg = svgEl("svg", {
            viewBox: `0 0 ${layout.width} ${layout.height}`,
            width: "100%",
            height: "100%",
            role: "img",
            "aria-label": "OSINT intelligence relationship graph",
        });

        svg.style.minHeight = "520px";
        svg.style.background = "#f8fafc";
        svg.style.border = "1px solid #e2e8f0";
        svg.style.borderRadius = "14px";
        svg.style.touchAction = "none";

        const viewport = svgEl("g");
        const edgeLayer = svgEl("g");
        const nodeLayer = svgEl("g");

        viewport.append(edgeLayer, nodeLayer);
        svg.appendChild(viewport);

        function updateTransform() {
            viewport.setAttribute(
                "transform",
                `translate(${STATE.panX} ${STATE.panY}) scale(${STATE.zoom})`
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

            const selected =
                STATE.selectedId &&
                (
                    String(edge.source) === STATE.selectedId ||
                    String(edge.target) === STATE.selectedId
                );

            const line = svgEl("line", {
                x1: source.x,
                y1: source.y,
                x2: target.x,
                y2: target.y,
                stroke: selected ? "#2563eb" : "#94a3b8",
                "stroke-width": selected ? 2.8 : 1.3,
                opacity: selected ? 1 : 0.55,
                "stroke-dasharray":
                    edge.relation ===
                    "temporal_attribute_association"
                        ? "6 5"
                        : "0",
            });

            const title = svgEl("title");
            title.textContent =
                edge.relation || "Observed relationship";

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

            const type = getType(node.type);

            const group = svgEl("g", {
                transform:
                    `translate(${position.x} ${position.y})`,
                tabindex: "0",
                role: "button",
                "aria-label": `Inspect ${safe(node.label)}`,
            });

            group.style.cursor = "grab";

            const circle = svgEl("circle", {
                r: CONFIG.nodeRadius,
                fill: type.color,
                stroke:
                    STATE.selectedId === String(node.id)
                        ? "#0f172a"
                        : "#ffffff",
                "stroke-width":
                    STATE.selectedId === String(node.id)
                        ? 4
                        : 2,
            });

            const symbol = svgEl("text", {
                x: 0,
                y: 5,
                "text-anchor": "middle",
                "font-size": 12,
                "font-weight": "700",
                fill: "#ffffff",
            });

            symbol.textContent = {
                event: "E",
                ip: "IP",
                domain: "D",
                url: "U",
                email: "@",
                hash: "#",
                host: "H",
                user: "A",
            }[node.type] || "?";

            const label = svgEl("text", {
                x: 0,
                y: 40,
                "text-anchor": "middle",
                "font-size": 10,
                fill: "#334155",
            });

            label.textContent = short(node.label, 23);

            const category = svgEl("text", {
                x: 0,
                y: 54,
                "text-anchor": "middle",
                "font-size": 9,
                fill: "#64748b",
            });

            category.textContent = type.label;

            const title = svgEl("title");
            title.textContent =
                `${safe(node.label)} (${type.label})`;

            group.append(
                circle,
                symbol,
                label,
                category,
                title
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

            // Drag individual nodes.
            let dragging = false;
            let moved = false;
            let previousX = 0;
            let previousY = 0;

            group.addEventListener(
                "pointerdown",
                (event) => {
                    event.stopPropagation();

                    dragging = true;
                    moved = false;

                    previousX = event.clientX;
                    previousY = event.clientY;

                    group.setPointerCapture(event.pointerId);
                }
            );

            group.addEventListener(
                "pointermove",
                (event) => {
                    if (!dragging) return;

                    const rect = svg.getBoundingClientRect();

                    const scaleX =
                        layout.width / rect.width / STATE.zoom;

                    const scaleY =
                        layout.height / rect.height / STATE.zoom;

                    const dx =
                        (event.clientX - previousX) * scaleX;

                    const dy =
                        (event.clientY - previousY) * scaleY;

                    if (Math.abs(dx) + Math.abs(dy) > 0.5) {
                        moved = true;
                    }

                    position.x += dx;
                    position.y += dy;

                    previousX = event.clientX;
                    previousY = event.clientY;

                    group.setAttribute(
                        "transform",
                        `translate(${position.x} ${position.y})`
                    );

                    // Update connected edge coordinates.
                    renderConnectedLines(
                        edgeLayer,
                        edges,
                        layout.positions
                    );
                }
            );

            group.addEventListener(
                "pointerup",
                () => {
                    dragging = false;

                    if (moved) {
                        group.dataset.justDragged = "true";

                        setTimeout(() => {
                            delete group.dataset.justDragged;
                        }, 0);
                    }
                }
            );

            group.addEventListener(
                "pointercancel",
                () => {
                    dragging = false;
                }
            );

            nodeLayer.appendChild(group);
        });

        // ----------------------------------------------------
        // GRAPH PAN
        // ----------------------------------------------------

        let panning = false;
        let previousX = 0;
        let previousY = 0;

        svg.addEventListener(
            "pointerdown",
            (event) => {
                if (event.target.closest("g[role='button']")) {
                    return;
                }

                panning = true;

                previousX = event.clientX;
                previousY = event.clientY;

                svg.setPointerCapture(event.pointerId);
            }
        );

        svg.addEventListener(
            "pointermove",
            (event) => {
                if (!panning) return;

                const rect = svg.getBoundingClientRect();

                STATE.panX +=
                    (event.clientX - previousX) *
                    (layout.width / rect.width);

                STATE.panY +=
                    (event.clientY - previousY) *
                    (layout.height / rect.height);

                previousX = event.clientX;
                previousY = event.clientY;

                updateTransform();
            }
        );

        svg.addEventListener(
            "pointerup",
            () => {
                panning = false;
            }
        );

        svg.addEventListener(
            "pointercancel",
            () => {
                panning = false;
            }
        );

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

                updateTransform();
            },
            { passive: false }
        );

        updateTransform();

        container.appendChild(svg);
    }

    // ========================================================
    // UPDATE LINES AFTER NODE DRAG
    // ========================================================

    function renderConnectedLines(
        edgeLayer,
        edges,
        positions
    ) {
        const lines = edgeLayer.querySelectorAll("line");

        edges.forEach((edge, index) => {
            const line = lines[index];

            if (!line) return;

            const source = positions.get(
                String(edge.source)
            );

            const target = positions.get(
                String(edge.target)
            );

            if (!source || !target) return;

            line.setAttribute("x1", source.x);
            line.setAttribute("y1", source.y);
            line.setAttribute("x2", target.x);
            line.setAttribute("y2", target.y);
        });
    }

    // ========================================================
    // EVIDENCE INSPECTOR
    // ========================================================

    function selectNode(nodeId) {
        STATE.selectedId = String(nodeId);

        renderGraph();
        renderInspector();
        renderEntityList();
    }

    function addDetail(container, label, value) {
        const row = el("div", "osint-detail-row");

        row.append(
            el("strong", "", `${label}: `),
            el("span", "", safe(value))
        );

        container.appendChild(row);
    }

    function renderInspector() {
        const container = $("osint-inspector");

        if (!container) return;

        clear(container);

        if (!STATE.data || !STATE.selectedId) {
            container.appendChild(
                el(
                    "p",
                    "",
                    "Select an intelligence entity to inspect its evidence."
                )
            );
            return;
        }

        const node = STATE.data.nodes.find(
            (item) =>
                String(item.id) === STATE.selectedId
        );

        if (!node) {
            container.appendChild(
                el("p", "", "Selected entity not found.")
            );
            return;
        }

        const type = getType(node.type);

        container.appendChild(
            el("h3", "", safe(node.label))
        );

        addDetail(container, "Entity ID", node.id);
        addDetail(container, "Type", type.label);

        const attributes = node.attributes || {};

        for (const [key, value] of Object.entries(attributes)) {
            addDetail(
                container,
                key.replaceAll("_", " "),
                typeof value === "object"
                    ? JSON.stringify(value)
                    : value
            );
        }

        const relationships = connectedEdges(node.id);
        const neighbors = connectedNodes(node.id);

        container.appendChild(
            el(
                "h4",
                "",
                `Relationships (${relationships.length})`
            )
        );

        if (!relationships.length) {
            container.appendChild(
                el(
                    "p",
                    "",
                    "No connected relationships."
                )
            );
        }

        relationships.slice(0, 100).forEach((edge) => {
            const otherId =
                String(edge.source) === String(node.id)
                    ? edge.target
                    : edge.source;

            const neighbor = neighbors.find(
                (item) => String(item.id) === String(otherId)
            );

            const button = el(
                "button",
                "osint-relationship",
                `${safe(edge.relation)} → ${
                    neighbor?.label || otherId
                }`
            );

            button.type = "button";

            button.addEventListener("click", () => {
                selectNode(otherId);
            });

            container.appendChild(button);
        });

        if (node.type === "event") {
            const eventId = String(node.id).replace(
                /^event:/,
                ""
            );

            addDetail(
                container,
                "SIEM Event ID",
                eventId
            );
        }

        container.appendChild(
            el(
                "p",
                "osint-provenance",
                "Source: Locally ingested SIEM evidence. No external reputation verification."
            )
        );
    }

    // ========================================================
    // ENTITY LIST
    // ========================================================

    function renderEntityList() {
        const container = $("osint-entity-list");

        if (!container) return;

        clear(container);

        const nodes = visibleNodes();

        if (!nodes.length) {
            container.appendChild(
                el("p", "", "No entities found.")
            );
            return;
        }

        nodes.forEach((node) => {
            const type = getType(node.type);

            const button = el(
                "button",
                "osint-entity-item"
            );

            button.type = "button";

            if (STATE.selectedId === String(node.id)) {
                button.dataset.selected = "true";
            }

            const badge = el(
                "span",
                "osint-entity-type",
                type.label
            );

            badge.style.color = type.color;

            button.append(
                el("strong", "", short(node.label, 50)),
                badge
            );

            button.addEventListener("click", () => {
                selectNode(node.id);
            });

            container.appendChild(button);
        });
    }

    // ========================================================
    // STATISTICS
    // ========================================================

    function renderStatistics() {
        const container = $("osint-statistics");

        if (!container) return;

        clear(container);

        if (!STATE.data) return;

        const nodes = STATE.data.nodes;
        const edges = STATE.data.edges;

        const counts = {};

        nodes.forEach((node) => {
            counts[node.type] =
                (counts[node.type] || 0) + 1;
        });

        const metrics = [
            ["Entities", nodes.length],
            ["Relationships", edges.length],
            ["Security Events", counts.event || 0],
            [
                "Indicators",
                nodes.length - (counts.event || 0),
            ],
        ];

        metrics.forEach(([label, value]) => {
            const card = el("div", "osint-metric");

            card.append(
                el("strong", "", value),
                el("span", "", label)
            );

            container.appendChild(card);
        });
    }

    // ========================================================
    // FILTER CONTROLS
    // ========================================================

    function renderFilters() {
        const select = $("osint-filter");

        if (!select) return;

        clear(select);

        const values = [
            "all",
            ...getAvailableTypes(),
        ];

        values.forEach((value) => {
            const option = el(
                "option",
                "",
                value === "all"
                    ? "All Entity Types"
                    : getType(value).label
            );

            option.value = value;
            select.appendChild(option);
        });

        select.value = STATE.filter;
    }

    // ========================================================
    // EXPORT GRAPH JSON
    // ========================================================

    function downloadFile(content, filename, mime) {
        const blob = new Blob([content], {
            type: mime,
        });

        const url = URL.createObjectURL(blob);

        const link = document.createElement("a");

        link.href = url;
        link.download = filename;

        document.body.appendChild(link);
        link.click();
        link.remove();

        setTimeout(() => {
            URL.revokeObjectURL(url);
        }, 1000);
    }

    function exportJSON() {
        if (!STATE.data) {
            message("Load a graph first.", "error");
            return;
        }

        downloadFile(
            JSON.stringify(STATE.data, null, 2),
            `osint-graph-${STATE.caseId}.json`,
            "application/json"
        );
    }

    // ========================================================
    // EXPORT ENTITIES CSV
    // ========================================================

    function csvEscape(value) {
        const string = safe(value, "");

        const guarded = /^[\s]*[=+\-@\t\r]/.test(string)
            ? "'" + string
            : string;

        return `"${guarded.replaceAll('"', '""')}"`;
    }

    function exportCSV() {
        if (!STATE.data) {
            message("Load a graph first.", "error");
            return;
        }

        const rows = [
            ["id", "label", "type", "attributes"],
        ];

        STATE.data.nodes.forEach((node) => {
            rows.push([
                node.id,
                node.label,
                node.type,
                JSON.stringify(node.attributes || {}),
            ]);
        });

        const csv = rows
            .map((row) => row.map(csvEscape).join(","))
            .join("\r\n");

        downloadFile(
            csv,
            `osint-entities-${STATE.caseId}.csv`,
            "text/csv;charset=utf-8"
        );
    }

    // ========================================================
    // LOAD GRAPH
    // ========================================================

    async function load(caseId) {
        const id = normalizeId(caseId);

        if (!id) {
            message("Enter a SIEM case ID.", "error");
            return;
        }

        const requestId = ++STATE.requestId;

        STATE.loading = true;
        updateControls();

        message("Loading intelligence graph...");

        try {
            const result = await fetchGraph(id);

            if (requestId !== STATE.requestId) {
                return;
            }

            STATE.caseId = id;
            STATE.data = result;
            STATE.selectedId = null;
            STATE.search = "";
            STATE.filter = "all";
            STATE.zoom = 1;
            STATE.panX = 0;
            STATE.panY = 0;

            const searchInput = $("osint-search");

            if (searchInput) {
                searchInput.value = "";
            }

            renderFilters();
            renderAll();

            message(
                `Loaded ${result.nodes.length} entities and ` +
                `${result.edges.length} relationships.`,
                "success"
            );
        } catch (error) {
            if (requestId === STATE.requestId) {
                message(
                    error.message || "Unable to load graph.",
                    "error"
                );
            }
        } finally {
            if (requestId === STATE.requestId) {
                STATE.loading = false;
                updateControls();
            }
        }
    }

    // ========================================================
    // ZOOM CONTROLS
    // ========================================================

    function zoomIn() {
        STATE.zoom = Math.min(
            CONFIG.maxZoom,
            STATE.zoom * 1.2
        );

        renderGraph();
    }

    function zoomOut() {
        STATE.zoom = Math.max(
            CONFIG.minZoom,
            STATE.zoom / 1.2
        );

        renderGraph();
    }

    function resetView() {
        STATE.zoom = 1;
        STATE.panX = 0;
        STATE.panY = 0;

        renderGraph();
    }

    // ========================================================
    // RENDER
    // ========================================================

    function renderAll() {
        renderStatistics();
        renderGraph();
        renderEntityList();
        renderInspector();

        text(
            "osint-case-label",
            STATE.caseId || "No case selected"
        );

        const notice = $("osint-notice");

        if (notice && STATE.data) {
            notice.textContent =
                STATE.data.notice ||
                "Evidence-based graph; no live OSINT lookups.";
        }
    }

    function updateControls() {
        [
            "osint-load",
            "osint-export-json",
            "osint-export-csv",
        ].forEach((id) => {
            const button = $(id);

            if (!button) return;

            button.disabled =
                STATE.loading ||
                (
                    id !== "osint-load" &&
                    !STATE.data
                );
        });
    }

    // ========================================================
    // INITIALIZATION
    // ========================================================

    function init() {
        if (STATE.initialized) return;

        const root = $("osint-graph-root");

        if (!root) return;

        STATE.initialized = true;

        const caseInput = $("osint-case-id");

        $("osint-load")?.addEventListener(
            "click",
            () => load(caseInput?.value)
        );

        caseInput?.addEventListener(
            "keydown",
            (event) => {
                if (event.key === "Enter") {
                    load(caseInput.value);
                }
            }
        );

        $("osint-search")?.addEventListener(
            "input",
            (event) => {
                STATE.search =
                    event.target.value.trim();

                renderGraph();
                renderEntityList();
            }
        );

        $("osint-filter")?.addEventListener(
            "change",
            (event) => {
                STATE.filter = event.target.value;

                renderGraph();
                renderEntityList();
            }
        );

        $("osint-export-json")?.addEventListener(
            "click",
            exportJSON
        );

        $("osint-export-csv")?.addEventListener(
            "click",
            exportCSV
        );

        $("osint-zoom-in")?.addEventListener(
            "click",
            zoomIn
        );

        $("osint-zoom-out")?.addEventListener(
            "click",
            zoomOut
        );

        $("osint-reset")?.addEventListener(
            "click",
            resetView
        );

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

        updateControls();
    }

    // ========================================================
    // PUBLIC API
    // ========================================================

    window.CyberLabOSINTGraph = {
        init,
        load,
        render: renderAll,
        zoomIn,
        zoomOut,
        resetView,
        exportJSON,
        exportCSV,
        selectNode,
        getState: () => ({
            caseId: STATE.caseId,
            data: STATE.data,
            selectedId: STATE.selectedId,
            filter: STATE.filter,
            search: STATE.search,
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
