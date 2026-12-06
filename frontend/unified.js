"use strict";

(() => {
  const views = {
    overview: {
      title: "Security overview",
      description: "Start with current stored events, alerts and cases, or continue to a focused security workflow.",
      tabs: [["dashboard", "Overview", "soc"]],
    },
    detection: {
      title: "Detection & alerts",
      description: "Review phishing analysis, stored SIEM events and alerts, threat hunts, and attack-chain context.",
      tabs: [
        ["phishing-analysis", "Phishing analysis", "learning"],
        ["siem", "SIEM monitoring", "soc"],
        ["hunting", "Threat hunting", "soc"],
        ["attack-chain", "Attack chain", "soc"],
        ["research", "Research", "soc"],
      ],
    },
    cases: {
      title: "Cases & investigation",
      description: "Review persisted cases and their available context, then ask the case-aware SOC Copilot for evidence-grounded assistance.",
      tabs: [["cases", "Case list", "soc"], ["copilot", "SOC Copilot", "soc"]],
    },
    intelligence: {
      title: "Threat intelligence",
      description: "Inspect intelligence derived from case data and configured providers. External lookups depend on provider configuration.",
      tabs: [["osint", "OSINT graph", "soc"]],
    },
    response: {
      title: "Response & cyber range",
      description: "Explore isolated training environments and simulated defensive response. Actions here do not change real hosts.",
      tabs: [
        ["digital-twin", "Digital Twin", "soc"],
        ["range", "Dynamic cyber range", "learning"],
        ["attackbox", "CyberLab AttackBox", "learning"],
      ],
    },
    learning: {
      title: "Learning academy",
      description: "Beginner-friendly lessons, safe simulations and locally stored learning progress.",
      tabs: [["academy", "Learning modules", "learning"]],
    },
  };

  const learningModules = [
    ["dashboard", "Learning overview"],
    ["phishing", "Phishing simulator"],
    ["investigator", "AI / OSINT analysis"],
    ["xss", "XSS simulation"],
    ["sqli", "SQL injection simulation"],
    ["password", "Password security"],
    ["malware", "Malware response"],
    ["virus", "Propagation simulation"],
    ["ransomware", "Ransomware simulation"],
    ["social", "Social engineering"],
    ["weak", "Weak-password lab"],
    ["leakage", "Data exposure"],
    ["quiz", "Final challenge"],
  ];

  const sidebar = document.getElementById("appSidebar");
  const menuButton = document.getElementById("menuButton");
  const scrim = document.getElementById("sidebarScrim");
  const status = document.getElementById("workspaceStatus");
  const statePanel = document.getElementById("frameState");
  const socFrame = document.getElementById("socFrame");
  const learningFrame = document.getElementById("learningFrame");
  const academyPickerWrap = document.getElementById("academyPickerWrap");
  const academyPicker = document.getElementById("academyPicker");
  const sectionNav = document.getElementById("sectionNavigation");
  let activeView = "overview";
  let activeTab = "dashboard";
  let frameGeneration = 0;
  const loadedFrames = new Set();
  const initialCase = new URLSearchParams(location.search).get("case_id") || "";

  function closeSidebar() {
    sidebar.classList.remove("open");
    scrim.classList.remove("open");
    menuButton.setAttribute("aria-expanded", "false");
  }

  function getFrame(kind) {
    return kind === "learning" ? learningFrame : socFrame;
  }

  function showFrame(kind, tab) {
    const frame = getFrame(kind);
    const generation = ++frameGeneration;
    socFrame.hidden = kind !== "soc";
    learningFrame.hidden = kind !== "learning";
    statePanel.hidden = false;
    statePanel.querySelector("span:last-child").textContent = "Loading selected workspace…";

    const navigateFrame = () => {
      if (generation !== frameGeneration) return;
      try {
        const child = frame.contentWindow;
        if (kind === "soc") {
          if (typeof child.navigate !== "function") throw new Error("Security workspace is not ready.");
          child.navigate(tab, tab === "copilot" ? initialCase : "");
        } else if (tab === "attackbox") {
          if (typeof child.show !== "function") throw new Error("Learning workspace is not ready.");
          child.show("dashboard");
          const doc = frame.contentDocument;
          const content = doc.getElementById("content");
          const attackbox = doc.getElementById("attackboxWorkspace");
          if (!content || !attackbox) throw new Error("AttackBox view is unavailable.");
          content.hidden = true;
          attackbox.hidden = false;
        } else {
          if (typeof child.show !== "function") throw new Error("Learning workspace is not ready.");
          const module = tab === "phishing-analysis" ? "investigator" : tab === "academy" ? "dashboard" : tab;
          const content = frame.contentDocument.getElementById("content");
          const attackbox = frame.contentDocument.getElementById("attackboxWorkspace");
          if (content) content.hidden = false;
          if (attackbox) attackbox.hidden = true;
          child.show(module);
        }
        statePanel.hidden = true;
        status.textContent = kind === "soc"
          ? "Security operations workspace"
          : "Learning workspace";
      } catch (error) {
        statePanel.hidden = false;
        statePanel.querySelector("span:last-child").textContent = error.message || "Workspace could not be opened.";
        status.textContent = "Workspace unavailable";
      }
    };

    if (loadedFrames.has(kind)) {
      navigateFrame();
    } else {
      frame.onload = () => {
        loadedFrames.add(kind);
        navigateFrame();
      };
      frame.onerror = () => {
        if (generation !== frameGeneration) return;
        statePanel.hidden = false;
        statePanel.querySelector("span:last-child").textContent = "The selected workspace could not be loaded.";
        status.textContent = "Workspace unavailable";
      };
      if (!frame.src || frame.src === "about:blank") {
        frame.src = kind === "soc"
          ? "/static/advanced.html?embedded=1"
          : "/static/index.html?embedded=1";
      } else {
        frame.contentWindow.location.reload();
      }
    }
  }

  function renderTabs(viewId) {
    const view = views[viewId];
    sectionNav.replaceChildren();
    for (const [tabId, label] of view.tabs) {
      const button = document.createElement("button");
      button.type = "button";
      button.textContent = label;
      button.dataset.tab = tabId;
      button.setAttribute("aria-current", tabId === activeTab || viewId === "learning" ? "page" : "false");
      button.addEventListener("click", () => selectTab(tabId));
      sectionNav.append(button);
    }
    academyPickerWrap.hidden = viewId !== "learning";
    document.getElementById("quickActions").hidden = viewId !== "overview";
    document.getElementById("pageTitle").textContent = view.title;
    document.getElementById("pageDescription").textContent = view.description;
    if (viewId === "learning") {
      academyPicker.replaceChildren(...learningModules.map(([id, label]) => {
        const option = document.createElement("option");
        option.value = id;
        option.textContent = label;
        return option;
      }));
      academyPicker.value = activeTab === "academy" ? "dashboard" : activeTab;
    }
    document.querySelectorAll("[data-view]").forEach(button => {
      if (button.dataset.view === viewId) button.setAttribute("aria-current", "page");
      else button.removeAttribute("aria-current");
    });
  }

  function selectTab(tabId) {
    const current = views[activeView];
    const tab = current.tabs.find(item => item[0] === tabId);
    if (!tab) return;
    activeTab = tabId;
    renderTabs(activeView);
    showFrame(tab[2], tabId);
    const hash = `#${activeView}/${encodeURIComponent(tabId)}`;
    if (location.hash !== hash) history.pushState({view: activeView, tab: tabId}, "", hash);
  }

  function navigate(viewId, preferredTab, updateHistory = true) {
    if (viewId === "learning") {
      window.location.assign("/static/academy.html");
      return;
    }
    const view = views[viewId];
    if (!view) return;
    activeView = viewId;
    if (viewId === "learning" && learningModules.some(([module]) => module === preferredTab)) {
      activeTab = preferredTab;
      renderTabs(viewId);
      showFrame("learning", preferredTab);
      closeSidebar();
      const learningHash = `#learning/${encodeURIComponent(preferredTab)}`;
      if (updateHistory && location.hash !== learningHash) history.pushState({view: viewId, tab: preferredTab}, "", learningHash);
      return;
    }
    const selectedTab = preferredTab && view.tabs.some(item => item[0] === preferredTab)
      ? preferredTab
      : view.tabs[0][0];
    activeTab = selectedTab;
    renderTabs(viewId);
    const tab = view.tabs.find(item => item[0] === selectedTab);
    showFrame(tab[2], selectedTab);
    closeSidebar();
    const hash = `#${viewId}/${encodeURIComponent(selectedTab)}`;
    if (updateHistory && location.hash !== hash) history.pushState({view: viewId, tab: selectedTab}, "", hash);
  }

  document.querySelectorAll("[data-view]").forEach(button => {
    button.addEventListener("click", () => navigate(button.dataset.view));
  });
  document.querySelectorAll("[data-open-view]").forEach(button => {
    button.addEventListener("click", () => navigate(button.dataset.openView));
  });
  academyPicker.addEventListener("change", () => {
    const module = academyPicker.value;
    activeTab = module;
    renderTabs("learning");
    showFrame("learning", module);
    const hash = `#learning/${encodeURIComponent(module)}`;
    if (location.hash !== hash) history.pushState({view: "learning", tab: module}, "", hash);
  });
  menuButton.addEventListener("click", () => {
    const open = !sidebar.classList.contains("open");
    sidebar.classList.toggle("open", open);
    scrim.classList.toggle("open", open);
    menuButton.setAttribute("aria-expanded", String(open));
  });
  scrim.addEventListener("click", closeSidebar);
  window.addEventListener("popstate", () => {
    const [viewId, tab] = location.hash.slice(1).split("/");
    if (views[viewId]) navigate(viewId, decodeURIComponent(tab || ""), false);
  });

  const pathView = location.pathname === "/research" || location.pathname === "/research.html"
    ? ["detection", "research"]
    : location.pathname === "/advanced" || location.pathname === "/advanced.html"
      ? ["overview", "dashboard"]
      : initialCase
        ? ["cases", "copilot"]
        : ["overview", "dashboard"];
  const [hashView, hashTab] = location.hash.slice(1).split("/");
  const firstView = views[hashView] ? hashView : pathView[0];
  const firstTab = views[hashView] && hashTab ? decodeURIComponent(hashTab) : pathView[1];
  navigate(firstView, firstTab);
})();
