
/* CyberLab AI - Mini-SIEM
   Usage: CyberLabSIEM.mount(element)
   Backend: /api/siem
*/

window.CyberLabSIEM = (() => {

  // ============================================================
  // API HELPER
  // ============================================================

  const api = async (path, options = {}) => {

    const response = await fetch('/api/siem' + path, {
      ...options,
      headers: {
        'Content-Type': 'application/json',
        ...(options.headers || {})
      }
    });

    if (!response.ok) {
      const errorText = await response.text();
      throw new Error(errorText || `HTTP ${response.status}`);
    }

    return response.json();
  };


  // ============================================================
  // DOM HELPER
  // ============================================================

  const el = (tag, text, parent, className = '') => {

    const node = document.createElement(tag);

    if (text !== null && text !== undefined) {
      node.textContent = String(text);
    }

    if (className) {
      node.className = className;
    }

    if (parent) {
      parent.appendChild(node);
    }

    return node;
  };


  // ============================================================
  // MOUNT SIEM
  // ============================================================

  async function mount(root) {

    root.replaceChildren();

    // Header
    el('h2', 'Mini-SIEM & Threat Hunting', root);

    el(
      'p',
      'Monitor events, investigate suspicious activity and review alerts.',
      root
    );


    // ============================================================
    // CONTROLS
    // ============================================================

    const controls = el('div', '', root, 'siem-controls');

    const search = el('input', '', controls);
    search.placeholder = 'Search events...';
    search.setAttribute('aria-label', 'Search events');

    const severity = el('select', '', controls);
    severity.setAttribute('aria-label', 'Filter severity');

    [
      'ALL',
      'INFO',
      'LOW',
      'MEDIUM',
      'HIGH',
      'CRITICAL'
    ].forEach(value => {

      const option = el('option', value, severity);
      option.value = value;

    });

    const hunt = el('button', 'Hunt', controls);

    const refreshBtn = el('button', 'Refresh', controls);

    const demoBtn = el(
      'button',
      'Load Synthetic Demo',
      controls
    );


    // ============================================================
    // STATUS
    // ============================================================

    const status = el(
      'p',
      'Initializing SIEM...',
      root
    );


    // ============================================================
    // STATISTICS
    // ============================================================

    const statsBox = el(
      'div',
      '',
      root,
      'siem-stats'
    );

    const eventsStat = el(
      'div',
      '',
      statsBox,
      'siem-stat'
    );

    const alertsStat = el(
      'div',
      '',
      statsBox,
      'siem-stat'
    );

    const casesStat = el(
      'div',
      '',
      statsBox,
      'siem-stat'
    );


    // ============================================================
    // SECURITY EVENTS
    // ============================================================

    el('h3', 'Security Events', root);

    const eventList = el(
      'div',
      '',
      root,
      'siem-event-list'
    );


    // ============================================================
    // SECURITY ALERTS
    // ============================================================

    el('h3', 'Security Alerts', root);

    const alertList = el(
      'div',
      '',
      root,
      'siem-alert-list'
    );


    // ============================================================
    // DETECTION RULES
    // ============================================================

    el('h3', 'Detection Rules', root);

    const ruleList = el(
      'div',
      '',
      root,
      'siem-rule-list'
    );


    // ============================================================
    // RENDER EVENTS
    // ============================================================

    function renderEvents(events) {

      eventList.replaceChildren();

      const selectedSeverity = severity.value;

      const filteredEvents = (events || []).filter(event => {

        return selectedSeverity === 'ALL' ||
          String(event.severity || 'info').toUpperCase()
            === selectedSeverity;

      });

      if (filteredEvents.length === 0) {

        el(
          'p',
          'No events found for this filter.',
          eventList
        );

        return;
      }

      filteredEvents.forEach(event => {

        const card = el(
          'div',
          '',
          eventList,
          'siem-event-card'
        );

        el(
          'strong',
          event.event_type || 'Unknown Event',
          card
        );

        el(
          'p',
          `Severity: ${String(event.severity || 'info').toUpperCase()}`,
          card
        );

        el(
          'p',
          `Time: ${event.timestamp || 'N/A'}`,
          card
        );

        el(
          'p',
          `Source: ${event.source || 'N/A'}`,
          card
        );

        el(
          'p',
          `Source IP: ${event.source_ip || 'N/A'}`,
          card
        );

        el(
          'p',
          `Destination IP: ${event.destination_ip || 'N/A'}`,
          card
        );

        el(
          'p',
          `Username: ${event.username || 'N/A'}`,
          card
        );

        el(
          'p',
          `Hostname: ${event.hostname || 'N/A'}`,
          card
        );

        el(
          'p',
          `Risk Score: ${event.risk_score ?? 0}/100`,
          card
        );

        el(
          'p',
          event.description || 'No description available.',
          card
        );

      });

    }


    // ============================================================
    // RENDER ALERTS
    // ============================================================

    function renderAlerts(alerts) {

      alertList.replaceChildren();

      const selectedSeverity = severity.value;

      const filteredAlerts = (alerts || []).filter(alert => {

        return selectedSeverity === 'ALL' ||
          String(alert.severity || '').toUpperCase()
            === selectedSeverity;

      });

      if (filteredAlerts.length === 0) {

        el(
          'p',
          'No alerts matching this filter.',
          alertList
        );

        return;
      }

      filteredAlerts.forEach(alert => {

        const card = el(
          'div',
          '',
          alertList,
          'siem-alert-card'
        );

        el(
          'strong',
          `${String(alert.severity || 'UNKNOWN').toUpperCase()} - ${alert.title || 'Untitled Alert'}`,
          card
        );

        el(
          'p',
          `Alert ID: ${alert.id ?? 'N/A'}`,
          card
        );

        el(
          'p',
          `Rule ID: ${alert.rule_id || 'N/A'}`,
          card
        );

        el(
          'p',
          `Event ID: ${alert.event_id ?? 'N/A'}`,
          card
        );

        el(
          'p',
          `Case ID: ${alert.case_id ?? 'Not linked'}`,
          card
        );

        el(
          'p',
          `Confidence: ${alert.confidence ?? 'N/A'}`,
          card
        );

        el(
          'p',
          `MITRE Tactic: ${alert.mitre_tactic || 'N/A'}`,
          card
        );

        el(
          'p',
          `MITRE Technique: ${alert.mitre_technique || 'N/A'}`,
          card
        );

        el(
          'p',
          `Created: ${alert.created_at || 'N/A'}`,
          card
        );

        el(
          'p',
          alert.description ||
            (alert.evidence
              ? JSON.stringify(alert.evidence)
              : 'No alert details available.'),
          card
        );

        if (alert.case_id) {
          const investigate = el(
            'a',
            'Investigate this case in SOC Copilot',
            card,
            'siem-investigate-case'
          );
          investigate.href =
            `/advanced.html?case_id=${encodeURIComponent(alert.case_id)}#copilot`;
        }

      });

    }


    // ============================================================
    // RENDER DETECTION RULES
    // ============================================================

    function renderRules(rules) {

      ruleList.replaceChildren();

      if (!rules || rules.length === 0) {

        el(
          'p',
          'No detection rules available.',
          ruleList
        );

        return;
      }

      rules.forEach(rule => {

        const card = el(
          'div',
          '',
          ruleList,
          'siem-rule-card'
        );

        el(
          'strong',
          `${rule.id || 'N/A'} - ${rule.name || 'Unnamed Rule'}`,
          card
        );

        el(
          'p',
          `MITRE Technique: ${rule.technique || 'N/A'}`,
          card
        );

        el(
          'p',
          `MITRE Tactic: ${rule.tactic || 'N/A'}`,
          card
        );

      });

    }


    // ============================================================
    // REFRESH DATA
    // ============================================================

    async function refresh() {

      try {

        status.textContent = 'Fetching SIEM data...';

        const query = search.value.trim();

        const eventPath = query
          ? '/events?q=' + encodeURIComponent(query)
          : '/events';

        const [stats, events, alerts, rules] =
          await Promise.all([

            api('/stats'),

            api(eventPath),

            api('/alerts'),

            api('/rules')

          ]);


        // Statistics

        eventsStat.textContent =
          `Events: ${stats.events ?? stats.total_events ?? 0}`;

        alertsStat.textContent =
          `Alerts: ${stats.alerts ?? stats.total_alerts ?? 0}`;

        casesStat.textContent =
          `Cases: ${stats.cases ?? stats.total_cases ?? 0}`;


        // Render sections

        renderEvents(events.events || []);

        renderAlerts(alerts.alerts || []);

        renderRules(rules.rules || []);


        status.textContent =
          'SIEM operational - data updated.';

      } catch (error) {

        status.textContent =
          `SIEM Error: ${error.message}`;

        console.error(
          'CyberLab SIEM refresh error:',
          error
        );

      }

    }


    // ============================================================
    // EVENT HANDLERS
    // ============================================================

    hunt.addEventListener('click', refresh);

    refreshBtn.addEventListener('click', refresh);

    severity.addEventListener('change', refresh);


    // ============================================================
    // SYNTHETIC DEMO
    // ============================================================

    demoBtn.addEventListener('click', async () => {

      try {

        demoBtn.disabled = true;

        status.textContent =
          'Loading synthetic demo events...';

        const result = await api('/demo/seed', {
          method: 'POST'
        });

        console.log(
          'Synthetic SIEM scenario:',
          result
        );

        await refresh();

        status.textContent =
          `Synthetic demo loaded. Events: ${result.ingested ?? 0}, Alerts: ${result.alerts_generated ?? 0}, Cases: ${result.cases_generated ?? 0}.`;

      } catch (error) {

        status.textContent =
          `Demo loading error: ${error.message}`;

        console.error(
          'SIEM demo error:',
          error
        );

      } finally {

        demoBtn.disabled = false;

      }

    });


    // ============================================================
    // SEARCH
    // ============================================================

    search.addEventListener('keydown', event => {

      if (event.key === 'Enter') {
        refresh();
      }

    });


    // ============================================================
    // INITIAL LOAD
    // ============================================================

    await refresh();

  }


  // Public interface

  return {
    mount
  };

})();
