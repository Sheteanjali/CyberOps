/* Local evidence indicator graph (not a live OSINT provider). */
window.CyberLabOSINTGraph = (() => {

  async function mount(root, caseId) {

    root.replaceChildren();

    const el = (tag, text, parent, className = '') => {
      const node = document.createElement(tag);

      if (text !== undefined && text !== null) {
        node.textContent = String(text);
      }

      if (className) node.className = className;
      if (parent) parent.appendChild(node);

      return node;
    };

    el('h2', 'OSINT Intelligence Graph', root);

    el(
      'p',
      'Case-derived intelligence indicators and their relationships. This is not a live OSINT provider.',
      root
    );

    const status = el('p', 'Loading intelligence graph...', root);
    const container = el('div', '', root, 'osint-graph-container');

    try {

      const response = await fetch(
        '/api/intelligence/' + encodeURIComponent(caseId) + '/graph'
      );

      if (!response.ok) {
        throw new Error(await response.text());
      }

      const graph = await response.json();

      status.textContent = graph.notice ||
        'Graph generated from available case evidence.';

      // Summary
      const summary = el(
        'div',
        '',
        container,
        'osint-graph-summary'
      );

      el(
        'p',
        `Total indicators: ${(graph.nodes || []).length}`,
        summary
      );

      // Indicator list
      el('h3', 'Observed Indicators', container);

      const list = el(
        'div',
        '',
        container,
        'osint-indicator-list'
      );

      if (!graph.nodes || graph.nodes.length === 0) {

        el(
          'p',
          'No intelligence indicators found for this case.',
          list
        );

      } else {

        graph.nodes.forEach((node, index) => {

          const card = el(
            'section',
            '',
            list,
            'osint-indicator-card'
          );

          el(
            'strong',
            node.label || 'Unknown Indicator',
            card
          );

          el(
            'p',
            `Type: ${node.type || 'Unclassified'}`,
            card
          );

          el(
            'p',
            `Indicator ID: ${node.id || `Node ${index + 1}`}`,
            card
          );

          if (node.description) {
            el(
              'p',
              node.description,
              card
            );
          }

        });

      }

      // Notice
      const caution = el(
        'div',
        '',
        container,
        'osint-graph-caution'
      );

      el(
        'strong',
        'Intelligence limitation',
        caution
      );

      el(
        'p',
        'Indicators shown here are derived from the available case data. An association between indicators does not independently establish identity, malicious activity or attribution.',
        caution
      );

      status.textContent = 'Intelligence graph loaded successfully.';

    } catch (error) {

      status.textContent =
        `Graph error: ${error.message}`;

    }

  }

  return { mount };

})();