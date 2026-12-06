
/* Evidence-backed Attack Chain Reconstruction */
window.CyberLabAttackChain = (() => {

  async function mount(root, caseId) {
    root.replaceChildren();

    const el = (tag, text, parent, className = '') => {
      const node = document.createElement(tag);

      if (text !== undefined && text !== null) {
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

    el('h2', 'Attack Chain Reconstruction', root);

    el(
      'p',
      'Evidence-based event reconstruction. Inferred links do not prove causality.',
      root
    );

    const status = el('p', 'Loading attack chain...', root);
    const container = el(
      'div',
      '',
      root,
      'attack-chain-container'
    );

    try {
      const response = await fetch(
        '/api/cases/' + encodeURIComponent(caseId) + '/chain'
      );

      if (!response.ok) {
        throw new Error(await response.text());
      }

      const data = await response.json();

      status.textContent = data.caution ||
        'Reconstructed from available case evidence. Interpret links cautiously.';

      // Evidence Timeline
      el('h3', 'Evidence Timeline', container);

      const timeline = el(
        'ol',
        '',
        container,
        'attack-chain-timeline'
      );

      (data.nodes || []).forEach((node, index) => {
        const item = el(
          'li',
          '',
          timeline,
          'attack-chain-event'
        );

        el(
          'strong',
          node.label || node.event_type || 'Unknown Event',
          item
        );

        el(
          'p',
          `Timestamp: ${node.timestamp || 'Unknown'}`,
          item
        );

        el(
          'p',
          `MITRE Technique: ${node.mitre_technique || 'Unmapped'}`,
          item
        );

        el(
          'p',
          `Evidence ID: ${node.event_id || node.id || 'Not available'}`,
          item
        );

        if (node.description) {
          el('p', node.description, item);
        }

        el(
          'span',
          `Event ${index + 1}`,
          item,
          'attack-chain-index'
        );
      });

      if (!data.nodes || data.nodes.length === 0) {
        el('p', 'No timeline events available.', container);
      }

      // Inferred Attribute Links
      el('h3', 'Inferred Attribute Links', container);

      const edges = el(
        'div',
        '',
        container,
        'attack-chain-edges'
      );

      el(
        'p',
        `Total inferred links: ${(data.edges || []).length}`,
        edges
      );

      (data.edges || []).forEach((edge, index) => {
        const card = el(
          'div',
          '',
          edges,
          'attack-chain-link'
        );

        el('strong', `Link ${index + 1}`, card);

        el(
          'p',
          `From: ${edge.source || edge.source_id || 'Unknown'}`,
          card
        );

        el(
          'p',
          `To: ${edge.target || edge.target_id || 'Unknown'}`,
          card
        );

        el(
          'p',
          `Relationship: ${edge.label || edge.type || 'Inferred association'}`,
          card
        );

        if (edge.reason) {
          el('p', `Reason: ${edge.reason}`, card);
        }
      });

      if (!data.edges || data.edges.length === 0) {
        el('p', 'No inferred links available.', edges);
      }

      // Investigation Caution
      const caution = el(
        'div',
        '',
        container,
        'attack-chain-caution'
      );

      el(
        'strong',
        'Investigation caution',
        caution
      );

      el(
        'p',
        'Shared attributes and temporal proximity can suggest relationships between events, but they do not establish causality or prove an attack sequence.',
        caution
      );

      status.textContent = 'Attack chain loaded successfully.';

    } catch (error) {
      status.textContent =
        `Unable to load attack chain: ${error.message}`;
    }
  }

  return { mount };

})();
