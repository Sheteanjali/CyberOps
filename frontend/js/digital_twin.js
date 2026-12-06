/* State-only simulated cyber range. */
window.CyberLabDigitalTwin = (() => {

  const json = async (url, options = {}) => {
    const r = await fetch(url, options);
    if (!r.ok) throw Error(await r.text());
    return r.json();
  };

  const post = body => ({
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });

  async function mount(root) {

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

    el('h2', 'Digital Twin Cyber Range', root);

    el(
      'p',
      'State-only simulation. Actions affect simulated assets, not real systems.',
      root
    );

    const status = el('p', 'Initializing simulation...', root);
    const summary = el('div', '', root, 'twin-summary');
    const assets = el('div', '', root, 'twin-assets');

    try {

      const created = await json(
        '/api/twin/sessions',
        post({ name: 'CyberLab Training Org' })
      );

      const sessionId = created.session_id;

      async function render(state) {

        status.textContent = 'Synthetic cyber range simulation active.';

        summary.replaceChildren();

        el(
          'p',
          `Attacker progress: ${state.attacker_progress ?? 0}%`,
          summary,
          'twin-progress-text'
        );

        const progress = el('div', '', summary, 'twin-progress-container');
        const bar = el('div', '', progress, 'twin-progress-bar');

        bar.style.width = `${Math.max(
          0,
          Math.min(100, Number(state.attacker_progress) || 0)
        )}%`;

        el(
          'p',
          `Defender score: ${state.defender_score ?? 0}`,
          summary,
          'twin-defender-score'
        );

        assets.replaceChildren();

        if (!state.assets || state.assets.length === 0) {
          el('p', 'No simulated assets available.', assets);
          return;
        }

        state.assets.forEach(asset => {

          const section = el(
            'section',
            '',
            assets,
            'twin-asset-card'
          );

          el(
            'h3',
            asset.name || 'Unnamed Asset',
            section
          );

          el(
            'p',
            `Compromised: ${asset.compromised ? 'Yes' : 'No'}`,
            section
          );

          el(
            'p',
            `Isolated: ${asset.isolated ? 'Yes' : 'No'}`,
            section
          );

          el(
            'p',
            `Patched: ${asset.patched ? 'Yes' : 'No'}`,
            section
          );

          const actions = el(
            'div',
            '',
            section,
            'twin-actions'
          );

          ['isolate', 'patch', 'restore', 'monitor'].forEach(action => {

            const button = el(
              'button',
              action.charAt(0).toUpperCase() + action.slice(1),
              actions
            );

            button.addEventListener('click', async () => {

              try {

                button.disabled = true;
                status.textContent = `Applying simulated ${action} action...`;

                const result = await json(
                  `/api/twin/${encodeURIComponent(sessionId)}/actions`,
                  post({
                    asset_id: asset.id,
                    action
                  })
                );

                await render(result.state);

                status.textContent =
                  `Simulated ${action} action completed.`;

              } catch (error) {

                status.textContent =
                  `Action error: ${error.message}`;

                button.disabled = false;

              }

            });

          });

        });

      }

      await render(created.state);

    } catch (error) {

      status.textContent =
        `Twin error: ${error.message}`;

    }

  }

  return { mount };

})();