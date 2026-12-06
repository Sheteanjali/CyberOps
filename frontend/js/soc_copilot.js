/* Transparent evidence-based summaries, no external LLM implied. */
window.CyberLabSOCCopilot = (() => {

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

    el('h2', 'Evidence-Based SOC Copilot', root);

    el(
      'p',
      'Ask questions about case evidence. Responses are based on available case data and do not imply an external LLM.',
      root
    );

    const input = el('textarea', '', root, 'soc-copilot-input');
    input.placeholder = 'Ask about this case...';
    input.setAttribute('aria-label', 'SOC question');
    input.rows = 3;

    const controls = el('div', '', root, 'soc-copilot-controls');

    const llmLabel = el('label', '', controls, 'soc-copilot-llm-toggle');
    const llmToggle = el('input', '', llmLabel);
    llmToggle.type = 'checkbox';
    llmToggle.id = 'soc-copilot-use-llm';
    el('span', ' Optional configured LLM', llmLabel);

    const button = el(
      'button',
      'Analyze Evidence',
      controls
    );

    const status = el(
      'p',
      'Ready to analyze case evidence.',
      root
    );

    const output = el(
      'div',
      '',
      root,
      'soc-copilot-output'
    );

    button.addEventListener('click', async () => {

      const question = input.value.trim();

      if (!question) {
        status.textContent = 'Please enter a question first.';
        input.focus();
        return;
      }

      try {

        button.disabled = true;
        button.textContent = 'Analyzing...';
        status.textContent = 'Analyzing available case evidence...';
        output.replaceChildren();

        const response = await fetch('/api/copilot/ask', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            case_id: caseId,
            question,
            use_llm: llmToggle.checked
          })
        });

        if (!response.ok) {
          throw new Error(await response.text());
        }

        const data = await response.json();

        // Answer
        el('h3', 'Analysis', output);

        el(
          'p',
          data.answer || 'No answer returned.',
          output,
          'soc-copilot-answer'
        );

        // Uncertainty
        el('h3', 'Uncertainty', output);

        el(
          'p',
          data.uncertainty ?? 'Not provided',
          output,
          'soc-copilot-uncertainty'
        );

        if (data.llm_analysis) {
          el('h3', 'Generative LLM Analysis', output);
          const llm = data.llm_analysis;
          const llmStatus = llm.status === 'succeeded'
            ? `Succeeded with ${llm.provider || 'configured provider'} (${llm.model || 'model not reported'})`
            : llm.message || `LLM status: ${llm.status}`;
          el('p', llmStatus, output, 'soc-copilot-llm-status');

          if (llm.structured) {
            const findings = llm.structured.findings;
            if (Array.isArray(findings) && findings.length) {
              el('h4', 'LLM Findings', output);
              const list = el('ul', '', output);
              findings.forEach((finding) => el('li', String(finding), list));
            }
            const suggestions = llm.structured.investigation_suggestions;
            if (Array.isArray(suggestions) && suggestions.length) {
              el('h4', 'Suggested Verification Steps', output);
              const list = el('ul', '', output);
              suggestions.forEach((suggestion) => el('li', String(suggestion), list));
            }
          }
        }

        // Evidence
        el('h3', 'Supporting Evidence IDs', output);

        const evidence = el(
          'ul',
          '',
          output,
          'soc-copilot-evidence'
        );

        const evidenceIds = data.evidence_event_ids || [];

        if (evidenceIds.length === 0) {

          el(
            'li',
            'No evidence IDs provided.',
            evidence
          );

        } else {

          evidenceIds.forEach(id => {
            el('li', id, evidence);
          });

        }

        // Limitations
        const caution = el(
          'div',
          '',
          output,
          'soc-copilot-caution'
        );

        el(
          'strong',
          'Analyst review required',
          caution
        );

        el(
          'p',
          'This summary is an investigative aid. Verify conclusions against original evidence before taking action.',
          caution
        );

        status.textContent = 'Analysis completed successfully.';

      } catch (error) {

        status.textContent =
          `Copilot error: ${error.message}`;

      } finally {

        button.disabled = false;
        button.textContent = 'Analyze Evidence';

      }

    });

    input.addEventListener('keydown', event => {

      if (event.key === 'Enter' && !event.shiftKey) {
        event.preventDefault();
        button.click();
      }

    });

  }

  return { mount };

})();