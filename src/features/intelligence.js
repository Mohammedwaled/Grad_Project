import { parseModelOutputs } from '../data/cyber.js';
import { badge, escapeHtml, infoList, setMessage, surface } from '../shared/ui.js';

export function mountIntelligence(root, {onChange,onEvidence}) {
  const byId = id => root.querySelector('#' + id);
  const input = byId('ai-file');
  const output = byId('ai-body');
  const message = byId('ai-message');
  let models = [];

  function render() {
    if (!models.length) {
      output.innerHTML = surface('Model outputs',
        '<p class="empty">No model output is loaded. Import a JSON file containing a models array with name, prediction and optional confidence, run_id and explanation fields.</p>');
      return;
    }
    output.innerHTML = '<div class="ai-output">' + models.map((model,index) => surface(model.name,
      '<div class="surface-body"><div class="detail-intro">' + badge('Imported output','ok') + '<h3>' +
      escapeHtml(model.prediction) + '</h3></div>' + infoList([
        ['Confidence',model.confidence === null ? 'Unavailable' : (model.confidence * 100).toFixed(1) + '%'],
        ['Source run',model.runId || 'Unspecified'],['Explanation',model.explanation || 'Unreported'],
      ]) + (model.runId ? '<button type="button" class="button button--secondary detail-block" data-model="' + index +
        '">Open source run</button>' : '') + '</div>')).join('') + '</div>';
  }

  byId('ai-import').addEventListener('click', () => input.click());
  input.addEventListener('change', async () => {
    const [file] = input.files;
    input.value = '';
    if (!file) return;
    try {
      models = parseModelOutputs(await file.text());
      setMessage(message,'Loaded ' + models.length + ' model outputs from “' + escapeHtml(file.name) + '”.',true);
      render();
      onChange(models);
    } catch (error) {
      setMessage(message,escapeHtml(error.message),false);
    }
  });
  output.addEventListener('click', event => {
    const button = event.target.closest('[data-model]');
    if (!button) return;
    onEvidence(models[Number(button.dataset.model)].runId);
  });
  render();
}
