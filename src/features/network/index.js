import { connectionKey, listVulnerabilities, validateNetwork } from '../../data/network.js';
import { escapeHtml, formatLabel, setMessage } from '../../shared/ui.js';
import { renderDetails, renderPanel, renderRows } from './view.js';
import { evidenceSource } from '../../data/cyber.js';

export function mountNetwork(root, {defaultNetwork, graph, initialEvidence, onChange, onEvidence, onCompare, onRun}) {
  const byId = id => root.querySelector('#' + id);
  const panel = byId('tw-view');
  const detail = byId('tw-detail');
  const message = byId('twin-msg');
  const fileInput = byId('twin-file');
  const dropZone = byId('upload-zone');
  const tabs = Array.from(root.querySelectorAll('[data-tw-tab]'));
  const state = {network:null, decisions:new Map(), tab:'graph', selectedId:null, query:'', routeMode:'all'};

  const tray = byId('linked-evidence');
  let evidence = initialEvidence;

  function renderTray() {
    const runs = evidence.runs.filter(run => run.target === state.selectedId || run.source === state.selectedId);
    byId('linked-evidence-context').textContent = state.selectedId;
    const classes = {simulation:'Simulation', fixture:'Replay fixture', lab:'Lab marked', recorded:'Recording'};
    tray.innerHTML = runs.map(run => '<button type="button" class="evidence-link" data-linked-run="' +
      escapeHtml(run.run_id) + '">' + escapeHtml(formatLabel(run.scenario)) + ' <small>' +
      classes[evidenceSource(run)] + '</small></button>').join('') ||
      '<p class="sub-text">No runs are linked to this asset in the active handoff.</p>';
  }

  function renderSelection() {
    renderDetails(detail, state.network, state.decisions, state.selectedId);
    renderTray();
  }

  function render() {
    for (const tab of tabs) {
      const active = tab.dataset.twTab === state.tab;
      tab.classList.toggle('active', active);
      tab.setAttribute('aria-pressed', active);
    }
    renderPanel(panel, state);
    renderSelection();
  }

  function loadNetwork(network, note) {
    const errors = validateNetwork(network);
    if (errors.length) {
      setMessage(message, '<b>This file can’t be used.</b><br>' + errors.slice(0, 5).map(escapeHtml).join('<br>'), false);
      return;
    }
    state.network = network;
    state.decisions = new Map(network === defaultNetwork ?
      (graph?.edges || []).map(edge => [connectionKey(edge),edge.status]) : []);
    state.selectedId = network.devices.find(device => device.type === 'web_server')?.id || network.devices[0].id;
    state.query = '';
    state.routeMode = 'all';
    setMessage(message, note, true);
    const findings = network.devices.reduce((total, device) => total + listVulnerabilities(device).length, 0);
    byId('tw-meta').textContent = network.devices.length + ' assets / ' + network.connections.length +
      ' links / ' + findings + (findings === 1 ? ' finding' : ' findings');
    render();
    onChange(network, network === defaultNetwork);
  }

  async function readNetwork(file) {
    if (!file) return;
    let network;
    try {
      network = JSON.parse(await file.text());
    } catch {
      setMessage(message, 'This file isn’t valid JSON. Check for a missing comma or bracket.', false);
      return;
    }
    loadNetwork(network, 'Loaded “' + escapeHtml(file.name) + '”. Cyber decisions require a matching export.');
  }

  byId('browse-btn').addEventListener('click', () => fileInput.click());
  fileInput.addEventListener('change', () => {
    const [file] = fileInput.files;
    fileInput.value = '';
    readNetwork(file);
  });
  byId('reset-twin-btn').addEventListener('click', () => loadNetwork(defaultNetwork, ''));
  byId('asset-evidence').addEventListener('click', () => onEvidence(state.selectedId));
  byId('asset-compare').addEventListener('click', () => onCompare(state.selectedId));
  tray.addEventListener('click', event => {
    const button = event.target.closest('[data-linked-run]');
    if (button) onRun(button.dataset.linkedRun);
  });

  dropZone.addEventListener('dragover', event => {
    event.preventDefault();
    dropZone.classList.add('drag');
  });
  dropZone.addEventListener('dragleave', () => dropZone.classList.remove('drag'));
  dropZone.addEventListener('drop', event => {
    event.preventDefault();
    dropZone.classList.remove('drag');
    readNetwork(event.dataTransfer.files[0]);
  });
  tabs.forEach(tab => tab.addEventListener('click', () => {
    state.tab = tab.dataset.twTab;
    render();
  }));
  panel.addEventListener('input', event => {
    if (event.target.id !== 'tw-search') return;
    state.query = event.target.value.toLowerCase();
    renderRows(byId('tw-list'), state.network, state.query, state.selectedId);
  });
  panel.addEventListener('click', event => {
    const routeButton = event.target.closest('[data-route-mode]');
    if (routeButton) {
      state.routeMode = routeButton.dataset.routeMode;
      renderPanel(panel, state);
      panel.querySelector('[data-route-mode="' + state.routeMode + '"]')?.focus({preventScroll:true});
      return;
    }
    const device = event.target.closest('[data-id]');
    if (!device || state.selectedId === device.dataset.id) return;
    const deviceIndex = Array.from(panel.querySelectorAll('[data-id]')).indexOf(device);
    state.selectedId = device.dataset.id;
    renderPanel(panel, state);
    renderSelection();
    panel.querySelectorAll('[data-id]')[deviceIndex]?.focus({preventScroll:true});
  });
  loadNetwork(defaultNetwork, '');
  return {updateEvidence(value) { evidence = value; renderTray(); }};
}
