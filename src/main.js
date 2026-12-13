import { snapshot } from './data/snapshot.js';
import { cyberSnapshot } from './data/cyber-snapshot.js';
import { mountNavigation } from './app/navigation.js';
import { mountAuth } from './features/auth.js';
import { renderDashboard } from './features/dashboard.js';
import { mountNetwork } from './features/network/index.js';
import { mountPipeline } from './features/pipeline/index.js';
import { mountScenarios } from './features/scenarios.js';
import { mountEvidence } from './features/evidence.js';
import { mountComparison } from './features/what-if.js';
import { mountIntelligence } from './features/intelligence.js';
import { mountReports } from './features/reports.js';

const tab = name => document.getElementById('tab-' + name);
const nav = mountNavigation();
const {network,graph,security,evidence,comparison,scenarioScan} = cyberSnapshot;
const state = {network:null,graph,security,evidence,comparison,models:[],sessions:[],isProjectNetwork:true};
const reports = mountReports(tab('reports'),{getState:() => state});

function refreshSummary() {
  renderDashboard(state);
  reports.render();
}

const evidenceView = mountEvidence(tab('evidence'),{
  initialEvidence:evidence,
  onChange(value) { state.evidence = value; networkView.updateEvidence(value); refreshSummary(); },
});
const comparisonView = mountComparison(tab('whatif'),{
  initialReport:comparison,
  onChange(value) { state.comparison = value; refreshSummary(); },
});

function openEvidenceRun(id) {
  evidenceView.selectRun(id);
  nav.open('evidence');
}

const scenarios = mountScenarios(tab('scenarios'),{
  catalog:snapshot.catalog || [],
  savedScan:scenarioScan || snapshot.portScan || null,
  onEvidence:openEvidenceRun,
});

const networkView = mountNetwork(tab('network'),{
  defaultNetwork:network,
  graph,
  initialEvidence:evidence,
  onRun:openEvidenceRun,
  onChange(value,isProjectNetwork) {
    state.network = value;
    state.isProjectNetwork = isProjectNetwork;
    document.getElementById('workspace-name').textContent = value.network_name || 'Active network';
    document.getElementById('workspace-origin').textContent = isProjectNetwork ? 'Project snapshot' : 'Imported config';
    scenarios.renderInputs(state);
    refreshSummary();
  },
  onEvidence(id) { evidenceView.selectAsset(id); nav.open('evidence'); },
  onCompare(id) { comparisonView.selectAsset(id); nav.open('whatif'); },
});

mountPipeline(tab('pipeline'),{
  defaultReport:snapshot.report,
  defaultSessions:snapshot.sessions,
  onChange(value) { state.sessions = value; scenarios.renderInputs(state); refreshSummary(); },
});

mountIntelligence(tab('ai'),{
  onChange(value) { state.models = value; refreshSummary(); },
  onEvidence:openEvidenceRun,
});

mountAuth({onSignIn() {
  nav.open(location.hash.slice(1) || 'network');
}});
