import { isLabMarked } from '../data/cyber.js';
import { dataRow, surface } from '../shared/ui.js';

function downloadJson(name,value) {
  const blob = new Blob([JSON.stringify(value,null,2)],{type:'application/json'});
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function mountReports(root, {getState}) {
  const output = root.querySelector('#reports-body');
  function render() {
    const {network, isProjectNetwork, graph, security, evidence, comparison, models} = getState();
    if (!network) return;
    const verified = evidence.runs.filter(isLabMarked).length;
    const impacts = evidence.impact.filter(row => row.impact_evidence === 'reported').length;
    const reports = [
      ['Network configuration',network.network_name || 'Active network','Available','ok','network'],
      ['Security State and Attack Graph',isProjectNetwork ? 'Bundled Cyber export' : 'No export linked to the imported network',
        isProjectNetwork ? 'Available' : 'Pending',isProjectNetwork ? 'ok' : 'warn',isProjectNetwork ? 'security' : null],
      ['Ground Truth and Impact',evidence.runs.length + ' runs · ' + impacts + ' impact events reported',
        evidence.runs.length ? 'Available' : 'Pending',evidence.runs.length ? 'ok' : 'warn',evidence.runs.length ? 'evidence' : null],
      ['What-If comparison',comparison?.source || 'No comparison loaded',comparison ? 'Available' : 'Pending',
        comparison ? 'ok' : 'warn',comparison ? 'comparison' : null],
      ['AI outputs',models.length + ' results loaded',models.length ? 'Available' : 'Pending',models.length ? 'ok' : 'warn',models.length ? 'models' : null],
      ['Lab verification',verified + ' runs marked in Ground Truth',verified ? 'Records available' : 'Pending',
        verified ? 'ok' : 'warn',null],
    ];
    const rows = reports.map(([name,note,status,tone]) => dataRow(name,note,status,tone)).join('');
    const downloadButtons = [
      ['network','Network JSON',network],['security','Security State',isProjectNetwork ? security : null],
      ['graph','Graph JSON',isProjectNetwork ? graph : null],['evidence','Evidence JSON',evidence.runs.length ? evidence : null],
      ['comparison','What-If JSON',comparison],['models','Model outputs',models.length ? models : null],
    ].filter(([, ,value]) => value);
    output.innerHTML = surface('Handoff inventory',rows,'report-panel') +
      surface('Export workspace','<div class="surface-body"><p class="sub-text">Downloads use the currently loaded configuration and reports.</p>' +
        '<div class="report-downloads">' + downloadButtons.map(([key,label]) =>
          '<button type="button" class="button button--secondary" data-export="' + key + '">' + label + '</button>').join('') +
        '<button type="button" class="button button--primary" data-export="workspace">Workspace JSON</button></div></div>','report-panel');
  }

  root.querySelector('#print-report').addEventListener('click', () => window.print());
  output.addEventListener('click', event => {
    const button = event.target.closest('[data-export]');
    if (!button) return;
    const key = button.dataset.export;
    const {network,isProjectNetwork,graph,security,evidence,comparison,models} = getState();
    const files = {network, evidence, comparison, models, graph:isProjectNetwork ? graph : null, security:isProjectNetwork ? security : null};
    if (key === 'workspace') downloadJson('twinsec-workspace.json',files);
    else if (key === 'models') {
      downloadJson('twinsec-models.json',{models:models.map(({runId,...result}) => ({...result,run_id:runId}))});
    } else if (files[key]) downloadJson('twinsec-' + key + '.json',files[key]);
  });
  return {render};
}
