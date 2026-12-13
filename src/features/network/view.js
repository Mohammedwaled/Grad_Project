import { connectionKey, listVulnerabilities } from '../../data/network.js';
import { badge, escapeHtml, formatLabel, infoList } from '../../shared/ui.js';

const gatewayTypes = new Set(['firewall','router','switch','web_server']);
const deviceIcons = {
  firewall: 'shield-halved', router: 'route', switch: 'network-wired', database: 'database',
  workstation: 'desktop', web_server: 'server', application_server: 'layer-group',
};
const heading = ['Device','Type','Criticality','Ports','Findings'];
const columns = labels => '<thead><tr>' + labels.map(label => '<th scope="col">' + label + '</th>').join('') + '</tr></thead>';
const selectedClass = selected => selected ? ' class="sel"' : '';

function stateOf(connection, decisions) {
  return decisions.get(connectionKey(connection)) || 'Unassessed';
}

function stateBadge(state) {
  return badge(formatLabel(state.toLowerCase()), state === 'DENY' ? 'warn' : state === 'ALLOW' ? 'ok' : 'quiet');
}

function positionsFor(devices) {
  const groups = [
    {title: 'Gateway & Web', devices: devices.filter(device => gatewayTypes.has(device.type))},
    {title: 'Internal assets', devices: devices.filter(device => !gatewayTypes.has(device.type))},
  ].filter(group => group.devices.length);
  const positions = new Map();
  const zones = [];
  const rowsPerZone = groups.map(group => Math.ceil(group.devices.length / 3));
  const rowCount = rowsPerZone.reduce((total, count) => total + count, 0);
  let rowOffset = 0;

  groups.forEach((group, index) => {
    const rowCountInZone = rowsPerZone[index];
    const top = 4 + (rowOffset / rowCount) * 92;
    const height = (rowCountInZone / rowCount) * 92 - 2;
    zones.push({title: group.title, top, height});
    for (let offset = 0; offset < group.devices.length; offset += 3) {
      const row = group.devices.slice(offset, offset + 3);
      row.forEach((device, column) => {
        const x = row.length === 1 ? 50 : row.length === 2 ? 25 + column * 48 : 17 + column * 34;
        const y = top + ((offset / 3 + .6) / rowCountInZone) * height;
        positions.set(device.id, {x, y});
      });
    }
    rowOffset += rowCountInZone;
  });
  return {positions, zones, minHeight: rowCount * 102};
}

// Fold cross-zone routes through the space between device rows.
function routeBetween(from, to, offset) {
  if (from.y === to.y) return 'M' + from.x + ' ' + from.y + ' H' + to.x;
  if (from.x === to.x) return 'M' + from.x + ' ' + from.y + ' V' + to.y;
  const rail = (from.y + to.y) / 2 + offset;
  const horizontal = Math.sign(to.x - from.x);
  const vertical = Math.sign(to.y - from.y);
  const bend = Math.min(1.6, Math.abs(to.x - from.x) / 2, Math.abs(rail - from.y), Math.abs(to.y - rail));
  return 'M' + from.x + ' ' + from.y + ' V' + (rail - bend * vertical) +
    ' Q' + from.x + ' ' + rail + ' ' + (from.x + bend * horizontal) + ' ' + rail +
    ' H' + (to.x - bend * horizontal) + ' Q' + to.x + ' ' + rail + ' ' +
    to.x + ' ' + (rail + bend * vertical) + ' V' + to.y;
}

function renderTopology(container, network, decisions, selectedId, routeMode) {
  const {positions,zones,minHeight} = positionsFor(network.devices);
  const links = network.connections.filter(item => item.source !== item.target);
  const related = item => item.source === selectedId || item.target === selectedId;
  const routes = links.map((connection, index) => ({connection, offset: (index % 5 - 2) * .95}));
  const shown = routeMode === 'selected' ? routes.filter(({connection}) => related(connection)) : routes;
  const lines = shown.map(({connection, offset}) => {
    const from = positions.get(connection.source);
    const to = positions.get(connection.target);
    const status = stateOf(connection, decisions);
    const style = status === 'DENY' ? 'denied' : status === 'ALLOW' ? 'allowed' : 'unknown';
    const route = routeBetween(from, to, offset);
    return '<path class="route-bed" d="' + route + '"/><path fill="none" d="' + route +
      '" class="' + style + (related(connection) ? ' focused' : '') + '"/>';
  }).join('');
  const nodes = network.devices.map(device => {
    const point = positions.get(device.id);
    return '<button type="button" class="topology-node blueprint-device" style="left:' + point.x + '%;top:' + point.y +
      '%" data-id="' + escapeHtml(device.id) + '" aria-pressed="' + (device.id === selectedId) +
      '" title="' + escapeHtml(device.id) + '"><span class="blueprint-icon"><i class="fa-solid fa-' +
      (Object.hasOwn(deviceIcons, device.type) ? deviceIcons[device.type] : 'server') +
      '" aria-hidden="true"></i></span><span class="topology-device-name"><strong>' + escapeHtml(device.id) +
      '</strong><small>' + escapeHtml(formatLabel(device.type)) + '</small></span></button>';
  }).join('');
  const backgrounds = zones.map(zone => '<div class="topology-zone" style="top:' + zone.top +
    '%;height:' + zone.height + '%">' + escapeHtml(zone.title) + '</div>').join('');
  container.innerHTML = '<div class="topology-head"><div class="topology-title"><i class="fa-solid fa-diagram-project" aria-hidden="true"></i>' +
    '<h2>Connection map</h2></div><div class="topology-filters" role="group" aria-label="Visible routes">' +
    '<button type="button" data-route-mode="all" aria-pressed="' + (routeMode === 'all') + '">All links</button>' +
    '<button type="button" data-route-mode="selected" aria-pressed="' + (routeMode === 'selected') + '">Selected asset</button></div></div>' +
    '<div class="topology blueprint-grid"><div class="topology-viewport"' +
    (minHeight > 270 ? ' style="min-height:' + minHeight + 'px"' : '') + '>' + backgrounds +
    '<svg class="topology-edges" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">' + lines +
    '</svg>' + nodes + '</div></div><div class="topology-legend">' + (decisions.size ?
      '<span>Allowed link</span><span class="denied">Blocked link</span><span class="unknown">Unassessed link</span>' :
      '<span class="unknown">Configured links · no Cyber decision data</span>') +
    '<span class="topology-count mono">' + shown.length + ' / ' + links.length + ' links</span></div>';
}

export function renderPanel(container, {network, decisions, tab, selectedId, query, routeMode}) {
  if (tab === 'devices') {
    container.innerHTML = '<input type="search" class="tw-search" id="tw-search" aria-label="Search assets" placeholder="Search assets" value="' +
      escapeHtml(query) + '"><div class="tw-scroll"><table class="tw-table">' + columns(heading) +
      '<tbody id="tw-list"></tbody></table></div>';
    renderRows(container.querySelector('#tw-list'), network, query, selectedId);
  } else if (tab === 'connections') {
    const rows = network.connections.map(item =>
      '<tr' + selectedClass(selectedId === item.source) + '><td><button type="button" class="asset-select" data-id="' +
      escapeHtml(item.source) + '">' + escapeHtml(item.source) + '</button></td><td>' + escapeHtml(item.target) +
      '</td><td><code>' + escapeHtml(item.port) + '</code></td><td>' + escapeHtml(item.protocol || '—') +
      '</td><td>' + stateBadge(stateOf(item, decisions)) + '</td></tr>').join('');
    container.innerHTML = '<div class="tw-scroll"><table class="tw-table">' +
      columns(['Source','Target','Port','Protocol','Decision']) + '<tbody>' +
      (rows || '<tr><td colspan="5">No connections in this network.</td></tr>') + '</tbody></table></div>';
  } else {
    renderTopology(container, network, decisions, selectedId, routeMode);
  }
}

export function renderRows(container, network, query, selectedId) {
  const rows = network.devices.filter(device => (device.id + ' ' + (device.type || '')).toLowerCase().includes(query));
  container.innerHTML = rows.map(device => '<tr' + selectedClass(selectedId === device.id) +
    '><td><button type="button" class="asset-select mono" data-id="' + escapeHtml(device.id) + '">' + escapeHtml(device.id) +
    '</button></td><td>' + escapeHtml(formatLabel(device.type)) + '</td><td>' + badge(formatLabel(device.criticality || 'unclassified'),
    /^(critical|high)$/i.test(device.criticality) ? 'warn' : 'quiet') + '</td><td>' +
    escapeHtml((device.ports || []).join(', ') || '—') + '</td><td>' + listVulnerabilities(device).length + '</td></tr>').join('') ||
    '<tr><td colspan="5">No assets match your search.</td></tr>';
}

export function renderDetails(container, network, decisions, selectedId) {
  const asset = network.devices.find(device => device.id === selectedId);
  if (!asset) {
    container.innerHTML = '<h2>Asset details</h2><p class="sub-text">Select an asset.</p>';
    return;
  }
  const services = asset.services || [];
  const findings = listVulnerabilities(asset);
  const connections = network.connections.filter(item => item.source === asset.id || item.target === asset.id);
  const list = (items, render) => items.length ? items.map(render).join('') : '<p class="tw-none">None recorded.</p>';
  container.innerHTML = '<p class="eyebrow">Selected asset</p><h2>' + escapeHtml(asset.id) + '</h2><p class="sub-text">' +
    escapeHtml(formatLabel(asset.type)) + '</p>' + infoList([
      ['Criticality',formatLabel(asset.criticality || 'unclassified')], ['Services',services.length],
      ['Vulnerability findings',findings.length], ['Configured links',connections.length],
    ]) + '<details><summary>Services and findings</summary>' +
    list(services, service => '<div class="tw-row"><span>' + escapeHtml(service.name) + '</span><code>' +
      escapeHtml(service.port) + '/' + escapeHtml(service.protocol || '—') + '</code></div>') +
    (findings.length ? '<h5>Vulnerabilities</h5>' + list(findings, item =>
      '<div class="tw-row"><span>' + escapeHtml(item.id) + '</span><code>' + escapeHtml(item.service) +
      '</code></div>') : '') + '</details>' + renderAssetLinks(connections, asset.id, decisions, container.querySelector('.asset-links')?.open);
}

function renderAssetLinks(connections, assetId, decisions, expanded) {
  const rows = connections.map(connection => {
    const outgoing = connection.source === assetId;
    const peer = outgoing ? connection.target : connection.source;
    return '<li class="asset-link"><div><strong class="mono">' + escapeHtml(peer) +
      '</strong><small>' + (outgoing ? 'Outbound' : 'Inbound') + ' · ' + escapeHtml(connection.port) +
      '/' + escapeHtml(connection.protocol || '—') + '</small></div>' + stateBadge(stateOf(connection, decisions)) + '</li>';
  }).join('');
  return '<details class="asset-links"' + (expanded ? ' open' : '') + '><summary>Related links (' + connections.length +
    ')</summary>' + (rows ? '<ul>' + rows + '</ul>' : '<p class="tw-none">No links for this asset.</p>') + '</details>';
}
