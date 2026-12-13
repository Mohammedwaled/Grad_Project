export function listVulnerabilities(device) {
  return (device.services || []).flatMap(service =>
    (service.vulnerabilities || []).map(item => ({...item, service: service.name, port: service.port})));
}

export function connectionKey(connection) {
  return JSON.stringify([connection.source, connection.target, connection.protocol, connection.port]);
}

export function validateNetwork(value) {
  if (!value || !Array.isArray(value.devices) || !value.devices.length || !Array.isArray(value.connections)) {
    return ['File must contain a non-empty "devices" array and a "connections" array.'];
  }
  const errors = new Set();
  const ids = new Set();
  const validPort = port => Number.isInteger(port) && port > 0 && port < 65536;
  for (const device of value.devices) {
    if (!device || typeof device.id !== 'string' || !device.id.trim()) {
      errors.add('A device has no "id".');
      continue;
    }
    if (ids.has(device.id)) errors.add('Duplicate device id: ' + device.id);
    ids.add(device.id);
    if ((device.ports != null && !Array.isArray(device.ports)) ||
        (device.services != null && !Array.isArray(device.services))) {
      errors.add('Ports and services on ' + device.id + ' must be arrays.');
      continue;
    }
    const ports = [...(device.ports || [])];
    for (const service of device.services || []) {
      if (!service || (service.vulnerabilities != null &&
          (!Array.isArray(service.vulnerabilities) || service.vulnerabilities.some(item => !item || typeof item !== 'object')))) {
        errors.add('A service on ' + device.id + ' has invalid vulnerability records.');
        continue;
      }
      ports.push(service.port);
    }
    ports.forEach(port => {
      if (!validPort(port)) errors.add('Invalid port ' + port + ' on ' + device.id + ' (must be 1–65535).');
    });
  }
  for (const connection of value.connections) {
    if (!connection) {
      errors.add('A connection record is missing.');
      continue;
    }
    if (!ids.has(connection.source) || !ids.has(connection.target)) {
      errors.add('Connection ' + connection.source + ' → ' + connection.target + ' uses an unknown device.');
    }
    if (!validPort(connection.port)) {
      errors.add('Invalid port ' + connection.port + ' in connection ' + connection.source + ' → ' + connection.target + '.');
    }
  }
  return Array.from(errors);
}
