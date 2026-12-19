'use strict';

/**
 * Multi-Instance Manager & Conflict-Free Port Allocator for VortexX Pro.
 *
 * Allows running 2, 3, or more completely independent panel instances on the SAME Windows VPS:
 *   - Isolated SQLite database, SSL certs, Xray config, and Lantern pool per instance
 *     (`data/` for primary instance, `instances/<name>/data/` for additional instances).
 *   - Shared read-only `bin/` binaries (no need to duplicate 90MB of xray.exe/lantern.exe).
 *   - Allocates conflict-free ports by checking BOTH:
 *       1. All existing panel instances' SQLite databases (even if currently stopped), AND
 *       2. Live OS TCP port availability on 0.0.0.0 / 127.0.0.1.
 */

const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const { DatabaseSync } = require('node:sqlite');

const ROOT_DIR = path.resolve(__dirname, '..');
const INSTANCES_ROOT = path.join(ROOT_DIR, 'instances');

function sanitizeInstanceName(raw) {
  return String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]/g, '')
    .slice(0, 32);
}

function resolveInstanceArg(argv = process.argv) {
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--instance' && argv[i + 1]) {
      return sanitizeInstanceName(argv[i + 1]);
    }
    if (argv[i].startsWith('--instance=')) {
      return sanitizeInstanceName(argv[i].slice('--instance='.length));
    }
  }
  if (process.env.PANEL_INSTANCE) {
    return sanitizeInstanceName(process.env.PANEL_INSTANCE);
  }
  return '';
}

function getInstanceDataDir(instanceName = '') {
  const clean = sanitizeInstanceName(instanceName);
  if (!clean || clean === 'default' || clean === 'main') {
    return path.join(ROOT_DIR, 'data');
  }
  return path.join(INSTANCES_ROOT, clean, 'data');
}

function listAllInstances() {
  const result = [];

  const inspectDir = (name, dataDir) => {
    const dbPath = path.join(dataDir, 'panel.db');
    if (!fs.existsSync(dbPath)) return null;
    const entry = {
      name,
      isDefault: name === 'default',
      dataDir,
      dbPath,
      panelPort: 8000,
      xrayApiPort: 10085,
      lanternBasePort: 20840,
      poolSize: 4,
      inboundPorts: [],
      panelHost: '',
      panelPath: '',
      sslEnabled: false,
      sslMode: 'none',
      sslCertPath: '',
      sslKeyPath: '',
      setupComplete: false,
      launcherBat: name === 'default' ? 'start.bat' : `start-${name}.bat`,
      menuBat: name === 'default' ? 'menu.bat' : `menu-${name}.bat`,
    };
    let tmpDb = null;
    try {
      tmpDb = new DatabaseSync(dbPath, { readOnly: true });
      const rows = tmpDb.prepare('SELECT key, value FROM settings').all();
      const map = Object.fromEntries(rows.map((r) => [r.key, r.value]));
      entry.panelPort = Number(map.panel_port) || 8000;
      entry.xrayApiPort = Number(map.xray_api_port) || 10085;
      entry.lanternBasePort = Number(map.lantern_socks_port) || 20840;
      entry.poolSize = Math.min(8, Math.max(1, Number(map.pool_size) || 4));
      entry.panelHost = map.panel_host || '';
      entry.panelPath = map.panel_path || '';
      entry.sslEnabled = map.ssl_enabled === '1';
      entry.sslMode = map.ssl_mode || 'none';
      entry.sslCertPath = map.ssl_cert_path || '';
      entry.sslKeyPath = map.ssl_key_path || '';
      entry.setupComplete = map.setup_complete === '1';

      try {
        const ibRows = tmpDb.prepare('SELECT port FROM inbounds').all();
        entry.inboundPorts = ibRows.map((r) => Number(r.port)).filter((n) => Number.isInteger(n) && n > 0);
      } catch { /* older schema */ }
    } catch { /* unreadable or locked briefly */ }
    finally {
      try { if (tmpDb) tmpDb.close(); } catch {}
    }
    return entry;
  };

  const def = inspectDir('default', path.join(ROOT_DIR, 'data'));
  if (def) result.push(def);

  if (fs.existsSync(INSTANCES_ROOT)) {
    for (const dirent of fs.readdirSync(INSTANCES_ROOT, { withFileTypes: true })) {
      if (!dirent.isDirectory()) continue;
      const item = inspectDir(dirent.name, path.join(INSTANCES_ROOT, dirent.name, 'data'));
      if (item) result.push(item);
    }
  }
  return result;
}

/**
 * Collect all TCP ports already reserved by OTHER instances on disk (even if stopped).
 */
function collectReservedPorts(excludeInstanceName = '') {
  const reserved = new Set();
  const exclude = sanitizeInstanceName(excludeInstanceName) || 'default';
  for (const inst of listAllInstances()) {
    if (inst.name === exclude) continue;
    if (inst.panelPort) reserved.add(inst.panelPort);
    if (inst.xrayApiPort) reserved.add(inst.xrayApiPort);
    for (const p of inst.inboundPorts) reserved.add(p);
    // Reserve full 16-port slice (up to 8 exit nodes * 2 ports) per instance so pool scaling never collides
    for (let offset = 0; offset < 16; offset++) {
      reserved.add(inst.lanternBasePort + offset);
    }
  }
  return reserved;
}

function canConnectTcp(port, host = '127.0.0.1', timeoutMs = 250) {
  return new Promise((resolve) => {
    const sock = new net.Socket();
    let done = false;
    const finish = (connected) => {
      if (done) return;
      done = true;
      try { sock.destroy(); } catch {}
      resolve(connected);
    };
    sock.setTimeout(timeoutMs);
    sock.once('connect', () => finish(true));
    sock.once('timeout', () => finish(false));
    sock.once('error', () => finish(false));
    sock.connect(port, host);
  });
}

function canExclusiveBind(port, host) {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.once('error', () => resolve(false));
    srv.once('listening', () => srv.close(() => resolve(true)));
    srv.listen({ port, host, exclusive: true });
  });
}

/**
 * Bulletproof Windows/Linux TCP port availability check.
 * Checks active TCP connect AND exclusive bind so Go/Xray sockets on Windows
 * (which use SO_REUSEADDR) never produce false "free" results.
 */
async function isTcpPortFree(port, host = '0.0.0.0') {
  if (await canConnectTcp(port, '127.0.0.1', 220)) return false;
  if (!(await canExclusiveBind(port, host))) return false;
  if (host === '0.0.0.0') {
    if (!(await canExclusiveBind(port, '127.0.0.1'))) return false;
  }
  return true;
}

async function findFreePort(candidates, reserved = new Set(), host = '0.0.0.0') {
  for (const p of candidates) {
    if (p < 1 || p > 65535) continue;
    if (reserved.has(p)) continue;
    if (await isTcpPortFree(p, host)) return p;
  }
  throw new Error('No free TCP port found in candidate range.');
}

async function findFreePortBlock(startPort, blockSize = 16, step = 100, reserved = new Set()) {
  for (let base = startPort; base + blockSize < 65000; base += step) {
    let ok = true;
    for (let i = 0; i < blockSize; i++) {
      const p = base + i;
      if (reserved.has(p) || !(await isTcpPortFree(p, '127.0.0.1'))) {
        ok = false;
        break;
      }
    }
    if (ok) return base;
  }
  throw new Error('No free contiguous port block found for Exit Pool.');
}

/**
 * Allocate a full conflict-free set of ports for a panel instance:
 *   - panelPort       (8000, 8001, 8002, ...)
 *   - inboundPort     (443, 8443, 2053, 2083, 2087, 2096, 4443, 9443, ...)
 *   - xrayApiPort     (10085, 10086, 10087, ...)
 *   - lanternBasePort (20840, 20940, 21040, ... each reserving 16 ports)
 */
async function allocateInstancePorts({
  excludeInstance = '',
  preferredPanelPort = 8000,
  preferredInboundPort = 443,
  preferredApiPort = 10085,
  preferredLanternBase = 20840,
} = {}) {
  const reserved = collectReservedPorts(excludeInstance);

  const panelCandidates = [preferredPanelPort];
  for (let p = 8000; p <= 8100; p++) if (!panelCandidates.includes(p)) panelCandidates.push(p);
  const panelPort = await findFreePort(panelCandidates, reserved, '0.0.0.0');
  reserved.add(panelPort);

  const inboundCandidates = [
    preferredInboundPort,
    443, 8443, 2053, 2083, 2087, 2096, 4443, 9443, 10443, 14443,
  ];
  for (let p = 24430; p <= 24500; p++) inboundCandidates.push(p);
  const inboundPort = await findFreePort(inboundCandidates, reserved, '0.0.0.0');
  reserved.add(inboundPort);

  const apiCandidates = [preferredApiPort];
  for (let p = 10085; p <= 10200; p++) if (!apiCandidates.includes(p)) apiCandidates.push(p);
  const xrayApiPort = await findFreePort(apiCandidates, reserved, '127.0.0.1');
  reserved.add(xrayApiPort);

  const lanternBasePort = await findFreePortBlock(preferredLanternBase, 16, 100, reserved);

  return {
    panelPort,
    inboundPort,
    xrayApiPort,
    lanternBasePort,
    lanternHttpPort: lanternBasePort + 1,
  };
}

/**
 * Runtime self-healing check: before starting Lantern & Xray, verify:
 *   1. xray_api_port is free
 *   2. lantern_socks_port 16-port block is free
 *   3. Every enabled Xray inbound port (e.g. 443) is free on this VPS
 * If another panel is occupying any of them, automatically shift to the next free port!
 */
async function ensureFreeInternalPorts(db, currentInstanceName = 'default') {
  const reserved = collectReservedPorts(currentInstanceName);
  const panelPort = Number(db.getSetting('panel_port', '8000')) || 8000;
  reserved.add(panelPort);

  const curApi = Number(db.getSetting('xray_api_port', '10085')) || 10085;
  const curBase = Number(db.getSetting('lantern_socks_port', '20840')) || 20840;
  const changes = [];
  const movedInboundPorts = [];

  if (reserved.has(curApi) || !(await isTcpPortFree(curApi, '127.0.0.1'))) {
    const apiCandidates = [];
    for (let p = 10085; p <= 10250; p++) apiCandidates.push(p);
    const nextApi = await findFreePort(apiCandidates, reserved, '127.0.0.1');
    db.setSetting('xray_api_port', String(nextApi));
    reserved.add(nextApi);
    changes.push(`xray_api_port: ${curApi} -> ${nextApi}`);
  } else {
    reserved.add(curApi);
  }

  let baseConflict = false;
  for (let i = 0; i < 16; i++) {
    if (reserved.has(curBase + i) || !(await isTcpPortFree(curBase + i, '127.0.0.1'))) {
      baseConflict = true;
      break;
    }
  }
  if (baseConflict) {
    const nextBase = await findFreePortBlock(20840, 16, 100, reserved);
    db.setSetting('lantern_socks_port', String(nextBase));
    db.setSetting('lantern_http_port', String(nextBase + 1));
    for (let i = 0; i < 16; i++) reserved.add(nextBase + i);
    changes.push(`exit_pool_ports: ${curBase}..${curBase + 15} -> ${nextBase}..${nextBase + 15}`);
  } else {
    for (let i = 0; i < 16; i++) reserved.add(curBase + i);
  }

  // Also check every enabled Xray inbound port (e.g. 443) so 2nd panel never crashes on bind 443!
  const inbounds = db.listInbounds();
  const usedInThisDb = new Set(inbounds.map((i) => Number(i.port)));
  const inboundCandidates = [8443, 2053, 2083, 2087, 2096, 4443, 9443, 10443, 14443];
  for (let p = 24430; p <= 24550; p++) inboundCandidates.push(p);

  for (const ib of inbounds) {
    if (!ib.enabled) continue;
    const p = Number(ib.port);
    if (reserved.has(p) || !(await isTcpPortFree(p, '0.0.0.0'))) {
      const avoid = new Set([...reserved, ...usedInThisDb]);
      const nextPort = await findFreePort(inboundCandidates, avoid, '0.0.0.0');
      db.updateInbound(ib.id, { port: nextPort });
      usedInThisDb.add(nextPort);
      reserved.add(nextPort);
      movedInboundPorts.push(nextPort);
      changes.push(`inbound "${ib.remark}" port: ${p} -> ${nextPort}`);
    } else {
      reserved.add(p);
    }
  }

  changes.movedInboundPorts = movedInboundPorts;
  return changes;
}

/**
 * Find any existing instance that already has a valid Let's Encrypt/SSL cert for the same host.
 */
function findReusableCert(host, excludeInstanceName = '') {
  const cleanHost = String(host || '').trim().toLowerCase();
  if (!cleanHost) return null;
  const exclude = sanitizeInstanceName(excludeInstanceName) || 'default';
  for (const inst of listAllInstances()) {
    if (inst.name === exclude) continue;
    if (!inst.sslEnabled || !inst.sslCertPath || !inst.sslKeyPath) continue;
    if (inst.panelHost.toLowerCase() !== cleanHost) continue;
    if (fs.existsSync(inst.sslCertPath) && fs.existsSync(inst.sslKeyPath)) {
      return {
        fromInstance: inst.name,
        sslMode: inst.sslMode,
        certPath: inst.sslCertPath,
        keyPath: inst.sslKeyPath,
      };
    }
  }
  return null;
}

/**
 * Write convenient Windows `.bat` launchers (`start-<name>.bat` and `menu-<name>.bat`)
 * in ROOT_DIR for a newly created instance.
 */
function writeInstanceLaunchers(instanceName) {
  const clean = sanitizeInstanceName(instanceName);
  if (!clean || clean === 'default') return { startBat: 'start.bat', menuBat: 'menu.bat' };

  const startFile = `start-${clean}.bat`;
  const menuFile = `menu-${clean}.bat`;

  const startContent = [
    '@echo off',
    'chcp 65001 >nul',
    `title VortexX Pro Panel [${clean}]`,
    'cd /d "%~dp0"',
    'where node >nul 2>&1',
    'if %errorlevel% neq 0 (',
    '  echo [ERROR] Node.js 22+ is required.',
    '  pause',
    '  exit /b 1',
    ')',
    `node index.js --instance ${clean}`,
    'pause',
    '',
  ].join('\r\n');

  const menuContent = [
    '@echo off',
    'chcp 65001 >nul',
    `title VortexX Pro Menu [${clean}]`,
    'cd /d "%~dp0"',
    `node index.js --instance ${clean} --menu`,
    'pause',
    '',
  ].join('\r\n');

  fs.writeFileSync(path.join(ROOT_DIR, startFile), startContent, 'utf8');
  fs.writeFileSync(path.join(ROOT_DIR, menuFile), menuContent, 'utf8');
  return { startBat: startFile, menuBat: menuFile };
}

function suggestNextInstanceName() {
  const existing = new Set(listAllInstances().map((i) => i.name));
  for (let n = 2; n <= 99; n++) {
    const cand = `panel${n}`;
    if (!existing.has(cand)) return cand;
  }
  return `panel${Date.now() % 10000}`;
}

module.exports = {
  ROOT_DIR,
  INSTANCES_ROOT,
  sanitizeInstanceName,
  resolveInstanceArg,
  getInstanceDataDir,
  listAllInstances,
  collectReservedPorts,
  isTcpPortFree,
  allocateInstancePorts,
  ensureFreeInternalPorts,
  findReusableCert,
  writeInstanceLaunchers,
  suggestNextInstanceName,
};
