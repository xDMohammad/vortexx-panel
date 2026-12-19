'use strict';

/**
 * Interactive Windows Console Setup Wizard & CLI Management Menu (English + ANSI Colors).
 *
 * Supports Multi-Instance on a single Windows VPS:
 *   - Step 0: Configure current instance OR create a brand-new isolated instance (panel2, panel3...)
 *   - Auto-detects conflict-free Panel Port, Default Inbound Port, Xray API Port, and Exit Pool Ports
 *     across BOTH live OS sockets and all other instances' SQLite databases.
 *   - Can reuse an existing valid SSL certificate on the same IP/domain (no port 80 conflict).
 *   - Automatically generates `start-<name>.bat` & `menu-<name>.bat` for each additional instance.
 */

const fs = require('node:fs');
const path = require('node:path');
const readline = require('node:readline/promises');
const net = require('node:net');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');
const { PanelDB, ROOT_DIR, INSTANCE_NAME, DATA_DIR, generateSecretPath } = require('./db');
const { AuthManager } = require('./auth');
const acme = require('./acme-ssl');
const instances = require('./instances');

// ── ANSI Color Palette ───────────────────────────────────────────────────────

const C = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  magenta: '\x1b[35m',
  cyan: '\x1b[36m',
  white: '\x1b[37m',
  bRed: '\x1b[91m',
  bGreen: '\x1b[92m',
  bYellow: '\x1b[93m',
  bBlue: '\x1b[94m',
  bCyan: '\x1b[96m',
  bWhite: '\x1b[97m',
  bgDark: '\x1b[48;5;235m',
};

const paint = (color, text) => `${color}${text}${C.reset}`;
const ok = (msg) => console.log(`  ${paint(C.bGreen + C.bold, '[OK]')}   ${msg}`);
const warn = (msg) => console.log(`  ${paint(C.bYellow + C.bold, '[WARN]')} ${msg}`);
const errLog = (msg) => console.log(`  ${paint(C.bRed + C.bold, '[ERR]')}  ${msg}`);
const info = (msg) => console.log(`  ${paint(C.bCyan + C.bold, '[INFO]')} ${msg}`);

function stripAnsi(s) {
  return String(s).replace(/\x1b\[[0-9;]*m/g, '');
}

function padLine(content, innerWidth) {
  const visible = stripAnsi(content).length;
  const pad = Math.max(0, innerWidth - visible);
  return `${paint(C.cyan, '║')} ${content}${' '.repeat(pad)} ${paint(C.cyan, '║')}`;
}

function printBanner(subtitle = 'Multi-Node High-Speed Control Panel  ·  Built by MrYousefian') {
  const w = 64;
  console.log('');
  console.log(paint(C.bCyan, '  ╔' + '═'.repeat(w) + '╗'));
  console.log('  ' + padLine(paint(C.bGreen + C.bold, '  __     __         _            __   __  ____             '), w - 2));
  console.log('  ' + padLine(paint(C.bGreen + C.bold, '  \\ \\   / /__  _ __| |_ _____  __\\ \\ / / |  _ \\ _ __ ___  '), w - 2));
  console.log('  ' + padLine(paint(C.bCyan + C.bold, '   \\ \\ / / _ \\| \'__| __/ _ \\ \\/ / \\ V /  | |_) | \'__/ _ \\ '), w - 2));
  console.log('  ' + padLine(paint(C.bCyan + C.bold, '    \\ V / (_) | |  | ||  __/>  <  / . \\  |  __/| | | (_) |'), w - 2));
  console.log('  ' + padLine(paint(C.bBlue + C.bold, '     \\_/ \\___/|_|   \\__\\___/_/\\_\\/_/ \\_\\ |_|   |_|  \\___/ '), w - 2));
  console.log('  ' + padLine('', w - 2));
  console.log('  ' + padLine(paint(C.bWhite + C.bold, '  ' + subtitle), w - 2));
  console.log(paint(C.bCyan, '  ╚' + '═'.repeat(w) + '╝'));
  console.log('');
}

function randomPassword(len = 12) {
  const chars = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const bytes = crypto.randomBytes(len);
  let out = '';
  for (let i = 0; i < len; i++) out += chars[bytes[i] % chars.length];
  return out;
}

function openWindowsFirewallPort(port, ruleName) {
  return new Promise((resolve) => {
    if (process.platform !== 'win32') return resolve({ ok: false, msg: 'not windows' });
    execFile('netsh', [
      'advfirewall', 'firewall', 'add', 'rule',
      `name=${ruleName}`,
      'dir=in', 'action=allow', 'protocol=TCP', `localport=${port}`,
    ], { windowsHide: true }, (err) => {
      if (err) return resolve({ ok: false, msg: err.message });
      resolve({ ok: true });
    });
  });
}

function buildPanelUrl(db) {
  const ssl = db.getSetting('ssl_enabled') === '1';
  const host = db.getSetting('panel_host') || '127.0.0.1';
  const port = db.getSetting('panel_port') || '8000';
  const secretPath = db.getSetting('panel_path') || '';
  const proto = ssl ? 'https' : 'http';
  return `${proto}://${host}:${port}/${secretPath}`;
}

function printSummaryBox({ url, username, password, sslMode, host, instanceName = INSTANCE_NAME, inboundPort = null, launcherBat = null, tgFeatureEnabled = null }) {
  const footerNote = 'Keep the secret URL private. Any other path returns 404 Not Found.';
  const contentWidth = Math.max(footerNote.length, url.length + 14, 66);
  const top = paint(C.bGreen, '  ╔' + '═'.repeat(contentWidth + 2) + '╗');
  const mid = paint(C.bGreen, '  ╠' + '═'.repeat(contentWidth + 2) + '╣');
  const bot = paint(C.bGreen, '  ╚' + '═'.repeat(contentWidth + 2) + '╝');
  const row = (text) => {
    const visible = stripAnsi(text).length;
    const pad = Math.max(0, contentWidth - visible);
    return `  ${paint(C.bGreen, '║')} ${text}${' '.repeat(pad)} ${paint(C.bGreen, '║')}`;
  };

  console.log('');
  console.log(top);
  console.log(row(paint(C.bGreen + C.bold, `  VORTEXX PRO PANEL IS READY [${instanceName}] — ACCESS CREDENTIALS`)));
  console.log(mid);
  console.log(row(`${paint(C.dim, 'Instance  :')} ${paint(C.bWhite + C.bold, instanceName)}${launcherBat ? paint(C.dim, `   (Launcher: ${launcherBat})`) : ''}`));
  console.log(row(`${paint(C.dim, 'Panel URL :')} ${paint(C.bCyan + C.bold, url)}`));
  console.log(row(`${paint(C.dim, 'Username  :')} ${paint(C.bWhite + C.bold, username)}`));
  if (password) {
    console.log(row(`${paint(C.dim, 'Password  :')} ${paint(C.bYellow + C.bold, password)}`));
  } else {
    console.log(row(`${paint(C.dim, 'Password  :')} ${paint(C.dim, '(stored securely as scrypt hash in SQLite)')}`));
  }
  console.log(row(`${paint(C.dim, 'Host      :')} ${paint(C.white, host || '127.0.0.1')}${inboundPort ? paint(C.dim, `   | Default VPN Port: `) + paint(C.bGreen, String(inboundPort)) : ''}`));
  console.log(row(`${paint(C.dim, 'SSL Mode  :')} ${sslMode === 'none' ? paint(C.bYellow, 'HTTP (No SSL)') : paint(C.bGreen, sslMode)}${tgFeatureEnabled !== null ? paint(C.dim, '   | Telegram Bot: ') + (tgFeatureEnabled ? paint(C.bGreen, 'ON') : paint(C.bYellow, 'OFF')) : ''}`));
  console.log(mid);
  console.log(row(paint(C.dim, footerNote)));
  console.log(bot);
  console.log('');
}

function checkBinaries() {
  const has = (name) => fs.existsSync(path.join(ROOT_DIR, 'bin', name));
  return { xray: has('xray.exe'), lantern: has('lantern.exe') };
}

function printInstancesTable() {
  const list = instances.listAllInstances();
  if (!list.length) {
    warn('No configured panel instances found yet.');
    return;
  }
  console.log(`  ${paint(C.bWhite + C.bold, `Panel Instances on This VPS (${list.length}):`)}`);
  console.log('');
  for (const inst of list) {
    const proto = inst.sslEnabled ? 'https' : 'http';
    const url = `${proto}://${inst.panelHost || '127.0.0.1'}:${inst.panelPort}/${inst.panelPath}`;
    const ibStr = inst.inboundPorts.length ? inst.inboundPorts.join(', ') : '(none)';
    const marker = inst.name === INSTANCE_NAME ? paint(C.bGreen + C.bold, ' ← current') : '';
    console.log(`    ${paint(C.bCyan + C.bold, `[${inst.name}]`)}${marker}`);
    console.log(`      ${paint(C.dim, 'URL      :')} ${paint(C.bWhite, url)}`);
    console.log(`      ${paint(C.dim, 'Ports    :')} Panel=${paint(C.bCyan, String(inst.panelPort))} | VPN=${paint(C.bGreen, ibStr)} | API=${inst.xrayApiPort} | Pool=${inst.lanternBasePort}..${inst.lanternBasePort + 15}`);
    console.log(`      ${paint(C.dim, 'Launcher :')} ${paint(C.bYellow, inst.launcherBat)}   ${paint(C.dim, 'Menu:')} ${paint(C.bYellow, inst.menuBat)}`);
    console.log('');
  }
}

/**
 * Interactive helper to create a brand-new isolated panel instance (panel2, panel3...)
 * IN-PROCESS using the exact same readline interface (eliminates Windows Console TTY
 * stdin loss when spawning a child Node process!).
 */
async function createNewInstanceFlow(rl) {
  const ownRl = !rl;
  const io = rl || readline.createInterface({ input: process.stdin, output: process.stdout });
  const ask = async (label, def = '') => {
    const suffix = def ? ` ${paint(C.dim, `[default: ${def}]`)}` : '';
    const ans = (await io.question(`  ${paint(C.bCyan, '›')} ${label}${suffix}: `)).trim();
    return ans || def;
  };

  try {
    printBanner('Create New Panel Instance (Multi-Panel on 1 VPS)');
    printInstancesTable();

    const suggested = instances.suggestNextInstanceName();
    const existingNames = new Set(instances.listAllInstances().map((i) => i.name));
    let newName = '';
    while (true) {
      const raw = await ask('New Instance Name (letters/numbers, e.g. panel2, vip)', suggested);
      const clean = instances.sanitizeInstanceName(raw);
      if (!clean || clean === 'default' || clean === 'main' || clean.length < 2) {
        warn('Please enter a valid name (2-32 chars, letters/numbers/-/_ , not "default").');
        continue;
      }
      if (existingNames.has(clean)) {
        warn(`Instance "${clean}" already exists! Pick a different name.`);
        continue;
      }
      newName = clean;
      break;
    }

    const launchers = instances.writeInstanceLaunchers(newName);
    ok(`Created launchers: ${paint(C.bYellow + C.bold, launchers.startBat)} & ${paint(C.bYellow, launchers.menuBat)}`);
    info(`Configuring isolated instance [${newName}] now...`);
    console.log('');

    const childDataDir = instances.getInstanceDataDir(newName);
    fs.mkdirSync(childDataDir, { recursive: true });
    const childDb = new PanelDB(path.join(childDataDir, 'panel.db'));
    const childAuth = new AuthManager(childDb);

    try {
      await runSetupWizard(childDb, childAuth, {
        allowCreateNew: false,
        instanceName: newName,
        dataDir: childDataDir,
        rl: io,
      });
    } finally {
      childDb.close();
    }

    console.log('');
    ok(`Instance [${newName}] is configured and completely isolated from other panels!`);
    console.log(`  ${paint(C.bGreen + C.bold, 'How to run BOTH panels at the same time:')}`);
    console.log(`    • Panel #1 : double-click ${paint(C.bCyan + C.bold, 'start.bat')}`);
    console.log(`    • Panel #2 : double-click ${paint(C.bYellow + C.bold, launchers.startBat)}`);
    console.log('');
    return { created: true, instanceName: newName, launchers };
  } finally {
    if (ownRl) {
      try { io.close(); } catch {}
    }
  }
}

async function runSetupWizard(db, auth, {
  allowCreateNew = true,
  instanceName = INSTANCE_NAME,
  dataDir = DATA_DIR,
  rl: externalRl = null,
} = {}) {
  const ownsRl = !externalRl;
  let rl = externalRl || readline.createInterface({ input: process.stdin, output: process.stdout });
  const certsDir = path.join(dataDir, 'certs');
  const certFile = path.join(certsDir, 'fullchain.pem');
  const keyFile = path.join(certsDir, 'privkey.pem');

  const ask = async (label, def = '') => {
    const suffix = def ? ` ${paint(C.dim, `[default: ${def}]`)}` : '';
    const ans = (await rl.question(`  ${paint(C.bCyan, '›')} ${label}${suffix}: `)).trim();
    return ans || def;
  };

  try {
    printBanner(`Interactive Setup Wizard  ·  Instance: [${instanceName}]`);

    // Step 0: Offer creating a 2nd/new panel instance right inside Setup!
    const existingList = instances.listAllInstances();
    if (allowCreateNew && instanceName === 'default') {
      console.log(`  ${paint(C.bYellow + C.bold, '[0/5]')} ${paint(C.bWhite + C.bold, 'Instance Mode (Single vs Multi-Panel on 1 VPS)')}`);
      console.log(`    ${paint(C.bGreen + C.bold, '[1]')} Setup / Configure THIS panel ${paint(C.dim, `(instance: ${instanceName})`)}`);
      console.log(`    ${paint(C.bCyan + C.bold, '[2]')} Create a NEW second panel on this VPS ${paint(C.dim, `(auto free ports + start-panel2.bat)`)}`);
      if (existingList.length > 0) {
        console.log(`    ${paint(C.dim, `    Detected existing instance(s): ${existingList.map((i) => `${i.name}(:${i.panelPort})`).join(', ')}`)}`);
      }
      console.log('');
      const instChoice = await ask('Select mode (1 / 2)', '1');
      console.log('');
      if (instChoice === '2') {
        const res = await createNewInstanceFlow(rl);
        return { delegatedToNewInstance: true, ...res };
      }
    }

    // Auto-allocate conflict-free ports across OS & all other instances on this VPS!
    const preferredPanel = Number(db.getSetting('panel_port', '8000')) || 8000;
    const preferredApi = Number(db.getSetting('xray_api_port', '10085')) || 10085;
    const preferredBase = Number(db.getSetting('lantern_socks_port', '20840')) || 20840;
    const alloc = await instances.allocateInstancePorts({
      excludeInstance: instanceName,
      preferredPanelPort: preferredPanel,
      preferredInboundPort: 443,
      preferredApiPort: preferredApi,
      preferredLanternBase: preferredBase,
    });
    const reservedOther = instances.collectReservedPorts(instanceName);

    if (instanceName !== 'default' || alloc.panelPort !== 8000 || alloc.inboundPort !== 443 || alloc.xrayApiPort !== 10085) {
      info(`Multi-instance port isolation active for [${instanceName}]:`);
      console.log(`    ${paint(C.dim, 'Auto Free Panel Port   :')} ${paint(C.bCyan, String(alloc.panelPort))}`);
      console.log(`    ${paint(C.dim, 'Auto Free VPN Inbound  :')} ${paint(C.bGreen, String(alloc.inboundPort))}`);
      console.log(`    ${paint(C.dim, 'Auto Free Xray API     :')} ${paint(C.bWhite, String(alloc.xrayApiPort))}`);
      console.log(`    ${paint(C.dim, 'Auto Free Exit Pool    :')} ${paint(C.bWhite, `${alloc.lanternBasePort}..${alloc.lanternBasePort + 15}`)}`);
      console.log('');
    }

    // Step 1: Credentials
    console.log(`  ${paint(C.bYellow + C.bold, '[1/5]')} ${paint(C.bWhite + C.bold, 'Admin Credentials')}`);
    let username = '';
    while (username.length < 3) {
      username = (await ask('Admin Username', 'admin')).trim();
      if (username.length < 3) warn('Username must be at least 3 characters.');
    }
    ok(`Admin Username set to: ${paint(C.bWhite + C.bold, username)}`);

    const suggestedPass = randomPassword(12);
    let password = '';
    while (password.length < 6) {
      password = await ask('Admin Password (press Enter for random)', suggestedPass);
      if (password.length < 6) warn('Password must be at least 6 characters.');
    }
    console.log('');

    // Step 2: Panel Port, Default VPN Inbound Port & Secret Base Path
    console.log(`  ${paint(C.bYellow + C.bold, '[2/5]')} ${paint(C.bWhite + C.bold, 'Panel Port, VPN Port & Secret Access Path')}`);
    let port = alloc.panelPort;
    while (true) {
      const pRaw = await ask('Panel Port (1024-65535)', String(alloc.panelPort));
      const pNum = Number(pRaw);
      if (!Number.isInteger(pNum) || pNum < 1024 || pNum > 65535) {
        warn('Port must be a number between 1024 and 65535.');
        continue;
      }
      if (reservedOther.has(pNum)) {
        warn(`Port ${pNum} is already used by another panel instance on this VPS! Choose a different port (e.g. ${alloc.panelPort}).`);
        continue;
      }
      port = pNum;
      break;
    }

    let inboundPort = alloc.inboundPort;
    while (true) {
      const ibRaw = await ask('Default VPN Client Port (e.g. 443, 8443, 2053)', String(alloc.inboundPort));
      const ibNum = Number(ibRaw);
      if (!Number.isInteger(ibNum) || ibNum < 1 || ibNum > 65535) {
        warn('Inbound port must be between 1 and 65535.');
        continue;
      }
      if (ibNum === port) {
        warn('VPN Client Port cannot be the same as the Panel Port.');
        continue;
      }
      if (reservedOther.has(ibNum) || !(await instances.isTcpPortFree(ibNum, '0.0.0.0'))) {
        warn(`Port ${ibNum} is already in use on this VPS! Choose a free port (e.g. ${alloc.inboundPort}).`);
        continue;
      }
      inboundPort = ibNum;
      break;
    }

    const defaultPath = db.getSetting('panel_path') || generateSecretPath(22);
    const rawPath = await ask('Secret URL Path (press Enter for random)', defaultPath);
    const secretPath = rawPath.replace(/^\/+|\/+$/g, '').replace(/[^a-zA-Z0-9_-]/g, '') || defaultPath;
    console.log('');

    // Step 3: Domain vs IP + Let's Encrypt SSL (with optional cert reuse across instances on same VPS!)
    console.log(`  ${paint(C.bYellow + C.bold, '[3/5]')} ${paint(C.bWhite + C.bold, 'SSL Certificate Mode (IP vs Domain)')}`);
    console.log(`    ${paint(C.bGreen + C.bold, '[1]')} Server IP + Auto Let's Encrypt IP SSL ${paint(C.dim, '(shortlived 6-day profile, like 3x-ui)')}`);
    console.log(`    ${paint(C.bCyan + C.bold, '[2]')} Domain    + Auto Let's Encrypt SSL    ${paint(C.dim, '(standard 90-day certificate)')}`);
    console.log(`    ${paint(C.bYellow + C.bold, '[3]')} Local / Quick Test                    ${paint(C.dim, '(Self-Signed HTTPS or HTTP)')}`);
    console.log('');

    const modeChoice = await ask('Select mode (1 / 2 / 3)', '1');

    let hostMode = 'ip';
    let panelHost = '';
    let sslEnabled = false;
    let sslMode = 'none';
    let certPath = '';
    let keyPath = '';
    let expiresAt = 0;

    const tryOfferCertReuse = async (targetHost) => {
      const reusable = instances.findReusableCert(targetHost, instanceName);
      if (!reusable) return false;
      const reuse = await ask(`Existing SSL cert for ${targetHost} found in [${reusable.fromInstance}]. Reuse it now (no port 80 needed)? (y/n)`, 'y');
      if (reuse.toLowerCase() !== 'y') return false;
      const certPem = fs.readFileSync(reusable.certPath, 'utf8');
      const keyPem = fs.readFileSync(reusable.keyPath, 'utf8');
      fs.mkdirSync(certsDir, { recursive: true });
      fs.writeFileSync(certFile, certPem, 'utf8');
      fs.writeFileSync(keyFile, keyPem, { encoding: 'utf8', mode: 0o600 });
      const parsed = acme.readCertInfo(certFile);
      sslEnabled = true;
      sslMode = reusable.sslMode;
      certPath = certFile;
      keyPath = keyFile;
      expiresAt = parsed ? parsed.expiresAt : 0;
      ok(`Reused valid SSL certificate from [${reusable.fromInstance}]!`);
      return true;
    };

    if (modeChoice === '2') {
      hostMode = 'domain';
      while (!panelHost) {
        panelHost = (await ask('Enter your domain (e.g. panel.example.com)')).toLowerCase();
      }
      const reused = await tryOfferCertReuse(panelHost);
      if (!reused) {
        const httpPort = Number(await ask('ACME HTTP-01 listener port (must receive external port 80)', '80')) || 80;
        info(`Issuing Let's Encrypt SSL for domain ${paint(C.bWhite, panelHost)} (port ${httpPort})...`);
        try {
          const cert = await acme.issueLetsEncrypt({
            identifier: panelHost,
            mode: 'domain',
            httpPort,
            certsDir,
            onLog: (m) => console.log(`    ${paint(C.cyan, '[ACME]')} ${m}`),
          });
          sslEnabled = true;
          sslMode = cert.mode;
          certPath = cert.certPath;
          keyPath = cert.keyPath;
          expiresAt = cert.expiresAt;
          ok("Let's Encrypt domain certificate issued with auto-renewal enabled!");
        } catch (err) {
          errLog(`Let's Encrypt issuance failed: ${err.message}`);
          const fb = await ask('Fallback to Self-Signed HTTPS (s) or plain HTTP (h)?', 's');
          if (fb.toLowerCase() === 's') {
            const cert = acme.issueSelfSigned(panelHost, 365, certsDir);
            sslEnabled = true;
            sslMode = cert.mode;
            certPath = cert.certPath;
            keyPath = cert.keyPath;
            expiresAt = cert.expiresAt;
            ok('Self-Signed HTTPS certificate created.');
          }
        }
      }
    } else if (modeChoice === '1') {
      hostMode = 'ip';
      info('Detecting public IPv4 address...');
      const detectedIp = await acme.detectPublicIp();
      while (true) {
        panelHost = await ask('Server Public IP (IPv4)', detectedIp || '127.0.0.1');
        if (net.isIP(panelHost)) break;
        warn('Invalid IP address format.');
      }

      const reused = await tryOfferCertReuse(panelHost);
      if (!reused) {
        if (panelHost === '127.0.0.1' || panelHost.startsWith('192.168.') || panelHost.startsWith('10.')) {
          warn('Private/local IP detected — Let\'s Encrypt only issues certificates for public IPs.');
          const cert = acme.issueSelfSigned(panelHost, 365, certsDir);
          sslEnabled = true;
          sslMode = cert.mode;
          certPath = cert.certPath;
          keyPath = cert.keyPath;
          expiresAt = cert.expiresAt;
          ok('Local Self-Signed HTTPS certificate generated.');
        } else {
          const httpPort = Number(await ask('ACME HTTP-01 listener port (must receive external port 80)', '80')) || 80;
          info(`Issuing Let's Encrypt IP SSL for ${paint(C.bWhite, panelHost)} (profile: shortlived, port ${httpPort})...`);
          try {
            const cert = await acme.issueLetsEncrypt({
              identifier: panelHost,
              mode: 'ip',
              httpPort,
              certsDir,
              onLog: (m) => console.log(`    ${paint(C.cyan, '[ACME]')} ${m}`),
            });
            sslEnabled = true;
            sslMode = cert.mode;
            certPath = cert.certPath;
            keyPath = cert.keyPath;
            expiresAt = cert.expiresAt;
            ok("Let's Encrypt IP certificate (shortlived) issued! Auto-renewal is active.");
          } catch (err) {
            errLog(`Let's Encrypt IP issuance failed: ${err.message}`);
            info('Make sure TCP port 80 is open on Windows Firewall and your VPS provider firewall.');
            const fb = await ask('Fallback to Self-Signed HTTPS (s) or plain HTTP (h)?', 's');
            if (fb.toLowerCase() === 's') {
              const cert = acme.issueSelfSigned(panelHost, 365, certsDir);
              sslEnabled = true;
              sslMode = cert.mode;
              certPath = cert.certPath;
              keyPath = cert.keyPath;
              expiresAt = cert.expiresAt;
              ok('Self-Signed HTTPS certificate created.');
            }
          }
        }
      }
    } else {
      hostMode = 'ip';
      const detectedIp = await acme.detectPublicIp();
      panelHost = await ask('Host / IP address', detectedIp || '127.0.0.1');
      const useSelf = await ask('Generate Self-Signed HTTPS certificate? (y/n)', 'y');
      if (useSelf.toLowerCase() === 'y') {
        const cert = acme.issueSelfSigned(panelHost, 365, certsDir);
        sslEnabled = true;
        sslMode = cert.mode;
        certPath = cert.certPath;
        keyPath = cert.keyPath;
        expiresAt = cert.expiresAt;
        ok('Self-Signed HTTPS certificate created.');
      }
    }
    console.log('');

    // Step 4: Optional Modules (Telegram Sales Bot toggle)
    console.log(`  ${paint(C.bYellow + C.bold, '[4/6]')} ${paint(C.bWhite + C.bold, 'Optional Modules (Telegram Sales Bot)')}`);
    console.log(`    ${paint(C.dim, 'If disabled, the Telegram Bot category is completely hidden in the panel UI.')}`);
    const curTgFeat = db.getSetting('tg_feature_enabled', '0') === '1' ? 'y' : 'n';
    const tgAns = (await ask('Enable Telegram Sales Bot module in this panel? (y/n)', curTgFeat)).toLowerCase();
    const tgFeatureEnabled = tgAns === 'y' || tgAns === 'yes';
    ok(`Telegram Sales Bot module: ${tgFeatureEnabled ? paint(C.bGreen + C.bold, 'ENABLED') : paint(C.bYellow + C.bold, 'DISABLED (Hidden)')}`);
    console.log('');

    // Step 5: Save to SQLite (including conflict-free internal ports!)
    console.log(`  ${paint(C.bYellow + C.bold, '[5/6]')} ${paint(C.bWhite + C.bold, 'Saving Configuration')}`);
    auth.setCredentials(username, password);
    db.setSetting('panel_port', String(port));
    db.setSetting('panel_path', secretPath);
    db.setSetting('host_mode', hostMode);
    db.setSetting('panel_host', panelHost);
    db.setSetting('ssl_enabled', sslEnabled ? '1' : '0');
    db.setSetting('ssl_mode', sslMode);
    db.setSetting('ssl_cert_path', certPath);
    db.setSetting('ssl_key_path', keyPath);
    db.setSetting('ssl_expires_at', String(expiresAt));
    db.setSetting('xray_api_port', String(alloc.xrayApiPort));
    db.setSetting('lantern_socks_port', String(alloc.lanternBasePort));
    db.setSetting('lantern_http_port', String(alloc.lanternHttpPort));
    db.setSetting('tg_feature_enabled', tgFeatureEnabled ? '1' : '0');
    if (!tgFeatureEnabled) db.setSetting('tg_enabled', '0');
    db.setSetting('setup_complete', '1');
    db.ensureDefaultInbound(inboundPort);
    const launchers = instances.writeInstanceLaunchers(instanceName);
    ok(`Settings & default inbound (port ${inboundPort}) saved to ${path.relative(ROOT_DIR, dataDir)}.`);
    console.log('');

    // Step 6: Windows Firewall
    if (process.platform === 'win32') {
      console.log(`  ${paint(C.bYellow + C.bold, '[6/6]')} ${paint(C.bWhite + C.bold, 'Windows Firewall Rules')}`);
      const fw = await ask(`Open TCP ports ${port}, ${inboundPort}, and 80 in Windows Firewall? (y/n)`, 'y');
      if (fw.toLowerCase() === 'y') {
        const r1 = await openWindowsFirewallPort(port, `LanternX-${instanceName}-Panel-${port}`);
        const r2 = await openWindowsFirewallPort(inboundPort, `LanternX-${instanceName}-Inbound-${inboundPort}`);
        const r3 = await openWindowsFirewallPort(80, 'LanternX-ACME-80');
        if (r1.ok && r2.ok && r3.ok) {
          ok(`Firewall rules added for TCP ports ${port}, ${inboundPort}, and 80.`);
        } else {
          warn('Could not modify Windows Firewall — run as Administrator to allow auto-rules.');
        }
      }
    }

    const url = buildPanelUrl(db);
    printSummaryBox({
      url,
      username,
      password,
      sslMode,
      host: panelHost,
      instanceName,
      inboundPort,
      launcherBat: launchers.startBat,
      tgFeatureEnabled,
    });
    return { url, username, password, instanceName, inboundPort, launcherBat: launchers.startBat, tgFeatureEnabled };
  } finally {
    if (ownsRl && rl) {
      try { rl.close(); } catch {}
    }
  }
}

async function runCliMenu(db, auth) {
  let rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const ask = async (q, def = '') => {
    const suffix = def ? ` ${paint(C.dim, `[${def}]`)}` : '';
    const ans = (await rl.question(`  ${paint(C.bCyan, '›')} ${q}${suffix}: `)).trim();
    return ans || def;
  };
  const pause = async () => {
    await rl.question(`\n  ${paint(C.dim, 'Press Enter to return to menu...')}`);
  };

  try {
    while (true) {
      console.clear();
      printBanner(`CLI Management Menu  ·  Instance: [${INSTANCE_NAME}]`);

      const host = db.getSetting('panel_host', '127.0.0.1');
      const port = db.getSetting('panel_port', '8000');
      const apiPort = db.getSetting('xray_api_port', '10085');
      const basePool = Number(db.getSetting('lantern_socks_port', '20840')) || 20840;
      const user = db.getSetting('admin_username', '(not set)');
      const sslMode = db.getSetting('ssl_mode', 'none');
      const certInfo = acme.readCertInfo(db.getSetting('ssl_cert_path', ''));
      const bins = checkBinaries();
      const totalInstances = instances.listAllInstances().length;
      const tgFeatOn = db.getSetting('tg_feature_enabled', '0') === '1';

      const w = 62;
      const line = (txt) => {
        const vis = stripAnsi(txt).length;
        return `  ${paint(C.dim, '│')} ${txt}${' '.repeat(Math.max(0, w - vis))} ${paint(C.dim, '│')}`;
      };

      console.log(paint(C.dim, '  ┌' + '─'.repeat(w + 2) + '┐'));
      console.log(line(
        `${paint(C.dim, 'Instance:')} ${paint(C.bGreen + C.bold, INSTANCE_NAME)}   ` +
        `${paint(C.dim, 'Host:')} ${paint(C.bWhite, host)}   ` +
        `${paint(C.dim, 'Port:')} ${paint(C.bCyan, port)}`
      ));
      console.log(line(
        `${paint(C.dim, 'Internal:')} API=${apiPort}   Pool=${basePool}..${basePool + 15}   ` +
        `${paint(C.dim, 'User:')} ${paint(C.bWhite, user)}`
      ));
      console.log(line(
        `${paint(C.dim, 'SSL     :')} ${sslMode === 'none' ? paint(C.bYellow, 'Disabled') : paint(C.bGreen, `${sslMode}${certInfo ? ` (${certInfo.daysLeft}d left)` : ''}`)}`
      ));
      console.log(line(
        `${paint(C.dim, 'Core    :')} Xray ${bins.xray ? paint(C.bGreen, 'READY') : paint(C.bRed, 'MISSING')}   ` +
        `ExitPool ${bins.lantern ? paint(C.bGreen, 'READY') : paint(C.bRed, 'MISSING')}   ` +
        `Panels: ${paint(C.bCyan, String(totalInstances))}`
      ));
      console.log(line(
        `${paint(C.dim, 'Modules :')} Telegram Bot ${tgFeatOn ? paint(C.bGreen + C.bold, 'ON (Visible)') : paint(C.bYellow + C.bold, 'OFF (Hidden)')}`
      ));
      console.log(paint(C.dim, '  └' + '─'.repeat(w + 2) + '┘'));
      console.log('');

      console.log(`    ${paint(C.bCyan + C.bold, '[1]')}  Show Panel URL & Status`);
      console.log(`    ${paint(C.bCyan + C.bold, '[2]')}  Change Admin Username & Password`);
      console.log(`    ${paint(C.bCyan + C.bold, '[3]')}  Change Panel Port & Secret URL Path`);
      console.log(`    ${paint(C.bGreen + C.bold, '[4]')}  Issue / Renew Let's Encrypt SSL ${paint(C.dim, '(IP shortlived or Domain)')}`);
      console.log(`    ${paint(C.bGreen + C.bold, '[5]')}  Generate Local Self-Signed SSL Certificate`);
      console.log(`    ${paint(C.bYellow + C.bold, '[6]')}  Open Windows Firewall Ports`);
      console.log(`    ${paint(C.bYellow + C.bold, '[7]')}  Re-run Full Setup Wizard`);
      console.log(`    ${paint(C.magenta + C.bold, '[8]')}  Create a NEW Panel Instance ${paint(C.dim, '(Run 2+ Panels on 1 VPS!)')}`);
      console.log(`    ${paint(C.magenta + C.bold, '[9]')}  List All Panel Instances & Launchers`);
      console.log(`    ${paint(C.bCyan + C.bold, '[10]')} Toggle Telegram Bot Category ${tgFeatOn ? paint(C.bGreen, '[Currently ON -> Turn OFF]') : paint(C.bYellow, '[Currently OFF -> Turn ON]')}`);
      console.log(`    ${paint(C.bGreen + C.bold, '[11]')} Safe Update Existing Panel ${paint(C.dim, '(Keep ALL Customer Subs & Users!)')}`);
      console.log(`    ${paint(C.bCyan + C.bold, '[12]')} Allow GitHub Pages / Custom Domain ${paint(C.dim, '(Remote Panel CORS)')}`);
      console.log(`    ${paint(C.bRed + C.bold, '[0]')}  Exit`);
      console.log('');

      const choice = await ask('Select an option', '0');
      console.log('');

      if (choice === '0') {
        info('Goodbye!');
        break;
      }

      if (choice === '1') {
        printSummaryBox({
          url: buildPanelUrl(db),
          username: user,
          password: '',
          sslMode,
          host,
          instanceName: INSTANCE_NAME,
          launcherBat: INSTANCE_NAME === 'default' ? 'start.bat' : `start-${INSTANCE_NAME}.bat`,
        });
        await pause();
      } else if (choice === '2') {
        const u = await ask('New Admin Username', db.getSetting('admin_username', 'admin'));
        const p = await ask('New Admin Password (min 6 chars)', randomPassword(12));
        try {
          auth.setCredentials(u, p);
          ok(`Credentials updated -> ${paint(C.bWhite + C.bold, u)} / ${paint(C.bYellow + C.bold, p)}`);
          info('All previous browser sessions were invalidated.');
        } catch (err) {
          errLog(err.message);
        }
        await pause();
      } else if (choice === '3') {
        const reservedOther = instances.collectReservedPorts(INSTANCE_NAME);
        const pNum = Number(await ask('New Panel Port (1024-65535)', port));
        const pth = (await ask('New Secret URL Path', generateSecretPath(22)))
          .replace(/^\/+|\/+$/g, '')
          .replace(/[^a-zA-Z0-9_-]/g, '');
        if (reservedOther.has(pNum)) {
          errLog(`Port ${pNum} is already reserved by another panel instance on this VPS.`);
        } else if (Number.isInteger(pNum) && pNum >= 1024 && pNum <= 65535 && pth.length >= 6) {
          db.setSetting('panel_port', String(pNum));
          db.setSetting('panel_path', pth);
          ok(`Updated Panel URL: ${paint(C.bCyan + C.bold, buildPanelUrl(db))}`);
          warn('Restart this instance to apply the new port.');
        } else {
          errLog('Invalid port or secret path (minimum 6 chars).');
        }
        await pause();
      } else if (choice === '4') {
        const m = (await ask('Certificate mode (ip / domain)', db.getSetting('host_mode', 'ip'))).toLowerCase();
        const isDom = m === 'domain';
        const h = await ask(isDom ? 'Domain Name' : 'Server Public IP', host);
        const httpPort = Number(await ask('ACME HTTP-01 listener port', '80')) || 80;
        info(`Contacting Let's Encrypt for ${h} (${isDom ? 'Domain 90-day' : 'IP shortlived 6-day'}) on port ${httpPort}...`);
        try {
          const cert = await acme.issueLetsEncrypt({
            identifier: h,
            mode: isDom ? 'domain' : 'ip',
            httpPort,
            onLog: (msg) => console.log(`    ${paint(C.cyan, '[ACME]')} ${msg}`),
          });
          db.setSetting('host_mode', isDom ? 'domain' : 'ip');
          db.setSetting('panel_host', h);
          db.setSetting('ssl_enabled', '1');
          db.setSetting('ssl_mode', cert.mode);
          db.setSetting('ssl_cert_path', cert.certPath);
          db.setSetting('ssl_key_path', cert.keyPath);
          db.setSetting('ssl_expires_at', String(cert.expiresAt));
          ok(`SSL certificate issued! Panel URL: ${paint(C.bCyan + C.bold, buildPanelUrl(db))}`);
          warn('If the panel is currently running on HTTP, restart it to switch to HTTPS.');
        } catch (err) {
          errLog(`SSL issuance failed: ${err.message}`);
        }
        await pause();
      } else if (choice === '5') {
        const h = await ask('Host / IP for Self-Signed certificate', host);
        try {
          const cert = acme.issueSelfSigned(h, 365);
          db.setSetting('panel_host', h);
          db.setSetting('ssl_enabled', '1');
          db.setSetting('ssl_mode', cert.mode);
          db.setSetting('ssl_cert_path', cert.certPath);
          db.setSetting('ssl_key_path', cert.keyPath);
          db.setSetting('ssl_expires_at', String(cert.expiresAt));
          ok(`Self-Signed certificate generated! URL: ${paint(C.bCyan + C.bold, buildPanelUrl(db))}`);
        } catch (err) {
          errLog(err.message);
        }
        await pause();
      } else if (choice === '6') {
        const inbounds = db.listInbounds();
        const ibPorts = inbounds.length ? inbounds.map((i) => i.port) : [443];
        const portsToOpen = Array.from(new Set([Number(port), 80, ...ibPorts]));
        let allOk = true;
        for (const p of portsToOpen) {
          const r = await openWindowsFirewallPort(p, `LanternX-${INSTANCE_NAME}-${p}`);
          if (!r.ok) allOk = false;
        }
        if (allOk) {
          ok(`Opened TCP ports ${portsToOpen.join(', ')} in Windows Firewall.`);
        } else {
          errLog('Permission denied. Right-click menu.bat and select "Run as Administrator".');
        }
        await pause();
      } else if (choice === '7') {
        rl.close();
        rl = null;
        await runSetupWizard(db, auth, { allowCreateNew: false });
        return;
      } else if (choice === '8') {
        await createNewInstanceFlow(rl);
        await pause();
      } else if (choice === '9') {
        printInstancesTable();
        await pause();
      } else if (choice === '10') {
        const nextOn = !tgFeatOn;
        db.setSetting('tg_feature_enabled', nextOn ? '1' : '0');
        if (!nextOn) db.setSetting('tg_enabled', '0');
        ok(`Telegram Bot category is now ${nextOn ? paint(C.bGreen + C.bold, 'ENABLED (Visible in Panel)') : paint(C.bYellow + C.bold, 'DISABLED (Hidden in Panel)')}`);
        info('Refresh the panel browser tab (or restart start.bat) to apply immediately.');
        await pause();
      } else if (choice === '11') {
        const { runInteractiveUpdater } = require('./updater');
        await runInteractiveUpdater(rl);
        await pause();
      } else if (choice === '12') {
        const curOrigins = db.getSetting('allowed_origins', '');
        info(`Current allowed remote web domains (CORS): ${curOrigins || '(none)'}`);
        const raw = await ask('Enter GitHub Pages / Custom Domain origin(s), comma-separated (e.g. https://panel.mydomain.com)', curOrigins);
        const clean = raw
          .split(/[,\s]+/)
          .map((s) => s.trim().replace(/\/+$/, ''))
          .filter((s) => /^https?:\/\/[a-z0-9.-]+(?::\d+)?$/i.test(s));
        db.setSetting('allowed_origins', Array.from(new Set(clean)).join(','));
        ok(`Saved allowed CORS origins: ${db.getSetting('allowed_origins') || '(cleared)'}`);
        info('Applied immediately — no panel restart needed!');
        await pause();
      } else {
        warn('Unknown option.');
        await pause();
      }
    }
  } finally {
    if (rl) {
      try { rl.close(); } catch { /* already closed */ }
    }
  }
}

module.exports = {
  runSetupWizard,
  runCliMenu,
  createNewInstanceFlow,
  buildPanelUrl,
  printSummaryBox,
  printBanner,
  openWindowsFirewallPort,
  C,
  paint,
};
