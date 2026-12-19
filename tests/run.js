'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const https = require('node:https');
const crypto = require('node:crypto');
const net = require('node:net');
const { execFileSync } = require('node:child_process');

const { PanelDB, generateRealityKeys } = require('../src/db');
const { AuthManager, hashPassword, verifyPassword } = require('../src/auth');
const acme = require('../src/acme-ssl');
const instances = require('../src/instances');
const { LanternEngine } = require('../src/lantern-engine');
const { CrimsonEngine } = require('../src/crimson-engine');
const { XrayEngine } = require('../src/xray-engine');
const { TelegramBotManager } = require('../src/telegram-bot');
const { buildClientLink, buildSubscriptionPayload, baseEmailOf } = require('../src/link-builder');
const { PanelServer } = require('../src/server');
const { safeUpdatePanel, updateFromGitHub, parseGitHubRepo } = require('../src/updater');
const { buildGitHubPagesBundle, sanitizeCustomDomain } = require('../src/publish-github');

let passed = 0;
async function test(name, fn) {
  try {
    await fn();
    passed++;
    console.log(`  ✓ ${name}`);
  } catch (err) {
    console.error(`  ✖ ${name}`);
    console.error(err);
    process.exitCode = 1;
  }
}

function httpsRequest(port, reqPath, { method = 'GET', headers = {}, body = null } = {}) {
  return new Promise((resolve, reject) => {
    const req = https.request({
      hostname: '127.0.0.1',
      port,
      path: reqPath,
      method,
      headers,
      rejectUnauthorized: false,
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null;
        try { json = JSON.parse(text); } catch { /* not json */ }
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    if (body !== null) req.write(typeof body === 'string' ? body : JSON.stringify(body));
    req.end();
  });
}

async function main() {
  console.log('\nRunning LanternX Panel verification suite...\n');

  await test('Syntax check on all project JS files', () => {
    const root = path.resolve(__dirname, '..');
    const files = [
      'index.js',
      'src/instances.js',
      'src/db.js',
      'src/auth.js',
      'src/acme-ssl.js',
      'src/setup-wizard.js',
      'src/lantern-engine.js',
      'src/crimson-engine.js',
      'src/xray-engine.js',
      'src/telegram-bot.js',
      'src/link-builder.js',
      'src/server.js',
      'src/updater.js',
      'src/publish-github.js',
      'public/js/login.js',
      'public/js/app.js',
      'public/js/sub.js',
    ];
    for (const f of files) {
      execFileSync(process.execPath, ['--check', path.join(root, f)], { stdio: 'pipe' });
    }
  });

  await test('Password hashing (scrypt) and brute-force rate limiting', () => {
    const h = hashPassword('MyStr0ng!Pass');
    assert.ok(h.startsWith('scrypt$'));
    assert.equal(verifyPassword('MyStr0ng!Pass', h), true);
    assert.equal(verifyPassword('WrongPass', h), false);

    const db = new PanelDB(':memory:');
    const auth = new AuthManager(db);
    auth.setCredentials('admin', 'TopSecret123');

    for (let i = 0; i < 8; i++) {
      const r = auth.authenticate('admin', 'badpass', '10.0.0.9');
      assert.equal(r.ok, false);
      assert.equal(r.status, 401);
    }
    const locked = auth.authenticate('admin', 'TopSecret123', '10.0.0.9');
    assert.equal(locked.ok, false);
    assert.equal(locked.status, 429);

    const goodOtherIp = auth.authenticate('admin', 'TopSecret123', '10.0.0.10');
    assert.equal(goodOtherIp.ok, true);
    assert.ok(goodOtherIp.token && goodOtherIp.csrfToken);
    db.close();
  });

  await test('SQLite Inbounds, Clients, Traffic Quotas and Expiry Enforcement', () => {
    const db = new PanelDB(':memory:');
    const ib = db.createInbound({
      remark: 'VLESS-Reality',
      protocol: 'vless',
      port: 443,
      network: 'tcp',
      security: 'reality',
    });
    assert.equal(ib.protocol, 'vless');
    assert.equal(ib.stream.realityPublicKey.length, 43);

    const c1 = db.createClient({
      inbound_id: ib.id,
      name: 'Ali',
      total_bytes: 1000,
      expiry_time: Date.now() + 86400000,
    });
    const c2 = db.createClient({
      inbound_id: ib.id,
      name: 'ExpiredUser',
      total_bytes: 0,
      expiry_time: Date.now() - 5000,
    });

    db.addClientTraffic(c1.email, 400, 700); // 1100 >= 1000 -> depleted
    const disabled = db.enforceQuotasAndExpiry();
    assert.equal(disabled, 2);
    assert.equal(db.getClient(c1.id).enabled, false);
    assert.equal(db.getClient(c1.id).status, 'depleted');
    assert.equal(db.getClient(c2.id).enabled, false);
    assert.equal(db.getClient(c2.id).status, 'expired');
    db.close();
  });

  await test('Pure Node.js ASN.1 CSR (IPv4 & Domain) and X.509 Self-Signed Certs', () => {
    const kp = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const ipCsr = acme.buildCsrDer(kp, '5.57.32.100', true);
    const dnsCsr = acme.buildCsrDer(kp, 'panel.example.com', false);
    assert.ok(Buffer.isBuffer(ipCsr) && ipCsr.length > 100 && ipCsr[0] === 0x30);
    assert.ok(Buffer.isBuffer(dnsCsr) && dnsCsr.length > 100 && dnsCsr[0] === 0x30);
    // Verify IPv4 raw bytes [5, 57, 32, 100] appear inside IP SAN extension (0x87 0x04 ...)
    assert.ok(ipCsr.includes(Buffer.from([0x87, 0x04, 5, 57, 32, 100])));
    assert.ok(dnsCsr.includes(Buffer.from('panel.example.com', 'ascii')));

    const ipCert = acme.generateSelfSignedCert('5.57.32.100', 30);
    const parsedIp = new crypto.X509Certificate(ipCert.certPem);
    assert.ok(parsedIp.subjectAltName.includes('IP Address:5.57.32.100'));

    const domCert = acme.generateSelfSignedCert('panel.example.com', 30);
    const parsedDom = new crypto.X509Certificate(domCert.certPem);
    assert.ok(parsedDom.subjectAltName.includes('DNS:panel.example.com'));
  });

  await test('Xray Config Generator (Lantern SOCKS5 Outbound + Sniffing + Multi-Protocol Links)', () => {
    const db = new PanelDB(':memory:');
    db.setSetting('panel_host', '5.57.32.100');
    db.setSetting('outbound_mode', 'pool');
    db.setSetting('pool_size', '4');
    db.setSetting('lantern_socks_port', '20840');

    const ibVless = db.createInbound({ remark: 'V1', protocol: 'vless', port: 443, network: 'tcp', security: 'reality' });
    const ibTrojan = db.createInbound({ remark: 'T1', protocol: 'trojan', port: 8443, network: 'ws', security: 'none', stream: { wsPath: '/tr' } });
    const ibVmess = db.createInbound({ remark: 'M1', protocol: 'vmess', port: 9443, network: 'tcp', security: 'none' });
    const ibSs = db.createInbound({ remark: 'S1', protocol: 'shadowsocks', port: 10443, network: 'tcp', security: 'none' });

    const cVless = db.createClient({ inbound_id: ibVless.id, name: 'UserV' });
    const cTrojan = db.createClient({ inbound_id: ibTrojan.id, name: 'UserT' });
    const cVmess = db.createClient({ inbound_id: ibVmess.id, name: 'UserM' });
    const cSs = db.createClient({ inbound_id: ibSs.id, name: 'UserS' });

    const xray = new XrayEngine(db);
    const cfg = xray.buildConfig();

    const exitOuts = cfg.outbounds.filter((o) => o.tag.startsWith('exit-'));
    assert.equal(exitOuts.length, 4);
    assert.equal(exitOuts[0].protocol, 'socks');
    assert.equal(exitOuts[0].settings.servers[0].port, 20840);
    assert.equal(exitOuts[3].settings.servers[0].port, 20846);
    assert.equal(cfg.routing.balancers[0].strategy.type, 'leastLoad');
    assert.ok(cfg.observatory && cfg.observatory.subjectSelector[0] === 'exit-');

    const vlessIn = cfg.inbounds.find((i) => i.tag === ibVless.tag);
    assert.equal(vlessIn.sniffing.enabled, true);
    assert.equal(vlessIn.sniffing.routeOnly, false);
    assert.equal(vlessIn.settings.clients[0].id, cVless.uuid);
    assert.equal(vlessIn.settings.clients[0].flow, 'xtls-rprx-vision');

    const vlessUri = buildClientLink(cVless, ibVless, '5.57.32.100');
    const trojanUri = buildClientLink(cTrojan, ibTrojan, '5.57.32.100');
    const vmessUri = buildClientLink(cVmess, ibVmess, '5.57.32.100');
    const ssUri = buildClientLink(cSs, ibSs, '5.57.32.100');

    assert.ok(vlessUri.startsWith(`vless://${cVless.uuid}@5.57.32.100:443?`) && vlessUri.includes('security=reality'));
    assert.ok(trojanUri.startsWith(`trojan://${encodeURIComponent(cTrojan.password)}@5.57.32.100:8443?`));
    assert.ok(vmessUri.startsWith('vmess://'));
    assert.ok(ssUri.startsWith('ss://'));

    const sub = buildSubscriptionPayload([{ client: cVless, inbound: ibVless }], '5.57.32.100');
    assert.equal(Buffer.from(sub.bodyBase64, 'base64').toString('utf8'), vlessUri);
    db.close();
  });

  await test('End-to-End HTTPS Panel Server: Secret Path 404, Auth, CSRF, Clients & Subscription', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lxpanel-test-'));
    const certPath = path.join(tmpDir, 'fullchain.pem');
    const keyPath = path.join(tmpDir, 'privkey.pem');
    const cert = acme.generateSelfSignedCert('127.0.0.1', 10);
    fs.writeFileSync(certPath, cert.certPem, 'utf8');
    fs.writeFileSync(keyPath, cert.keyPem, 'utf8');

    const db = new PanelDB(':memory:');
    const auth = new AuthManager(db);
    auth.setCredentials('testadmin', 'SuperPass99');
    const secret = 'DSAJHFHUDJKISHFDSNKJJND';
    db.setSetting('panel_path', secret);
    db.setSetting('panel_host', '127.0.0.1');
    db.setSetting('ssl_enabled', '1');
    db.setSetting('ssl_mode', 'self-signed');
    db.setSetting('ssl_cert_path', certPath);
    db.setSetting('ssl_key_path', keyPath);
    db.ensureDefaultInbound();

    const lantern = new LanternEngine(db);
    const xray = new XrayEngine(db);
    const server = new PanelServer({ db, auth, lantern, xray });
    const { port, https: isHttps } = await server.start({ host: '127.0.0.1', port: 0 });
    assert.equal(isHttps, true);

    try {
      // 1. Anything outside secret path MUST return 404
      assert.equal((await httpsRequest(port, '/')).status, 404);
      assert.equal((await httpsRequest(port, '/login')).status, 404);
      assert.equal((await httpsRequest(port, '/api/overview')).status, 404);

      // 2. Secret path root serves login page before auth
      const loginPage = await httpsRequest(port, `/${secret}/`);
      assert.equal(loginPage.status, 200);
      assert.ok(loginPage.text.includes('ورود به پنل'));

      // 3. Unauthenticated API returns 401
      const unauth = await httpsRequest(port, `/${secret}/api/overview`);
      assert.equal(unauth.status, 401);

      // 4. Login returns HttpOnly cookie + CSRF token
      const loginRes = await httpsRequest(port, `/${secret}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: { username: 'testadmin', password: 'SuperPass99' },
      });
      assert.equal(loginRes.status, 200);
      assert.equal(loginRes.json.ok, true);
      const setCookie = loginRes.headers['set-cookie'][0];
      assert.ok(setCookie.includes('HttpOnly') && setCookie.includes('Secure'));
      const cookieVal = setCookie.split(';')[0];
      const csrf = loginRes.json.csrfToken;

      // 5. Authenticated GET works
      const ov = await httpsRequest(port, `/${secret}/api/overview`, {
        headers: { Cookie: cookieVal },
      });
      assert.equal(ov.status, 200);
      assert.equal(ov.json.sslEnabled, true);

      // 6. Mutating POST without CSRF MUST be rejected (403)
      const ibs = await httpsRequest(port, `/${secret}/api/inbounds`, { headers: { Cookie: cookieVal } });
      const inboundId = ibs.json.inbounds[0].id;
      const noCsrf = await httpsRequest(port, `/${secret}/api/clients`, {
        method: 'POST',
        headers: { Cookie: cookieVal, 'Content-Type': 'application/json' },
        body: { name: 'Bad', inbound_id: inboundId },
      });
      assert.equal(noCsrf.status, 403);

      // 7. Create client WITH CSRF -> returns valid config link + sub URL
      const created = await httpsRequest(port, `/${secret}/api/clients`, {
        method: 'POST',
        headers: { Cookie: cookieVal, 'X-CSRF-Token': csrf, 'Content-Type': 'application/json' },
        body: {
          name: 'Customer1',
          inbound_id: inboundId,
          total_bytes: 20 * 1024 ** 3,
          expiry_time: Date.now() + 30 * 86400000,
        },
      });
      assert.equal(created.status, 201);
      assert.ok(created.json.client.link.startsWith('vless://'));

      // 8. Fetch public Subscription URL as V2Ray app -> Base64 with 4 per-location configs & Subscription-Userinfo
      const subRes = await httpsRequest(port, `/sub/${created.json.client.sub_id}`, {
        headers: { 'User-Agent': 'v2rayNG/1.9.0' },
      });
      assert.equal(subRes.status, 200);
      assert.ok(subRes.headers['subscription-userinfo'].includes(`total=${20 * 1024 ** 3}`));
      assert.ok(subRes.headers['profile-web-page-url'].includes(`/sub/${created.json.client.sub_id}`));
      const decodedLines = Buffer.from(subRes.text, 'base64').toString('utf8').split('\n').filter(Boolean);
      assert.equal(decodedLines.length, 4, `Expected 4 per-location configs in subscription, got ${decodedLines.length}`);
      assert.equal(new Set(decodedLines).size, 4, 'Each location config must have a distinct derived credential');

      // 9. Fetch public Subscription URL as browser -> rich Customer Portal HTML + JSON info
      const subHtml = await httpsRequest(port, `/sub/${created.json.client.sub_id}`, {
        headers: { Accept: 'text/html,application/xhtml+xml' },
      });
      assert.equal(subHtml.status, 200);
      assert.ok(subHtml.text.includes('وضعیت اشتراک'));
      assert.ok(!subHtml.text.includes(secret), 'Customer sub page must NEVER leak admin secret path');

      const subInfo = await httpsRequest(port, `/sub/${created.json.client.sub_id}/info`);
      assert.equal(subInfo.status, 200);
      assert.equal(subInfo.json.customerName, 'Customer1');
      assert.equal(subInfo.json.totalBytes, 20 * 1024 ** 3);
      assert.equal(subInfo.json.configs.length, 4);

      // 10. Password change endpoint rejects wrong current password and accepts right one
      const badPw = await httpsRequest(port, `/${secret}/api/auth/change-password`, {
        method: 'POST',
        headers: { Cookie: cookieVal, 'X-CSRF-Token': csrf, 'Content-Type': 'application/json' },
        body: { currentPassword: 'WrongPassword', newPassword: 'NewPass1234' },
      });
      assert.equal(badPw.status, 400);
      const okPw = await httpsRequest(port, `/${secret}/api/auth/change-password`, {
        method: 'POST',
        headers: { Cookie: cookieVal, 'X-CSRF-Token': csrf, 'Content-Type': 'application/json' },
        body: { currentPassword: 'SuperPass99', newPassword: 'NewPass1234' },
      });
      assert.equal(okPw.status, 200);
    } finally {
      await server.stop();
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await test('Bundled bin/xray.exe validates generated xray-config.json & bin/lantern.exe exists', () => {
    const db = new PanelDB(':memory:');
    db.setSetting('panel_host', '127.0.0.1');
    db.setSetting('outbound_mode', 'lantern');
    const ibVless = db.createInbound({ remark: 'VLESS-Reality', protocol: 'vless', port: 14443, network: 'tcp', security: 'reality' });
    const ibTrojan = db.createInbound({ remark: 'Trojan-WS', protocol: 'trojan', port: 14444, network: 'ws', security: 'none' });
    const ibSs = db.createInbound({ remark: 'SS-2022', protocol: 'shadowsocks', port: 14445, network: 'tcp', security: 'none' });
    db.createClient({ inbound_id: ibVless.id, name: 'U1' });
    db.createClient({ inbound_id: ibTrojan.id, name: 'U2' });
    db.createClient({ inbound_id: ibSs.id, name: 'U3' });

    const lantern = new LanternEngine(db);
    const xray = new XrayEngine(db);
    assert.equal(lantern.isInstalled(), true, 'bin/lantern.exe must be bundled');
    assert.equal(xray.isInstalled(), true, 'bin/xray.exe must be bundled');

    const tmpCfg = path.join(os.tmpdir(), `lx-xray-test-${Date.now()}.json`);
    fs.writeFileSync(tmpCfg, JSON.stringify(xray.buildConfig(), null, 2), 'utf8');
    try {
      const out = execFileSync(xray.binPath(), ['run', '-test', '-c', tmpCfg], {
        encoding: 'utf8',
        env: { ...process.env, XRAY_LOCATION_ASSET: path.dirname(xray.binPath()) },
      });
      assert.ok(out.includes('Configuration OK'), `Expected Xray Configuration OK, got: ${out}`);
    } finally {
      fs.rmSync(tmpCfg, { force: true });
      db.close();
    }
  });

  await test('Live HTTP -> HTTPS auto-switch via /api/ssl/issue', async () => {
    const http = require('node:http');
    const db = new PanelDB(':memory:');
    const auth = new AuthManager(db);
    auth.setCredentials('admin', 'SwitchPass99');
    const secret = 'SWITCHSECRET123456';
    db.setSetting('panel_path', secret);
    db.setSetting('panel_host', '127.0.0.1');
    db.setSetting('ssl_enabled', '0');
    db.ensureDefaultInbound();

    const lantern = new LanternEngine(db);
    const xray = new XrayEngine(db);
    const server = new PanelServer({ db, auth, lantern, xray });
    const { port, https: startedHttps } = await server.start({ host: '127.0.0.1', port: 0 });
    db.setSetting('panel_port', String(port));
    assert.equal(startedHttps, false);

    const httpReq = (p, opts = {}) => new Promise((resolve, reject) => {
      const req = http.request({ hostname: '127.0.0.1', port, path: p, method: opts.method || 'GET', headers: opts.headers || {} }, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => resolve({ status: res.statusCode, headers: res.headers, json: JSON.parse(Buffer.concat(chunks).toString('utf8')) }));
      });
      req.on('error', reject);
      if (opts.body) req.write(JSON.stringify(opts.body));
      req.end();
    });

    try {
      const login = await httpReq(`/${secret}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: { username: 'admin', password: 'SwitchPass99' },
      });
      assert.equal(login.status, 200);
      const cookie = login.headers['set-cookie'][0].split(';')[0];
      const csrf = login.json.csrfToken;

      const sslRes = await httpReq(`/${secret}/api/ssl/issue`, {
        method: 'POST',
        headers: { Cookie: cookie, 'X-CSRF-Token': csrf, 'Content-Type': 'application/json' },
        body: { mode: 'self-signed', identifier: '127.0.0.1' },
      });
      assert.equal(sslRes.status, 200);
      assert.ok(sslRes.json.panelUrl.startsWith('https://'));

      // Wait for automatic HTTP -> HTTPS re-bind (350ms)
      await new Promise((r) => setTimeout(r, 700));
      assert.equal(server.isHttps, true);

      const overHttps = await httpsRequest(port, `/${secret}/api/overview`, { headers: { Cookie: cookie } });
      assert.equal(overHttps.status, 200);
      assert.equal(overHttps.json.sslEnabled, true);
    } finally {
      await server.stop();
      db.close();
    }
  });

  await test('Real end-to-end VLESS + WebSocket + TLS tunnel through two live bin/xray.exe instances (no h2 bogus greeting)', async () => {
    const net = require('node:net');
    const http = require('node:http');
    const { spawn } = require('node:child_process');

    // Helper to grab free ports
    const getFreePort = () => new Promise((res, rej) => {
      const s = net.createServer();
      s.listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => res(p)); });
      s.on('error', rej);
    });

    const targetPort = await getFreePort();
    const mockSocksPort = await getFreePort();
    const xrayInPort = await getFreePort();
    const xrayApiPort = await getFreePort();
    const clientHttpPort = await getFreePort();

    // 1. Local target HTTP server (simulates generate_204)
    const targetSrv = http.createServer((req, res) => { res.writeHead(204); res.end(); });
    await new Promise((r) => targetSrv.listen(targetPort, '127.0.0.1', r));

    // 2. Minimal SOCKS5 server (simulates Lantern outbound — accepts domain & forwards to local targetSrv)
    const socksSrv = net.createServer((sock) => {
      let stage = 0;
      sock.on('error', () => {});
      sock.on('data', (chunk) => {
        if (stage === 0) {
          stage = 1;
          sock.write(Buffer.from([0x05, 0x00]));
          return;
        }
        if (stage === 1) {
          stage = 2;
          const up = net.connect(targetPort, '127.0.0.1', () => {
            sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
            sock.pipe(up);
            up.pipe(sock);
          });
          up.on('error', () => sock.destroy());
        }
      });
    });
    await new Promise((r) => socksSrv.listen(mockSocksPort, '127.0.0.1', r));

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'lx-ws-e2e-'));
    const certPath = path.join(tmpDir, 'fullchain.pem');
    const keyPath = path.join(tmpDir, 'privkey.pem');
    const cert = acme.generateSelfSignedCert('127.0.0.1', 10);
    fs.writeFileSync(certPath, cert.certPem, 'utf8');
    fs.writeFileSync(keyPath, cert.keyPem, 'utf8');

    const db = new PanelDB(':memory:');
    db.setSetting('panel_host', '127.0.0.1');
    db.setSetting('ssl_enabled', '1');
    db.setSetting('ssl_mode', 'self-signed');
    db.setSetting('ssl_cert_path', certPath);
    db.setSetting('ssl_key_path', keyPath);
    db.setSetting('outbound_mode', 'pool');
    db.setSetting('pool_size', '1');
    db.setSetting('ir_bypass', '0');
    db.setSetting('lantern_socks_port', String(mockSocksPort));
    db.setSetting('xray_api_port', String(xrayApiPort));

    // Deliberately pass legacy broken alpn ['h2','http/1.1'] to prove xray-engine + link-builder auto-fix it!
    const ib = db.createInbound({
      remark: 'WS-TLS-Test',
      protocol: 'vless',
      port: xrayInPort,
      network: 'ws',
      security: 'tls',
      stream: { wsPath: '/ws-e2e', alpn: ['h2', 'http/1.1'], fingerprint: 'chrome' },
    });
    const client = db.createClient({ inbound_id: ib.id, name: 'Tester' });

    const xray = new XrayEngine(db);
    const serverCfg = xray.buildConfig();
    assert.deepEqual(serverCfg.inbounds[1].streamSettings.tlsSettings.alpn, ['http/1.1']);

    const certSha256 = acme.readCertInfo(certPath).fingerprint256;
    const link = buildClientLink(client, ib, '127.0.0.1', { allowInsecure: true, certSha256 });
    assert.ok(link.includes('alpn=http%2F1.1') && !link.includes('h2'), `Unexpected link ALPN: ${link}`);
    assert.ok(link.includes(`pcs=${certSha256}`));

    const srvCfgPath = path.join(tmpDir, 'srv.json');
    const cliCfgPath = path.join(tmpDir, 'cli.json');
    fs.writeFileSync(srvCfgPath, JSON.stringify(serverCfg, null, 2), 'utf8');

    // Xray 26.10.10 client matching the exact generated link parameters
    const clientCfg = {
      log: { loglevel: 'warning' },
      inbounds: [{ listen: '127.0.0.1', port: clientHttpPort, protocol: 'http', settings: {} }],
      outbounds: [{
        protocol: 'vless',
        settings: {
          vnext: [{
            address: '127.0.0.1',
            port: xrayInPort,
            users: [{ id: client.uuid, encryption: 'none' }],
          }],
        },
        streamSettings: {
          network: 'ws',
          security: 'tls',
          wsSettings: { path: '/ws-e2e' },
          tlsSettings: { pinnedPeerCertSha256: certSha256, alpn: ['http/1.1'] },
        },
      }],
    };
    fs.writeFileSync(cliCfgPath, JSON.stringify(clientCfg, null, 2), 'utf8');

    const env = { ...process.env, XRAY_LOCATION_ASSET: path.dirname(xray.binPath()) };
    const srvProc = spawn(xray.binPath(), ['run', '-c', srvCfgPath], { windowsHide: true, env });
    const cliProc = spawn(xray.binPath(), ['run', '-c', cliCfgPath], { windowsHide: true, env });
    let srvLogs = '';
    let cliLogs = '';
    srvProc.stdout.on('data', (d) => { srvLogs += d.toString(); });
    srvProc.stderr.on('data', (d) => { srvLogs += d.toString(); });
    cliProc.stdout.on('data', (d) => { cliLogs += d.toString(); });
    cliProc.stderr.on('data', (d) => { cliLogs += d.toString(); });
    srvProc.on('error', () => {});
    cliProc.on('error', () => {});

    const waitPort = async (p, ms = 4000) => {
      const end = Date.now() + ms;
      while (Date.now() < end) {
        const ok = await new Promise((r) => {
          const s = net.connect(p, '127.0.0.1', () => { s.destroy(); r(true); });
          s.on('error', () => r(false));
        });
        if (ok) return true;
        await new Promise((r) => setTimeout(r, 150));
      }
      return false;
    };

    try {
      const srvReady = await waitPort(xrayInPort, 5000);
      const cliReady = await waitPort(clientHttpPort, 5000);
      assert.equal(srvReady, true, `Xray server did not listen. Logs:\n${srvLogs}`);
      assert.equal(cliReady, true, `Xray client did not listen. Logs:\n${cliLogs}`);

      // Send a real HTTP request through Xray Client -> VLESS+WS+TLS -> Xray Server -> Mock Lantern SOCKS5 -> 204!
      const status = await new Promise((resolve, reject) => {
        const req = http.request({
          hostname: '127.0.0.1',
          port: clientHttpPort,
          method: 'GET',
          path: 'http://www.gstatic.com/generate_204',
          headers: { Host: 'www.gstatic.com' },
        }, (res) => { res.resume(); resolve(res.statusCode); });
        req.setTimeout(5000, () => reject(new Error(`Tunnel request timed out.\nSRV:\n${srvLogs}\nCLI:\n${cliLogs}`)));
        req.on('error', reject);
        req.end();
      });

      assert.equal(status, 204, `Expected 204 through VLESS-WS-TLS tunnel, got ${status}.\nSRV:\n${srvLogs}\nCLI:\n${cliLogs}`);
      assert.ok(!srvLogs.includes('bogus greeting'), `Saw HTTP/2 bogus greeting in server logs:\n${srvLogs}`);
    } finally {
      try { srvProc.kill(); } catch {}
      try { cliProc.kill(); } catch {}
      await new Promise((r) => targetSrv.close(r));
      await new Promise((r) => socksSrv.close(r));
      db.close();
      await new Promise((r) => setTimeout(r, 300));
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await test('White-label audit + MrYousefian credit + logs tab removed', () => {
    const uiFiles = [
      'public/index.html',
      'public/login.html',
      'public/sub.html',
      'public/js/app.js',
      'public/js/sub.js',
      'public/js/login.js',
    ];
    for (const rel of uiFiles) {
      const content = fs.readFileSync(path.resolve(__dirname, '..', rel), 'utf8');
      assert.ok(!/lantern|لنترن/i.test(content), `Found unwanted reference in ${rel}`);
    }
    const indexHtml = fs.readFileSync(path.resolve(__dirname, '..', 'public/index.html'), 'utf8');
    const loginHtml = fs.readFileSync(path.resolve(__dirname, '..', 'public/login.html'), 'utf8');
    const subHtml = fs.readFileSync(path.resolve(__dirname, '..', 'public/sub.html'), 'utf8');
    assert.ok(indexHtml.includes('MrYousefian') && loginHtml.includes('MrYousefian') && subHtml.includes('MrYousefian'));
    assert.ok(!indexHtml.includes('view-engines'), 'Accelerator/logs tab must be removed');
    assert.ok(!indexHtml.includes('ssl-form'), 'Web SSL settings form must be removed');
    assert.ok(indexHtml.includes('password-form'), 'Password change form must be present');
  });

  await test('Real Concurrent IP Limiter (limit_ip = 1 blocks User #2 even across different location configs)', async () => {
    const db = new PanelDB(':memory:');
    const ib = db.createInbound({ remark: 'V1', protocol: 'vless', port: 443, network: 'tcp', security: 'reality' });
    const c = db.createClient({ inbound_id: ib.id, name: 'SingleDevice', limit_ip: 1 });
    const xray = new XrayEngine(db);

    const t0 = Date.now();
    // User #1 connects via Location #1 (@node-1) -> allowed
    const r1 = xray.recordUserIp(`${c.email}@node-1`, '5.10.20.1', t0);
    assert.equal(r1.allowed, true);
    // User #1 switches to Location #2 (@node-2) from same IP -> still allowed!
    const r1b = xray.recordUserIp(`${c.email}@node-2`, '5.10.20.1', t0 + 1000);
    assert.equal(r1b.allowed, true);
    // User #2 connects from a 2nd IP via Location #3 (@node-3) -> BLOCKED!
    const r2 = xray.recordUserIp(`${c.email}@node-3`, '91.98.40.2', t0 + 2000);
    assert.equal(r2.allowed, false);
    assert.deepEqual(r2.blockedIps, ['91.98.40.2']);

    const snap = xray.getOnlineSnapshot(t0 + 2500);
    assert.deepEqual(snap.byEmail[c.email].onlineIps, ['5.10.20.1']);
    assert.equal(snap.blockedList.length, 1);
    assert.equal(snap.blockedList[0].ip, '91.98.40.2');

    // Admin unblocks IP -> clears blocklist
    await xray.unblockIp('91.98.40.2');
    assert.equal(xray.getOnlineSnapshot(t0 + 3000).blockedList.length, 0);
    db.close();
  });

  await test('Bulk Client Creation, Quick +30d Renew, and JSON Backup/Restore', () => {
    const db = new PanelDB(':memory:');
    const ib = db.createInbound({ remark: 'Main', protocol: 'vless', port: 443, network: 'tcp', security: 'reality' });
    const created = db.createBulkClients({
      inbound_id: ib.id,
      prefix: 'VIP',
      count: 4,
      total_bytes: 10 * 1024 ** 3,
      expiry_time: Date.now() - 1000, // already expired
      limit_ip: 2,
    });
    assert.equal(created.length, 4);
    assert.equal(created[0].name, 'VIP-01');
    assert.equal(created[3].limit_ip, 2);

    // Renew expired client + reset traffic
    db.addClientTraffic(created[0].email, 5000, 5000);
    const renewed = db.renewClient(created[0].id, { days: 30, resetTraffic: true });
    assert.equal(renewed.enabled, true);
    assert.equal(renewed.used_bytes, 0);
    assert.ok(renewed.expiry_time > Date.now() + 29 * 86400000);

    // Export backup and restore into a brand new fresh DB
    const backup = db.exportBackup();
    const db2 = new PanelDB(':memory:');
    const restored = db2.importBackup(backup);
    assert.equal(restored.importedInbounds, 1);
    assert.equal(restored.importedClients, 4);
    assert.equal(db2.listClients().length, 4);

    db.close();
    db2.close();
  });

  await test('Multi-Instance Port Allocation, Auto-Healing & Dual Concurrent Panels on 1 VPS', async () => {
    // Bind dummy listeners to simulate Panel #1 occupying default internal ports
    const listenOn = (port, host = '127.0.0.1') => new Promise((resolve, reject) => {
      const s = net.createServer();
      s.once('error', reject);
      s.listen(port, host, () => resolve(s));
    });

    const dummyApi = await listenOn(19085, '127.0.0.1');
    const dummyPool = await listenOn(29840, '127.0.0.1');
    const dummyInbound = await listenOn(19443, '0.0.0.0');
    try {
      // Bulletproof port check must detect live listeners on Windows
      assert.equal(await instances.isTcpPortFree(19443, '0.0.0.0'), false, 'Live listener on 0.0.0.0:19443 must be detected as busy');

      // Test allocateInstancePorts avoids occupied preferred ports
      const alloc = await instances.allocateInstancePorts({
        excludeInstance: 'panel2',
        preferredPanelPort: 18900,
        preferredInboundPort: 19443,
        preferredApiPort: 19085,
        preferredLanternBase: 29840,
      });
      assert.notEqual(alloc.inboundPort, 19443, 'Inbound port must skip occupied port');
      assert.notEqual(alloc.xrayApiPort, 19085, 'API port must skip occupied port');
      assert.notEqual(alloc.lanternBasePort, 29840, 'Exit pool base must skip occupied port block');

      // Test runtime auto-healing via ensureFreeInternalPorts (API + Pool + Inbound port!)
      const dbHeal = new PanelDB(':memory:');
      dbHeal.setSetting('xray_api_port', '19085');
      dbHeal.setSetting('lantern_socks_port', '29840');
      dbHeal.createInbound({ remark: 'BusyIB', protocol: 'vless', port: 19443, network: 'tcp', security: 'reality' });
      const fixes = await instances.ensureFreeInternalPorts(dbHeal, 'panel2');
      assert.equal(fixes.length, 3, 'API, Exit Pool, AND busy Inbound port should all auto-heal');
      assert.notEqual(Number(dbHeal.getSetting('xray_api_port')), 19085);
      assert.notEqual(Number(dbHeal.getSetting('lantern_socks_port')), 29840);
      assert.notEqual(dbHeal.listInbounds()[0].port, 19443, 'Busy inbound port must auto-shift to a free port');
      dbHeal.close();
    } finally {
      await new Promise((r) => dummyApi.close(r));
      await new Promise((r) => dummyPool.close(r));
      await new Promise((r) => dummyInbound.close(r));
    }

    // Run TWO completely independent PanelServer instances simultaneously on the same machine
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'vortexx-multi-'));
    const makePanel = (name, port, secretPath, inboundPort) => {
      const db = new PanelDB(path.join(tmp, `${name}.db`));
      const auth = new AuthManager(db);
      auth.setCredentials(`admin_${name}`, `Pass_${name}_123`);
      const cert = acme.generateSelfSignedCert('127.0.0.1', 30);
      const cp = path.join(tmp, `${name}.crt`);
      const kp = path.join(tmp, `${name}.key`);
      fs.writeFileSync(cp, cert.certPem);
      fs.writeFileSync(kp, cert.keyPem);
      db.setSetting('panel_port', String(port));
      db.setSetting('panel_path', secretPath);
      db.setSetting('panel_host', '127.0.0.1');
      db.setSetting('ssl_enabled', '1');
      db.setSetting('ssl_mode', 'self-signed');
      db.setSetting('ssl_cert_path', cp);
      db.setSetting('ssl_key_path', kp);
      db.ensureDefaultInbound(inboundPort);
      const lantern = new LanternEngine(db);
      const xray = new XrayEngine(db);
      const server = new PanelServer({ db, auth, lantern, xray });
      return { db, server, secretPath, inboundPort };
    };

    const p1 = makePanel('panel1', 0, 'PANEL1SECRET', 443);
    const p2 = makePanel('panel2', 0, 'PANEL2SECRET', 8443);
    try {
      const s1 = await p1.server.start({ host: '127.0.0.1', port: 0 });
      const s2 = await p2.server.start({ host: '127.0.0.1', port: 0 });
      assert.notEqual(s1.port, s2.port);
      assert.equal(p1.db.listInbounds()[0].port, 443);
      assert.equal(p2.db.listInbounds()[0].port, 8443);

      const r1 = await httpsRequest(s1.port, '/PANEL1SECRET/');
      const r2 = await httpsRequest(s2.port, '/PANEL2SECRET/');
      const r1Wrong = await httpsRequest(s1.port, '/PANEL2SECRET/');
      assert.equal(r1.status, 200);
      assert.equal(r2.status, 200);
      assert.equal(r1Wrong.status, 404);
    } finally {
      await p1.server.stop();
      await p2.server.stop();
      p1.db.close();
      p2.db.close();
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  await test('Telegram Bot Shop Flow, User Groups (Sub-branches), Receipt Approval & Accounting Ledger', async () => {
    const db = new PanelDB(':memory:');
    db.setSetting('panel_host', '5.57.35.211');
    db.setSetting('panel_port', '8000');
    db.setSetting('ssl_enabled', '1');
    db.setSetting('tg_bot_token', '123456:TEST_TOKEN');
    db.setSetting('tg_card_number', '6037-9918-1111-2222');
    db.setSetting('tg_card_holder', 'علی یوسفیان');
    db.setSetting('tg_price_per_gb_rial', '50000');

    const ib = db.createInbound({ remark: 'VLESS-Main', protocol: 'vless', port: 443, network: 'ws', security: 'none' });
    const grp = db.createGroup({ name: 'پکیج VIP', description: 'پرسرعت', default_inbound_id: ib.id, show_in_bot: true });
    const plan = db.createTgPlan({
      name: 'اشتراک ۳۰ گیگ VIP',
      group_id: grp.id,
      inbound_id: ib.id,
      gb: 30,
      days: 30,
      limit_ip: 1,
      // omit price_rial -> auto-calculates 30 * 50000 = 1,500,000 Rials!
    });
    assert.equal(plan.price_rial, 1500000);

    // Add Telegram Admin by @username (before they even start the bot)
    const adm = db.addTgAdmin({ username: '@MrYousefian', label: 'مدیر اصلی' });
    assert.equal(adm.username, 'mryousefian');

    // Mock Telegram BotManager outbound calls so we can test the full interactive update flow offline
    const sentMessages = [];
    const sentPhotos = [];
    const lantern = new LanternEngine(db);
    const xray = new XrayEngine(db);
    const bot = new TelegramBotManager({
      db,
      lantern,
      xray,
      getServerMeta: () => ({ isHttps: true, port: 8000 }),
    });
    bot.callApi = async (method, payload) => {
      if (method === 'sendMessage') sentMessages.push(payload);
      if (method === 'sendPhoto') sentPhotos.push(payload);
      return { message_id: sentMessages.length + sentPhotos.length };
    };

    // 1. Admin sends /start -> chat_id auto-bound + Admin Menu keyboard unlocked!
    await bot.handleUpdate({
      message: {
        chat: { id: 9001 },
        from: { id: 9001, username: 'MrYousefian', first_name: 'Admin' },
        text: '/start',
      },
    });
    assert.equal(db.isTgAdmin('mryousefian', '9001'), true);
    const adminWelcome = sentMessages[sentMessages.length - 1];
    assert.ok(JSON.stringify(adminWelcome.reply_markup).includes('پنل مدیریت ادمین'));

    // 2. Buyer sends /start -> NO admin button!
    await bot.handleUpdate({
      message: {
        chat: { id: 5005 },
        from: { id: 5005, username: 'buyer_ali', first_name: 'Ali' },
        text: '/start',
      },
    });
    const buyerWelcome = sentMessages[sentMessages.length - 1];
    assert.ok(!JSON.stringify(buyerWelcome.reply_markup).includes('پنل مدیریت ادمین'));

    // 3. Buyer clicks Buy -> Group -> Plan -> Pay Receipt -> Uploads Photo Receipt
    await bot.handleUpdate({ message: { chat: { id: 5005 }, from: { id: 5005, username: 'buyer_ali', first_name: 'Ali' }, text: '🛒 خرید اشتراک جدید' } });
    assert.ok(JSON.stringify(sentMessages[sentMessages.length - 1].reply_markup).includes('پکیج VIP'));

    await bot.handleUpdate({ callback_query: { id: 'cb1', from: { id: 5005, username: 'buyer_ali' }, message: { chat: { id: 5005 }, message_id: 10 }, data: `buy_grp:${grp.id}` } });
    assert.ok(JSON.stringify(sentMessages[sentMessages.length - 1].reply_markup).includes('1,500,000 ریال'));

    await bot.handleUpdate({ callback_query: { id: 'cb2', from: { id: 5005, username: 'buyer_ali' }, message: { chat: { id: 5005 }, message_id: 11 }, data: `buy_plan:${plan.id}` } });
    const invoiceMsg = sentMessages[sentMessages.length - 1].text;
    assert.ok(invoiceMsg.includes('6037-9918-1111-2222') && invoiceMsg.includes('علی یوسفیان') && invoiceMsg.includes('1,500,000 ریال'));

    await bot.handleUpdate({ callback_query: { id: 'cb3', from: { id: 5005, username: 'buyer_ali' }, message: { chat: { id: 5005 }, message_id: 12 }, data: `pay_receipt:${plan.id}` } });
    await bot.handleUpdate({
      message: {
        chat: { id: 5005 },
        from: { id: 5005, username: 'buyer_ali', first_name: 'Ali' },
        photo: [{ file_id: 'FILE_RECEIPT_123' }],
        caption: 'واریز شد کد پیگیری 998877',
      },
    });

    const pending = db.listTgOrders({ status: 'pending' });
    assert.equal(pending.length, 1);
    assert.equal(sentPhotos.length, 1, 'Admin should immediately receive the receipt photo');
    assert.equal(String(sentPhotos[0].chat_id), '9001');

    // 4. Admin clicks Approve -> Client auto-created with @buyer_ali, sub link + guide sent, accounting updated!
    await bot.handleUpdate({
      callback_query: {
        id: 'cb4',
        from: { id: 9001, username: 'MrYousefian' },
        message: { chat: { id: 9001 }, message_id: 20 },
        data: `adm_ok:${pending[0].id}`,
      },
    });

    const clients = db.listClients({ groupId: grp.id });
    assert.equal(clients.length, 1);
    assert.equal(clients[0].name, '@buyer_ali');
    assert.equal(clients[0].group_id, grp.id);
    assert.equal(clients[0].limit_ip, 1);
    assert.equal(clients[0].total_bytes, Math.round(30 * 1024 ** 3));

    const buyerDelivery = sentMessages.find((m) => String(m.chat_id) === '5005' && m.text.includes(`/sub/${clients[0].sub_id}`));
    assert.ok(buyerDelivery, 'Buyer must automatically receive Subscription link + guide');
    assert.ok(buyerDelivery.text.includes('راهنمای سریع اتصال'));

    // 5. Accounting Ledger verifies automatic +1,500,000 income & manual expense profit calculation
    db.addAccountingEntry({ type: 'expense', category: 'server_cost', amount_rial: 400000, title: 'هزینه VPS' });
    const acc = db.getAccountingSummary();
    assert.equal(acc.totalIncomeRial, 1500000);
    assert.equal(acc.totalExpenseRial, 400000);
    assert.equal(acc.netProfitRial, 1100000);
    assert.equal(acc.ordersApproved, 1);
    assert.equal(acc.ordersPending, 0);

    db.close();
  });

  await test('CrimsonX Turbo Engine: Real Xray Validation, #1 Priority Sub Config & IP-Limit Sharing', async () => {
    const db = new PanelDB(':memory:');
    db.setSetting('panel_host', '5.57.35.211');
    db.setSetting('outbound_mode', 'pool');
    db.setSetting('pool_size', '4');
    db.setSetting('crimson_enabled', '1');
    db.setSetting('crimson_host', '127.0.0.1');
    db.setSetting('crimson_port', '10919');
    db.setSetting('crimson_label', 'توربو فوق‌سریع');

    const ib = db.createInbound({ remark: 'VLESS-R', protocol: 'vless', port: 14499, network: 'tcp', security: 'reality' });
    const c = db.createClient({ inbound_id: ib.id, name: 'TurboUser', limit_ip: 1 });

    // 1. Validate Xray config with real bin/xray.exe (turbo-crimson + turbo-balancer + exit-1..4)
    const xray = new XrayEngine(db);
    const cfg = xray.buildConfig();
    const turboOut = cfg.outbounds.find((o) => o.tag === 'turbo-crimson');
    assert.ok(turboOut && turboOut.protocol === 'socks' && turboOut.settings.servers[0].port === 10919);
    const turboBal = cfg.routing.balancers.find((b) => b.tag === 'turbo-balancer');
    assert.ok(turboBal && turboBal.strategy.type === 'leastPing' && turboBal.fallbackTag === 'exit-1');
    assert.ok(cfg.routing.rules.some((r) => Array.isArray(r.user) && r.user.includes(`${c.email}@node-turbo`) && r.balancerTag === 'turbo-balancer'));

    const tmpCfg = path.join(os.tmpdir(), `vx-crimson-xray-${Date.now()}.json`);
    fs.writeFileSync(tmpCfg, JSON.stringify(cfg, null, 2), 'utf8');
    try {
      execFileSync(xray.binPath(), ['run', '-test', '-c', tmpCfg], { stdio: 'pipe', windowsHide: true });
    } finally {
      try { fs.unlinkSync(tmpCfg); } catch {}
    }

    // 2. IP limiter & traffic accounting normalize @node-turbo back to parent email
    assert.equal(baseEmailOf(`${c.email}@node-turbo`), c.email);
    const t0 = Date.now();
    assert.equal(xray.recordUserIp(`${c.email}@node-turbo`, '5.10.20.1', t0).allowed, true);
    assert.equal(xray.recordUserIp(`${c.email}@node-1`, '5.10.20.1', t0 + 500).allowed, true);
    assert.equal(xray.recordUserIp(`${c.email}@node-turbo`, '91.98.40.9', t0 + 1000).allowed, false);

    // 3. Subscription puts Turbo config FIRST (#1), followed by all 4 standard location configs (= 5 distinct links)
    const mockNodes = [1, 2, 3, 4].map((i) => ({ index: i, connected: true, exitCode: 'DE', exitLabel: `Node${i}`, latencyMs: 120 }));
    const sub = buildSubscriptionPayload([{ client: c, inbound: ib }], '5.57.35.211', {
      outboundMode: 'pool',
      nodes: mockNodes,
      turboNode: { enabled: true, connected: true, label: 'توربو فوق‌سریع', exitCode: 'NL', exitLabel: 'Netherlands · Amsterdam', latencyMs: 85, speedMbps: 14.5 },
    });
    assert.equal(sub.configs.length, 5);
    assert.equal(sub.configs[0].isTurbo, true);
    assert.equal(sub.configs[0].nodeIndex, 'turbo');
    assert.ok(sub.configs[0].location.includes('⚡ توربو فوق‌سریع'));
    assert.equal(new Set(sub.links).size, 5, 'Turbo + 4 location links must all have distinct credentials');

    // 4. CrimsonEngine instantiates cleanly
    const crimson = new CrimsonEngine(db);
    assert.equal(crimson.getStatus().enabled, true);
    assert.equal(crimson.getStatus().port, 10919);
    db.close();
  });

  await test('Telegram Bot Feature Toggle: Default OFF, 403 API Gate, Clean ON Switch & DOM ID Integrity', async () => {
    const root = path.resolve(__dirname, '..');
    // DOM ID check between public/index.html and public/js/app.js
    const html = fs.readFileSync(path.join(root, 'public/index.html'), 'utf8');
    const js = fs.readFileSync(path.join(root, 'public/js/app.js'), 'utf8');
    const htmlIds = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]));
    const jsRefs = [...js.matchAll(/getElementById\(\s*['"]([A-Za-z0-9_-]+)['"]\s*\)/g)].map((m) => m[1]);
    const missingIds = jsRefs.filter((id) => !htmlIds.has(id));
    assert.deepEqual(missingIds, [], `Missing DOM IDs: ${missingIds.join(', ')}`);

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vx-tg-flag-'));
    const certPath = path.join(tmpDir, 'fullchain.pem');
    const keyPath = path.join(tmpDir, 'privkey.pem');
    const cert = acme.generateSelfSignedCert('127.0.0.1', 10);
    fs.writeFileSync(certPath, cert.certPem, 'utf8');
    fs.writeFileSync(keyPath, cert.keyPem, 'utf8');

    const db = new PanelDB(':memory:');
    assert.equal(db.getSetting('tg_feature_enabled'), '0', 'Telegram module MUST default to OFF (0)');
    const auth = new AuthManager(db);
    auth.setCredentials('admin', 'Pass123456');
    const secret = 'TGFLAGSECRET999';
    db.setSetting('panel_path', secret);
    db.setSetting('panel_host', '127.0.0.1');
    db.setSetting('ssl_enabled', '1');
    db.setSetting('ssl_mode', 'self-signed');
    db.setSetting('ssl_cert_path', certPath);
    db.setSetting('ssl_key_path', keyPath);
    db.ensureDefaultInbound();

    const lantern = new LanternEngine(db);
    const xray = new XrayEngine(db);
    const telegram = new TelegramBotManager({ db, lantern, xray });
    const server = new PanelServer({ db, auth, lantern, xray, telegram });
    const { port } = await server.start({ host: '127.0.0.1', port: 0 });

    try {
      const login = await httpsRequest(port, `/${secret}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: { username: 'admin', password: 'Pass123456' },
      });
      const cookie = login.headers['set-cookie'][0].split(';')[0];
      const csrf = login.json.csrfToken;

      // Default OFF -> features.telegramBot === false, /api/telegram/* returns 403
      const meOff = await httpsRequest(port, `/${secret}/api/auth/me`, { headers: { Cookie: cookie } });
      assert.equal(meOff.json.features.telegramBot, false);
      const ovOff = await httpsRequest(port, `/${secret}/api/overview`, { headers: { Cookie: cookie } });
      assert.equal(ovOff.json.features.telegramBot, false);
      const tgBlocked = await httpsRequest(port, `/${secret}/api/telegram/config`, { headers: { Cookie: cookie } });
      assert.equal(tgBlocked.status, 403);
      const tgStartBlocked = await httpsRequest(port, `/${secret}/api/telegram/start`, {
        method: 'POST',
        headers: { Cookie: cookie, 'X-CSRF-Token': csrf, 'Content-Type': 'application/json' },
        body: { tg_bot_token: '123:abc' },
      });
      assert.equal(tgStartBlocked.status, 403);

      // Enable via setting (same as setup wizard or menu.bat [10]) -> features.telegramBot === true, API 200
      db.setSetting('tg_feature_enabled', '1');
      const meOn = await httpsRequest(port, `/${secret}/api/auth/me`, { headers: { Cookie: cookie } });
      assert.equal(meOn.json.features.telegramBot, true);
      const tgAllowed = await httpsRequest(port, `/${secret}/api/telegram/config`, { headers: { Cookie: cookie } });
      assert.equal(tgAllowed.status, 200);
      assert.equal(tgAllowed.json.ok, true);
    } finally {
      await server.stop();
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  await test('Safe Zero-Data-Loss Updater: Migrates 50 Existing Customer Subs + Multi-Instance, Keeps Certs & Sets Telegram OFF', async () => {
    const { DatabaseSync } = require('node:sqlite');
    const root = path.resolve(__dirname, '..');
    const oldDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vx-old-50cust-'));

    try {
      // Simulate an OLD deployed customer panel (legacy schema without group_id/tg_feature_enabled + 50 clients + SSL cert + 2nd instance!)
      fs.mkdirSync(path.join(oldDir, 'data', 'certs'), { recursive: true });
      fs.mkdirSync(path.join(oldDir, 'instances', 'vip', 'data'), { recursive: true });
      fs.writeFileSync(path.join(oldDir, 'data', 'certs', 'fullchain.pem'), 'LEGACY-CERT-PEM', 'utf8');
      fs.writeFileSync(path.join(oldDir, 'start-vip.bat'), '@echo off\nnode index.js --instance=vip\n', 'utf8');

      // Create legacy root DB with OLD clients schema (missing group_id, tg_user_id, tg_username) and 50 active subscriptions!
      const oldDbPath = path.join(oldDir, 'data', 'panel.db');
      const rawOld = new DatabaseSync(oldDbPath);
      rawOld.exec(`
        CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE inbounds (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          remark TEXT NOT NULL, protocol TEXT NOT NULL, port INTEGER NOT NULL UNIQUE,
          listen TEXT NOT NULL DEFAULT '0.0.0.0', network TEXT NOT NULL DEFAULT 'ws',
          security TEXT NOT NULL DEFAULT 'tls', enabled INTEGER NOT NULL DEFAULT 1,
          tag TEXT NOT NULL UNIQUE, settings_json TEXT NOT NULL DEFAULT '{}',
          stream_json TEXT NOT NULL DEFAULT '{}', up_bytes INTEGER NOT NULL DEFAULT 0,
          down_bytes INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL
        );
        CREATE TABLE clients (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          inbound_id INTEGER NOT NULL, name TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
          uuid TEXT NOT NULL, password TEXT NOT NULL, flow TEXT NOT NULL DEFAULT '',
          sub_id TEXT NOT NULL, limit_ip INTEGER NOT NULL DEFAULT 1,
          total_bytes INTEGER NOT NULL DEFAULT 0, up_bytes INTEGER NOT NULL DEFAULT 0,
          down_bytes INTEGER NOT NULL DEFAULT 0, expiry_time INTEGER NOT NULL DEFAULT 0,
          enabled INTEGER NOT NULL DEFAULT 1, note TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL
        );
      `);
      rawOld.prepare('INSERT INTO settings (key, value) VALUES (?, ?)').run('panel_path', 'OLDSECRET50CUSTOMERS');
      rawOld.prepare('INSERT INTO settings (key, value) VALUES (?, ?)').run('panel_host', '5.57.35.211');
      rawOld.prepare('INSERT INTO settings (key, value) VALUES (?, ?)').run('panel_port', '8000');
      rawOld.prepare('INSERT INTO settings (key, value) VALUES (?, ?)').run('tg_enabled', '1');
      rawOld.prepare(
        'INSERT INTO inbounds (remark, protocol, port, network, security, tag, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
      ).run('Main-WS', 'vless', 443, 'ws', 'tls', 'in-legacy-443', Date.now());

      const expectedSubs = [];
      const insClient = rawOld.prepare(
        'INSERT INTO clients (inbound_id, name, email, uuid, password, sub_id, limit_ip, total_bytes, expiry_time, enabled, created_at) VALUES (1, ?, ?, ?, ?, ?, 1, ?, ?, 1, ?)'
      );
      for (let i = 1; i <= 50; i++) {
        const subId = `SUB50LEGACY_${String(i).padStart(3, '0')}`;
        const uuid = crypto.randomUUID();
        expectedSubs.push({ subId, uuid });
        insClient.run(`Customer_${i}`, `cust${i}@legacy.vx`, uuid, `pwd${i}`, subId, 50 * 1024 ** 3, Date.now() + 30 * 86400000, Date.now());
      }
      rawOld.close();

      // Create 2nd instance 'vip' with 3 customers
      const vipDb = new PanelDB(path.join(oldDir, 'instances', 'vip', 'data', 'panel.db'));
      vipDb.setSetting('panel_path', 'VIPSECRET999');
      vipDb.setSetting('tg_feature_enabled', '1');
      const vipIb = vipDb.createInbound({ remark: 'VIP', protocol: 'vless', port: 8443, network: 'ws', security: 'none' });
      const vipC = vipDb.createClient({ inbound_id: vipIb.id, name: 'VipClient1' });
      vipDb.close();

      // Run Safe Zero-Data-Loss Update (Telegram Bot OFF on update!)
      const report = safeUpdatePanel({
        sourceDir: root,
        targetDir: oldDir,
        telegramFeature: 'off',
        backup: true,
        updateBinaries: false,
      });

      assert.equal(report.ok, true);
      assert.ok(report.backupDir && fs.existsSync(path.join(report.backupDir, 'data', 'panel.db')));
      assert.ok(fs.existsSync(path.join(report.backupDir, 'instances', 'vip', 'data', 'panel.db')));
      assert.equal(fs.readFileSync(path.join(oldDir, 'data', 'certs', 'fullchain.pem'), 'utf8'), 'LEGACY-CERT-PEM');
      assert.ok(fs.existsSync(path.join(oldDir, 'start-vip.bat')), 'Custom instance launcher must be preserved');
      assert.ok(fs.existsSync(path.join(oldDir, 'src', 'crimson-engine.js')), 'New code files must be installed');
      assert.ok(fs.existsSync(path.join(oldDir, 'update.bat')), 'Updater script must be installed');
      assert.equal(report.instances.length, 2);

      // Verify ALL 50 customer subscriptions & UUIDs survived 100% intact + tg_feature_enabled === '0'
      const upgradedRoot = new PanelDB(oldDbPath);
      assert.equal(upgradedRoot.getSetting('panel_path'), 'OLDSECRET50CUSTOMERS');
      assert.equal(upgradedRoot.getSetting('tg_feature_enabled'), '0');
      assert.equal(upgradedRoot.getSetting('tg_enabled'), '0');
      const clientsAfter = upgradedRoot.listClients();
      assert.equal(clientsAfter.length, 50);
      for (const exp of expectedSubs) {
        const hit = upgradedRoot.getClientsBySubId(exp.subId);
        assert.equal(hit.length, 1, `Missing subscription ${exp.subId}`);
        assert.equal(hit[0].uuid, exp.uuid, `UUID mutated for ${exp.subId}`);
      }
      upgradedRoot.close();

      const upgradedVip = new PanelDB(path.join(oldDir, 'instances', 'vip', 'data', 'panel.db'));
      assert.equal(upgradedVip.getSetting('panel_path'), 'VIPSECRET999');
      assert.equal(upgradedVip.getSetting('tg_feature_enabled'), '0');
      assert.equal(upgradedVip.getClientsBySubId(vipC.sub_id).length, 1);
      upgradedVip.close();
    } finally {
      fs.rmSync(oldDir, { recursive: true, force: true });
    }
  });

  await test('GitHub ZIP Auto-Updater: Parses Repo URLs, Downloads & Extracts Archive, Preserves Subs & Keeps Telegram OFF', async () => {
    const http = require('node:http');
    const root = path.resolve(__dirname, '..');

    // 1. Parse various GitHub repo formats
    assert.equal(parseGitHubRepo('MrYousefian/vortexx-panel').slug, 'MrYousefian/vortexx-panel');
    assert.equal(parseGitHubRepo('https://github.com/MrYousefian/vortexx-panel.git').slug, 'MrYousefian/vortexx-panel');
    assert.equal(parseGitHubRepo('git@github.com:MrYousefian/vortexx-panel.git').slug, 'MrYousefian/vortexx-panel');
    assert.equal(parseGitHubRepo('not a repo'), null);

    // 2. Build a real GitHub-style ZIP archive (repo-main/...) and serve it over local HTTP
    const work = fs.mkdtempSync(path.join(os.tmpdir(), 'vx-gh-test-'));
    const stagedZipSrc = path.join(work, 'vortexx-panel-main');
    const zipPath = path.join(work, 'vortexx-panel-main.zip');
    const targetDir = path.join(work, 'customer-vps');
    fs.mkdirSync(path.join(stagedZipSrc, 'src'), { recursive: true });
    fs.mkdirSync(path.join(stagedZipSrc, 'public'), { recursive: true });
    fs.mkdirSync(path.join(targetDir, 'data'), { recursive: true });

    // Minimal valid panel code inside the simulated GitHub ZIP
    fs.copyFileSync(path.join(root, 'index.js'), path.join(stagedZipSrc, 'index.js'));
    fs.copyFileSync(path.join(root, 'package.json'), path.join(stagedZipSrc, 'package.json'));
    fs.copyFileSync(path.join(root, 'start.bat'), path.join(stagedZipSrc, 'start.bat'));
    fs.copyFileSync(path.join(root, 'update.bat'), path.join(stagedZipSrc, 'update.bat'));
    fs.copyFileSync(path.join(root, 'src', 'db.js'), path.join(stagedZipSrc, 'src', 'db.js'));
    fs.copyFileSync(path.join(root, 'src', 'instances.js'), path.join(stagedZipSrc, 'src', 'instances.js'));
    fs.writeFileSync(path.join(stagedZipSrc, 'src', 'new-release-marker.js'), '// updated from github\n', 'utf8');
    fs.writeFileSync(path.join(stagedZipSrc, 'public', 'index.html'), '<html>updated</html>', 'utf8');

    execFileSync(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        `Compress-Archive -Path '${stagedZipSrc.replace(/'/g, "''")}' -DestinationPath '${zipPath.replace(/'/g, "''")}' -Force`,
      ],
      { stdio: 'pipe', windowsHide: true }
    );

    // Seed existing customer VPS database with 5 active customers
    const custDb = new PanelDB(path.join(targetDir, 'data', 'panel.db'));
    custDb.setSetting('panel_path', 'KEEPMEGITHUB999');
    custDb.setSetting('tg_feature_enabled', '1');
    const ib = custDb.createInbound({ remark: 'Main', protocol: 'vless', port: 443, network: 'ws', security: 'none' });
    const subs = [];
    for (let i = 1; i <= 5; i++) {
      const c = custDb.createClient({ inbound_id: ib.id, name: `GH_Cust_${i}` });
      subs.push(c.sub_id);
    }
    custDb.close();

    // Serve ZIP via local HTTP server (including a 302 redirect just like GitHub!)
    const zipBytes = fs.readFileSync(zipPath);
    const mockGh = http.createServer((req, res) => {
      if (req.url === '/redirect') {
        res.writeHead(302, { Location: '/archive.zip' });
        return res.end();
      }
      res.writeHead(200, { 'Content-Type': 'application/zip', 'Content-Length': zipBytes.length });
      res.end(zipBytes);
    });
    await new Promise((r) => mockGh.listen(0, '127.0.0.1', r));
    const ghPort = mockGh.address().port;

    try {
      const rep = await updateFromGitHub({
        repo: 'MrYousefian/vortexx-panel',
        branch: 'main',
        targetDir,
        telegramFeature: 'off',
        backup: true,
        updateBinaries: false,
        zipUrlOverride: `http://127.0.0.1:${ghPort}/redirect`,
      });
      assert.equal(rep.ok, true);
      assert.equal(rep.source, 'github');
      assert.ok(fs.existsSync(path.join(targetDir, 'src', 'new-release-marker.js')));

      const checkDb = new PanelDB(path.join(targetDir, 'data', 'panel.db'));
      assert.equal(checkDb.getSetting('panel_path'), 'KEEPMEGITHUB999');
      assert.equal(checkDb.getSetting('tg_feature_enabled'), '0');
      assert.equal(checkDb.getSetting('github_repo'), 'MrYousefian/vortexx-panel');
      for (const s of subs) {
        assert.equal(checkDb.getClientsBySubId(s).length, 1);
      }
      checkDb.close();
    } finally {
      await new Promise((r) => mockGh.close(r));
      fs.rmSync(work, { recursive: true, force: true });
    }
  });

  await test('GitHub Pages Custom Domain Mode: Static Bundle, Strict CORS Allowlist & Remote Config Creation via Bearer Token', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vx-ghpages-'));
    const pagesDir = path.join(tmpDir, 'docs');
    const certPath = path.join(tmpDir, 'fullchain.pem');
    const keyPath = path.join(tmpDir, 'privkey.pem');
    const cert = acme.generateSelfSignedCert('127.0.0.1', 10);
    fs.writeFileSync(certPath, cert.certPem, 'utf8');
    fs.writeFileSync(keyPath, cert.keyPem, 'utf8');

    // 1. Verify GitHub Pages static bundle generation with Custom Domain (CNAME)
    assert.equal(sanitizeCustomDomain('https://Panel.MyDomain.IR/'), 'panel.mydomain.ir');
    const built = buildGitHubPagesBundle({
      outDir: pagesDir,
      customDomain: 'panel.mydomain.ir',
      defaultVpsUrl: 'https://5.57.35.211:8000/SECRET99',
    });
    assert.equal(built.ok, true);
    assert.equal(fs.readFileSync(path.join(pagesDir, 'CNAME'), 'utf8').trim(), 'panel.mydomain.ir');
    assert.ok(fs.existsSync(path.join(pagesDir, '.nojekyll')));
    const indexHtml = fs.readFileSync(path.join(pagesDir, 'index.html'), 'utf8');
    const appHtml = fs.readFileSync(path.join(pagesDir, 'app.html'), 'utf8');
    assert.ok(indexHtml.includes('name="lx-remote-mode" content="1"'));
    assert.ok(appHtml.includes('name="lx-remote-mode" content="1"'));

    // 2. Verify live PanelServer strict CORS + Bearer login + remote client/config creation
    const db = new PanelDB(':memory:');
    const auth = new AuthManager(db);
    auth.setCredentials('admin', 'RemotePass99');
    const secret = 'REMOTEPAGES888';
    db.setSetting('panel_path', secret);
    db.setSetting('panel_host', '127.0.0.1');
    db.setSetting('ssl_enabled', '1');
    db.setSetting('ssl_mode', 'self-signed');
    db.setSetting('ssl_cert_path', certPath);
    db.setSetting('ssl_key_path', keyPath);
    db.setSetting('allowed_origins', 'https://panel.mydomain.ir');
    db.ensureDefaultInbound();

    const lantern = new LanternEngine(db);
    const xray = new XrayEngine(db);
    const server = new PanelServer({ db, auth, lantern, xray });
    const { port } = await server.start({ host: '127.0.0.1', port: 0 });

    try {
      // Unlisted evil origin MUST NOT receive CORS headers or sessionToken
      const evilPreflight = await httpsRequest(port, `/${secret}/api/auth/login`, {
        method: 'OPTIONS',
        headers: { Origin: 'https://evil.attacker.com' },
      });
      assert.equal(evilPreflight.status, 404);
      assert.equal(evilPreflight.headers['access-control-allow-origin'], undefined);

      // Allowlisted Custom Domain origin gets 204 preflight + exact ACAO
      const okPreflight = await httpsRequest(port, `/${secret}/api/auth/login`, {
        method: 'OPTIONS',
        headers: { Origin: 'https://panel.mydomain.ir' },
      });
      assert.equal(okPreflight.status, 204);
      assert.equal(okPreflight.headers['access-control-allow-origin'], 'https://panel.mydomain.ir');

      // Login from Custom Domain receives Bearer sessionToken + csrfToken
      const loginRes = await httpsRequest(port, `/${secret}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Origin: 'https://panel.mydomain.ir' },
        body: { username: 'admin', password: 'RemotePass99' },
      });
      assert.equal(loginRes.status, 200);
      assert.ok(loginRes.json.sessionToken && loginRes.json.csrfToken);

      // Create VPN config remotely using ONLY Bearer + CSRF (zero cookies!)
      const ibRes = await httpsRequest(port, `/${secret}/api/inbounds`, {
        headers: {
          Origin: 'https://panel.mydomain.ir',
          Authorization: `Bearer ${loginRes.json.sessionToken}`,
        },
      });
      assert.equal(ibRes.status, 200);
      const ibId = ibRes.json.inbounds[0].id;

      const createClientRes = await httpsRequest(port, `/${secret}/api/clients`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Origin: 'https://panel.mydomain.ir',
          Authorization: `Bearer ${loginRes.json.sessionToken}`,
          'X-CSRF-Token': loginRes.json.csrfToken,
        },
        body: { name: 'PagesCustomer1', inbound_id: ibId, total_bytes: 10 * 1024 ** 3 },
      });
      assert.equal(createClientRes.status, 201);
      assert.ok(createClientRes.json.client.link.startsWith('vless://'));
    } finally {
      await server.stop();
      db.close();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  console.log(`\n${passed} test(s) passed.`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
