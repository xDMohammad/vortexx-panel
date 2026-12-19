'use strict';

/**
 * Native Windows/Node.js ACME v2 client (RFC 8555 + RFC 8738 IP Identifiers).
 *
 * Matches 3x-ui's IP & Domain SSL workflow natively on Windows (zero acme.sh / WSL / OpenSSL):
 *   1. Auto-opens Windows Firewall TCP port 80 BEFORE starting HTTP-01 challenge.
 *   2. Checks whether the HTTP-01 port is free (and supports custom port override like 3x-ui).
 *   3. Let's Encrypt IP Address Certificates via `profile: "shortlived"` (6-day EC-256 cert).
 *   4. Let's Encrypt Domain Certificates (90-day EC-256 cert).
 *   5. 3x-ui's 6 IPv4 auto-detection providers.
 *   6. Pure Node.js ECDSA P-256 Self-Signed X.509 v3 fallback & Custom PEM cert validation.
 *   7. Background auto-renewal loop with hot-reload callback.
 */

const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const net = require('node:net');
const crypto = require('node:crypto');
const { execFile } = require('node:child_process');
const { DATA_DIR } = require('./db');

const CERTS_DIR = path.join(DATA_DIR, 'certs');
const ACCOUNT_KEY_FILE = path.join(CERTS_DIR, 'acme-account.pem');
const CERT_FILE = path.join(CERTS_DIR, 'fullchain.pem');
const KEY_FILE = path.join(CERTS_DIR, 'privkey.pem');

const LETSENCRYPT_PROD = 'https://acme-v02.api.letsencrypt.org/directory';
const LETSENCRYPT_STAGING = 'https://acme-staging-v02.api.letsencrypt.org/directory';

// ── Minimal DER / ASN.1 Encoder ──────────────────────────────────────────────

function encodeLength(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), encodeLength(buf.length), buf]);
}

function derSeq(items) { return derTag(0x30, items); }
function derSet(items) { return derTag(0x31, items); }
function derOctet(buf) { return derTag(0x04, buf); }
function derUtf8(str) { return derTag(0x0c, Buffer.from(str, 'utf8')); }
function derBool(val) { return derTag(0x01, Buffer.from([val ? 0xff : 0x00])); }

function derBitString(buf) {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
}

function derInt(val) {
  let buf;
  if (Buffer.isBuffer(val)) {
    buf = val;
  } else {
    let hex = BigInt(val).toString(16);
    if (hex.length % 2) hex = '0' + hex;
    buf = Buffer.from(hex, 'hex');
  }
  while (buf.length > 1 && buf[0] === 0x00) buf = buf.subarray(1);
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0x00]), buf]);
  return derTag(0x02, buf);
}

function derOid(oidStr) {
  const parts = oidStr.split('.').map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i];
    if (v === 0) { out.push(0); continue; }
    const enc = [];
    while (v > 0) {
      enc.unshift(v & 0x7f);
      v >>= 7;
    }
    for (let j = 0; j < enc.length - 1; j++) enc[j] |= 0x80;
    out.push(...enc);
  }
  return derTag(0x06, Buffer.from(out));
}

function derGeneralizedTime(date) {
  const pad = (n, w = 2) => String(n).padStart(w, '0');
  const s = `${date.getUTCFullYear()}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  return derTag(0x18, Buffer.from(s, 'ascii'));
}

function derUtcTime(date) {
  const pad = (n) => String(n).padStart(2, '0');
  const y = date.getUTCFullYear();
  if (y < 1950 || y >= 2050) return derGeneralizedTime(date);
  const s = `${pad(y % 100)}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
  return derTag(0x17, Buffer.from(s, 'ascii'));
}

function ipToBytes(ip) {
  const v = net.isIP(ip);
  if (v === 4) {
    return Buffer.from(ip.split('.').map(Number));
  }
  if (v === 6) {
    const halves = ip.split('::');
    const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
    const right = halves.length > 1 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
    const missing = 8 - left.length - right.length;
    const groups = [...left, ...Array(Math.max(0, missing)).fill('0'), ...right];
    const buf = Buffer.alloc(16);
    groups.forEach((g, idx) => buf.writeUInt16BE(parseInt(g, 16) || 0, idx * 2));
    return buf;
  }
  throw new Error(`Invalid IP address: ${ip}`);
}

function buildSanExtension(identifier, isIp) {
  const gn = isIp
    ? derTag(0x87, ipToBytes(identifier))                       // [7] iPAddress
    : derTag(0x82, Buffer.from(identifier.toLowerCase(), 'ascii')); // [2] dNSName
  const sanValue = derSeq([gn]);
  return derSeq([
    derOid('2.5.29.17'), // id-ce-subjectAltName
    derOctet(sanValue),
  ]);
}

/**
 * Build a valid DER-encoded PKCS#10 CSR for an IP address or DNS domain (ECDSA P-256).
 */
function buildCsrDer(keyPair, identifier, isIp) {
  const spkiDer = keyPair.publicKey.export({ type: 'spki', format: 'der' });
  const sanExt = buildSanExtension(identifier, isIp);
  const extReqAttr = derSeq([
    derOid('1.2.840.113549.1.9.14'), // extensionRequest
    derSet([derSeq([sanExt])]),
  ]);

  // Subject MUST be empty for IP certs under Let's Encrypt shortlived / RFC 8738.
  const subject = isIp
    ? derSeq([])
    : derSeq([derSet([derSeq([derOid('2.5.4.3'), derUtf8(identifier.toLowerCase())])])]);

  const certReqInfo = derSeq([
    derInt(0),
    subject,
    spkiDer,
    derTag(0xa0, [extReqAttr]),
  ]);

  const sigAlg = derSeq([derOid('1.2.840.10045.4.3.2')]); // ecdsa-with-SHA256
  const sig = crypto.sign('sha256', certReqInfo, { key: keyPair.privateKey, dsaEncoding: 'der' });
  return derSeq([certReqInfo, sigAlg, derBitString(sig)]);
}

function derToPem(der, label) {
  const b64 = der.toString('base64').match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${label}-----\n${b64}\n-----END ${label}-----\n`;
}

/**
 * Pure Node.js self-signed ECDSA P-256 X.509 v3 certificate generator (no OpenSSL binary needed).
 */
function generateSelfSignedCert(identifier, days = 365) {
  const isIp = net.isIP(identifier) !== 0;
  const kp = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const spkiDer = kp.publicKey.export({ type: 'spki', format: 'der' });
  const serial = crypto.randomBytes(16);
  serial[0] &= 0x7f;
  if (serial[0] === 0) serial[0] = 1;

  const now = new Date();
  const notBefore = new Date(now.getTime() - 5 * 60 * 1000);
  const notAfter = new Date(now.getTime() + days * 24 * 60 * 60 * 1000);

  const name = derSeq([
    derSet([derSeq([derOid('2.5.4.10'), derUtf8('LanternX Panel')])]),
    derSet([derSeq([derOid('2.5.4.3'), derUtf8(identifier)])]),
  ]);
  const sigAlg = derSeq([derOid('1.2.840.10045.4.3.2')]); // ecdsa-with-SHA256

  const basicConstraints = derSeq([
    derOid('2.5.29.19'),
    derBool(true),
    derOctet(derSeq([])),
  ]);
  const keyUsage = derSeq([
    derOid('2.5.29.15'),
    derBool(true),
    derOctet(derBitString(Buffer.from([0x80]))), // digitalSignature
  ]);
  const extKeyUsage = derSeq([
    derOid('2.5.29.37'),
    derOctet(derSeq([derOid('1.3.6.1.5.5.7.3.1')])), // serverAuth
  ]);
  const sanExt = buildSanExtension(identifier, isIp);

  const tbs = derSeq([
    derTag(0xa0, [derInt(2)]), // v3
    derInt(serial),
    sigAlg,
    name,
    derSeq([derUtcTime(notBefore), derUtcTime(notAfter)]),
    name,
    spkiDer,
    derTag(0xa3, [derSeq([basicConstraints, keyUsage, extKeyUsage, sanExt])]),
  ]);

  const sig = crypto.sign('sha256', tbs, { key: kp.privateKey, dsaEncoding: 'der' });
  const certDer = derSeq([tbs, sigAlg, derBitString(sig)]);
  const certPem = derToPem(certDer, 'CERTIFICATE');
  const keyPem = kp.privateKey.export({ type: 'pkcs8', format: 'pem' });

  const parsed = new crypto.X509Certificate(certPem);
  return {
    certPem,
    keyPem,
    expiresAt: new Date(parsed.validTo).getTime(),
    subject: parsed.subject,
    san: parsed.subjectAltName,
  };
}

// ── Windows Firewall & Port Helpers ──────────────────────────────────────────

function ensureFirewallPortOpen(port) {
  return new Promise((resolve) => {
    if (process.platform !== 'win32') return resolve(false);
    const ruleName = `LanternX-ACME-${port}`;
    // Delete old rule silently then add cleanly (idempotent)
    execFile('netsh', ['advfirewall', 'firewall', 'delete', 'rule', `name=${ruleName}`], { windowsHide: true }, () => {
      execFile('netsh', [
        'advfirewall', 'firewall', 'add', 'rule',
        `name=${ruleName}`,
        'dir=in', 'action=allow', 'protocol=TCP', `localport=${port}`,
      ], { windowsHide: true }, (err) => resolve(!err));
    });
  });
}

function checkPortFree(port) {
  return new Promise((resolve) => {
    const srv = net.createServer();
    srv.once('error', (err) => resolve({ free: false, code: err.code }));
    srv.once('listening', () => srv.close(() => resolve({ free: true })));
    srv.listen(port, '0.0.0.0');
  });
}

// ── ACME v2 Helpers ──────────────────────────────────────────────────────────

function b64u(input) {
  return Buffer.from(input).toString('base64url');
}

function getOrCreateAccountKey() {
  fs.mkdirSync(CERTS_DIR, { recursive: true });
  if (fs.existsSync(ACCOUNT_KEY_FILE)) {
    try {
      const pem = fs.readFileSync(ACCOUNT_KEY_FILE, 'utf8');
      const privateKey = crypto.createPrivateKey(pem);
      const publicKey = crypto.createPublicKey(privateKey);
      return { privateKey, publicKey };
    } catch { /* regenerate corrupted key */ }
  }
  const kp = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  fs.writeFileSync(ACCOUNT_KEY_FILE, kp.privateKey.export({ type: 'pkcs8', format: 'pem' }), { mode: 0o600 });
  return kp;
}

function publicJwk(publicKey) {
  const j = publicKey.export({ format: 'jwk' });
  return { crv: j.crv, kty: j.kty, x: j.x, y: j.y };
}

function jwkThumbprint(jwk) {
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  return crypto.createHash('sha256').update(canonical).digest('base64url');
}

class AcmeClient {
  constructor({ directoryUrl = LETSENCRYPT_PROD, onLog = () => {} } = {}) {
    this.directoryUrl = directoryUrl;
    this.onLog = onLog;
    this.directory = null;
    this.nonce = null;
    this.accountUrl = null;
    this.accountKey = getOrCreateAccountKey();
    this.jwk = publicJwk(this.accountKey.publicKey);
    this.thumbprint = jwkThumbprint(this.jwk);
  }

  async init() {
    this.onLog("Fetching ACME directory from Let's Encrypt...");
    const res = await fetch(this.directoryUrl, { signal: AbortSignal.timeout(20000) });
    if (!res.ok) throw new Error(`Cannot reach Let's Encrypt directory (HTTP ${res.status})`);
    this.directory = await res.json();
    await this.refreshNonce();
  }

  async refreshNonce() {
    const res = await fetch(this.directory.newNonce, { method: 'HEAD', signal: AbortSignal.timeout(15000) });
    this.nonce = res.headers.get('replay-nonce');
    if (!this.nonce) throw new Error("Failed to get replay-nonce from Let's Encrypt.");
  }

  async signedRequest(url, payload, { useJwk = false, retries = 3 } = {}) {
    if (!this.nonce) await this.refreshNonce();
    const protectedObj = { alg: 'ES256', nonce: this.nonce, url };
    if (useJwk) protectedObj.jwk = this.jwk;
    else protectedObj.kid = this.accountUrl;

    const protectedB64 = b64u(JSON.stringify(protectedObj));
    const payloadB64 = payload === null ? '' : b64u(JSON.stringify(payload));
    const signingInput = Buffer.from(`${protectedB64}.${payloadB64}`, 'ascii');
    const sig = crypto.sign('sha256', signingInput, {
      key: this.accountKey.privateKey,
      dsaEncoding: 'ieee-p1363',
    });

    const body = JSON.stringify({
      protected: protectedB64,
      payload: payloadB64,
      signature: sig.toString('base64url'),
    });

    const res = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/jose+json' },
      body,
      signal: AbortSignal.timeout(25000),
    });

    const nextNonce = res.headers.get('replay-nonce');
    if (nextNonce) this.nonce = nextNonce;

    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* PEM or plain text */ }

    if (res.status === 400 && json && json.type && json.type.includes('badNonce') && retries > 0) {
      await this.refreshNonce();
      return this.signedRequest(url, payload, { useJwk, retries: retries - 1 });
    }
    return { status: res.status, headers: res.headers, json, text };
  }

  async registerAccount() {
    this.onLog('Registering/loading ACME account...');
    const res = await this.signedRequest(this.directory.newAccount, { termsOfServiceAgreed: true }, { useJwk: true });
    if (res.status !== 200 && res.status !== 201) {
      throw new Error(`ACME account registration failed (${res.status}): ${res.json?.detail || res.text}`);
    }
    this.accountUrl = res.headers.get('location');
    if (!this.accountUrl) throw new Error('ACME account URL was not returned.');
  }

  async issue({ identifier, isIp, httpPort = 80 }) {
    // Open Windows Firewall BEFORE starting HTTP-01 challenge (prevents timeout on fresh Windows VPS!)
    if (process.platform === 'win32') {
      const fwOk = await ensureFirewallPortOpen(httpPort);
      this.onLog(fwOk
        ? `Windows Firewall opened for TCP port ${httpPort}.`
        : `Could not auto-open Firewall port ${httpPort} (run as Administrator if validation times out).`);
    }

    const portCheck = await checkPortFree(httpPort);
    if (!portCheck.free) {
      if (portCheck.code === 'EADDRINUSE') {
        throw new Error(`Port ${httpPort} is already in use by another app (e.g. IIS/Apache/nginx). Free port ${httpPort} or forward port 80 to another port.`);
      }
      if (portCheck.code === 'EACCES') {
        throw new Error(`Permission denied binding port ${httpPort}. Run start.bat / menu.bat as Administrator.`);
      }
      throw new Error(`Cannot bind port ${httpPort}: ${portCheck.code}`);
    }

    await this.init();
    await this.registerAccount();

    const orderPayload = {
      identifiers: [{ type: isIp ? 'ip' : 'dns', value: isIp ? identifier : identifier.toLowerCase() }],
    };
    if (isIp) {
      // Exact same Let's Encrypt profile 3x-ui uses in x-ui.sh (`--certificate-profile shortlived`)
      orderPayload.profile = 'shortlived';
    }

    this.onLog(`Creating order for ${identifier} (${isIp ? 'IP · shortlived 6-day' : 'Domain · 90-day'})...`);
    const orderRes = await this.signedRequest(this.directory.newOrder, orderPayload);
    if (orderRes.status !== 201 || !orderRes.json) {
      throw new Error(`Order rejected (${orderRes.status}): ${orderRes.json?.detail || orderRes.text}`);
    }
    const orderUrl = orderRes.headers.get('location');
    const order = orderRes.json;

    const authzUrl = order.authorizations[0];
    const authzRes = await this.signedRequest(authzUrl, null);
    if (!authzRes.json) throw new Error('Failed to fetch ACME authorization.');

    if (authzRes.json.status !== 'valid') {
      const challenge = (authzRes.json.challenges || []).find((c) => c.type === 'http-01');
      if (!challenge) throw new Error("No HTTP-01 challenge offered by Let's Encrypt.");

      const keyAuth = `${challenge.token}.${this.thumbprint}`;
      const challengeServer = await startHttp01Server(httpPort, challenge.token, keyAuth, this.onLog);

      try {
        this.onLog(`Listening on 0.0.0.0:${httpPort} — triggering HTTP-01 validation...`);
        const trig = await this.signedRequest(challenge.url, {});
        if (trig.status >= 400) {
          throw new Error(`Challenge trigger failed: ${trig.json?.detail || trig.text}`);
        }

        let status = 'pending';
        let lastErr = '';
        for (let i = 0; i < 30; i++) {
          await new Promise((r) => setTimeout(r, 2000));
          const poll = await this.signedRequest(authzUrl, null);
          status = poll.json?.status || 'pending';
          if (status === 'valid') break;
          if (status === 'invalid') {
            const c = (poll.json?.challenges || []).find((x) => x.type === 'http-01');
            lastErr = c?.error?.detail || JSON.stringify(poll.json);
            break;
          }
        }
        if (status !== 'valid') {
          throw new Error(`HTTP-01 validation failed for ${identifier}: ${lastErr || status}`);
        }
        this.onLog('Domain/IP ownership verified!');
      } finally {
        await new Promise((r) => challengeServer.close(r));
      }
    }

    this.onLog('Generating EC-256 key + CSR and downloading certificate...');
    const leafKp = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const csrDer = buildCsrDer(leafKp, identifier, isIp);
    const finRes = await this.signedRequest(order.finalize, { csr: csrDer.toString('base64url') });
    if (finRes.status >= 400) {
      throw new Error(`Order finalize failed (${finRes.status}): ${finRes.json?.detail || finRes.text}`);
    }

    let certUrl = finRes.json?.certificate;
    for (let i = 0; i < 20 && !certUrl; i++) {
      await new Promise((r) => setTimeout(r, 1500));
      const check = await this.signedRequest(orderUrl, null);
      if (check.json?.status === 'invalid') {
        throw new Error(`Order became invalid: ${JSON.stringify(check.json)}`);
      }
      certUrl = check.json?.certificate;
    }
    if (!certUrl) throw new Error('Certificate download URL never became ready.');

    const dl = await this.signedRequest(certUrl, null);
    if (dl.status !== 200 || !dl.text.includes('BEGIN CERTIFICATE')) {
      throw new Error(`Certificate download failed (HTTP ${dl.status}).`);
    }

    const certPem = dl.text;
    const keyPem = leafKp.privateKey.export({ type: 'pkcs8', format: 'pem' });
    const parsed = new crypto.X509Certificate(certPem);

    return {
      certPem,
      keyPem,
      expiresAt: new Date(parsed.validTo).getTime(),
      subject: parsed.subject,
      san: parsed.subjectAltName,
    };
  }
}

function startHttp01Server(port, token, keyAuth, onLog) {
  return new Promise((resolve, reject) => {
    const expectedPath = `/.well-known/acme-challenge/${token}`;
    const srv = http.createServer((req, res) => {
      const reqPath = (req.url || '').split('?')[0];
      if (reqPath === expectedPath) {
        onLog(`HTTP-01 challenge verified by Let's Encrypt (${req.socket.remoteAddress}).`);
        res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end(keyAuth);
      } else {
        res.writeHead(404);
        res.end('not found');
      }
    });
    srv.on('error', reject);
    srv.listen(port, '0.0.0.0', () => resolve(srv));
  });
}

// ── Public API for the Panel ─────────────────────────────────────────────────

function saveCertPair(certPem, keyPem, certsDir = CERTS_DIR) {
  const dir = certsDir || CERTS_DIR;
  const certFile = path.join(dir, 'fullchain.pem');
  const keyFile = path.join(dir, 'privkey.pem');
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(certFile, certPem, 'utf8');
  fs.writeFileSync(keyFile, keyPem, { encoding: 'utf8', mode: 0o600 });
  return { certPath: certFile, keyPath: keyFile };
}

function validateCertPair(certPath, keyPath) {
  if (!certPath || !keyPath || !fs.existsSync(certPath) || !fs.existsSync(keyPath)) {
    throw new Error('Certificate or private key file does not exist.');
  }
  const certPem = fs.readFileSync(certPath, 'utf8');
  const keyPem = fs.readFileSync(keyPath, 'utf8');
  const x509 = new crypto.X509Certificate(certPem);
  crypto.createPrivateKey(keyPem);
  return {
    certPath,
    keyPath,
    expiresAt: new Date(x509.validTo).getTime(),
    san: x509.subjectAltName,
  };
}

function readCertInfo(certPath = CERT_FILE) {
  if (!certPath || !fs.existsSync(certPath)) return null;
  try {
    const pem = fs.readFileSync(certPath, 'utf8');
    const x509 = new crypto.X509Certificate(pem);
    const expiresAt = new Date(x509.validTo).getTime();
    const daysLeft = Math.max(0, (expiresAt - Date.now()) / (24 * 60 * 60 * 1000));
    return {
      subject: x509.subject,
      issuer: x509.issuer,
      san: x509.subjectAltName,
      fingerprint256: x509.fingerprint256.replace(/:/g, '').toLowerCase(),
      validFrom: x509.validFrom,
      validTo: x509.validTo,
      expiresAt,
      daysLeft: Number(daysLeft.toFixed(1)),
      expired: expiresAt <= Date.now(),
    };
  } catch {
    return null;
  }
}

async function issueLetsEncrypt({ identifier, mode, httpPort = 80, staging = false, certsDir = CERTS_DIR, onLog = () => {} }) {
  const clean = String(identifier || '').trim();
  const isIp = mode === 'ip' || net.isIP(clean) !== 0;
  if (!clean) throw new Error('IP address or domain is required.');
  if (isIp && net.isIP(clean) === 0) throw new Error(`Invalid IP address: ${clean}`);

  const client = new AcmeClient({
    directoryUrl: staging ? LETSENCRYPT_STAGING : LETSENCRYPT_PROD,
    onLog,
  });
  const result = await client.issue({ identifier: clean, isIp, httpPort });
  const paths = saveCertPair(result.certPem, result.keyPem, certsDir);
  return {
    ...paths,
    mode: isIp ? 'acme-ip' : 'acme-domain',
    expiresAt: result.expiresAt,
    san: result.san,
  };
}

function issueSelfSigned(identifier, days = 365, certsDir = CERTS_DIR) {
  const clean = String(identifier || '127.0.0.1').trim();
  const result = generateSelfSignedCert(clean, days);
  const paths = saveCertPair(result.certPem, result.keyPem, certsDir);
  return {
    ...paths,
    mode: 'self-signed',
    expiresAt: result.expiresAt,
    san: result.san,
  };
}

/** Same 6 IPv4 providers 3x-ui uses in x-ui.sh so detection succeeds on Iranian & global VPSes. */
async function detectPublicIp() {
  const urls = [
    'https://api4.ipify.org',
    'https://ipv4.icanhazip.com',
    'https://v4.api.ipinfo.io/ip',
    'https://ipv4.myexternalip.com/raw',
    'https://4.ident.me',
    'https://check-host.net/ip',
  ];
  for (const u of urls) {
    try {
      const res = await fetch(u, { signal: AbortSignal.timeout(4000) });
      if (!res.ok) continue;
      const ip = (await res.text()).replace(/[\s"]/g, '');
      if (net.isIP(ip) === 4) return ip;
    } catch { /* try next */ }
  }
  return '';
}

function startAutoRenewLoop(db, { onRenewed = () => {}, onLog = () => {} } = {}) {
  const check = async () => {
    try {
      const sslMode = db.getSetting('ssl_mode', 'none');
      if (sslMode !== 'acme-ip' && sslMode !== 'acme-domain') return;
      const certPath = db.getSetting('ssl_cert_path', CERT_FILE);
      const info = readCertInfo(certPath);
      const renewThresholdDays = sslMode === 'acme-ip' ? 2.5 : 30;
      if (info && info.daysLeft > renewThresholdDays) return;

      const host = db.getSetting('panel_host', '');
      if (!host) return;
      onLog(`Auto-renewing SSL certificate for ${host} (${sslMode})...`);
      const res = await issueLetsEncrypt({
        identifier: host,
        mode: sslMode === 'acme-ip' ? 'ip' : 'domain',
        httpPort: 80,
        onLog,
      });
      db.setSetting('ssl_cert_path', res.certPath);
      db.setSetting('ssl_key_path', res.keyPath);
      db.setSetting('ssl_expires_at', String(res.expiresAt));
      onLog('SSL certificate renewed successfully.');
      await onRenewed(res);
    } catch (err) {
      onLog(`Auto-renew failed: ${err.message}`);
    }
  };

  const timer = setInterval(check, 6 * 60 * 60 * 1000);
  if (timer.unref) timer.unref();
  return timer;
}

module.exports = {
  CERTS_DIR,
  CERT_FILE,
  KEY_FILE,
  issueLetsEncrypt,
  issueSelfSigned,
  validateCertPair,
  generateSelfSignedCert,
  buildCsrDer,
  readCertInfo,
  detectPublicIp,
  checkPortFree,
  ensureFirewallPortOpen,
  startAutoRenewLoop,
};
