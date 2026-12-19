'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const https = require('node:https');
const { ROOT_DIR, generateRealityKeys, generateSecretPath } = require('./db');
const { verifyPassword } = require('./auth');
const acme = require('./acme-ssl');
const { buildClientLink, buildMultiLocationConfigs, buildSubscriptionPayload } = require('./link-builder');
const { buildPanelUrl, openWindowsFirewallPort } = require('./setup-wizard');
const { TelegramBotManager } = require('./telegram-bot');
const { CrimsonEngine } = require('./crimson-engine');

const PUBLIC_DIR = path.join(ROOT_DIR, 'public');
const MAX_BODY_BYTES = 1024 * 1024; // 1 MB

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.ttf': 'font/ttf',
  '.woff2': 'font/woff2',
};

function getClientIp(req) {
  return String(req.socket?.remoteAddress || 'unknown');
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        req.destroy();
        reject(new Error('حجم درخواست بیش از حد مجاز است.'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('بدنه JSON نامعتبر است.'));
      }
    });
    req.on('error', reject);
  });
}

function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none';"
  );
}

function sendJson(res, status, data, extraHeaders = {}) {
  setSecurityHeaders(res);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(JSON.stringify(data));
}

function send404(res) {
  res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end('404 page not found');
}

class PanelServer {
  constructor({ db, auth, lantern, xray, telegram = null, crimson = null }) {
    this.db = db;
    this.auth = auth;
    this.lantern = lantern;
    this.xray = xray;
    this.crimson = crimson || new CrimsonEngine(db);
    this.server = null;
    this.isHttps = false;
    this.listenHost = '0.0.0.0';
    this.port = 8000;
    this.sseClients = new Set();

    // Always guarantee TelegramBotManager is initialized even if caller didn't pass one
    this.telegram = telegram || new TelegramBotManager({
      db,
      lantern,
      xray,
      getServerMeta: () => ({ isHttps: this.isHttps, port: this.port }),
    });

    const broadcast = (event, payload) => {
      const frame = `event: ${event}\ndata: ${JSON.stringify(payload)}\n\n`;
      for (const res of this.sseClients) {
        try { res.write(frame); } catch { this.sseClients.delete(res); }
      }
    };
    this.lantern.on('log', (line) => broadcast('log', { source: 'pool', line }));
    this.lantern.on('status', (status) => broadcast('pool', status));
    this.xray.on('log', (line) => broadcast('log', { source: 'core', line }));
    this.xray.on('status', (status) => broadcast('core', status));
    if (this.telegram) {
      this.telegram.on('status', (status) => broadcast('telegram', status));
    }
    if (this.crimson) {
      this.crimson.on('status', (status) => broadcast('turbo', status));
    }
  }

  getSecretPath() {
    return String(this.db.getSetting('panel_path', '')).replace(/^\/+|\/+$/g, '');
  }

  _getLinkOpts() {
    const selfSigned = this.db.getSetting('ssl_mode') === 'self-signed';
    const certInfo = selfSigned ? acme.readCertInfo(this.db.getSetting('ssl_cert_path', '')) : null;
    const turboStatus = this.crimson ? this.crimson.getStatus() : null;
    return {
      allowInsecure: selfSigned,
      certSha256: certInfo?.fingerprint256 || '',
      outboundMode: this.db.getSetting('outbound_mode', 'pool'),
      nodes: this.lantern.getStatus().nodes || [],
      turboNode: turboStatus && turboStatus.enabled ? turboStatus : null,
    };
  }

  async start({ host = '0.0.0.0', port } = {}) {
    this.listenHost = host;
    const listenPort = port !== undefined ? Number(port) : (Number(this.db.getSetting('panel_port', '8000')) || 8000);
    const sslEnabled = this.db.getSetting('ssl_enabled') === '1';
    const certPath = this.db.getSetting('ssl_cert_path', '');
    const keyPath = this.db.getSetting('ssl_key_path', '');

    const handler = (req, res) => {
      this._handleRequest(req, res).catch((err) => {
        if (!res.headersSent) {
          sendJson(res, 500, { ok: false, error: err?.message || 'خطای داخلی سرور' });
        }
      });
    };

    if (sslEnabled && certPath && keyPath && fs.existsSync(certPath) && fs.existsSync(keyPath)) {
      const cert = fs.readFileSync(certPath, 'utf8');
      const key = fs.readFileSync(keyPath, 'utf8');
      this.server = https.createServer({ cert, key }, handler);
      this.isHttps = true;
    } else {
      this.server = http.createServer(handler);
      this.isHttps = false;
    }

    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(listenPort, host, () => {
        this.server.removeListener('error', reject);
        const addr = this.server.address();
        this.port = typeof addr === 'object' && addr ? addr.port : listenPort;
        resolve();
      });
    });

    return { port: this.port, https: this.isHttps };
  }

  reloadTlsContext() {
    if (!this.isHttps || !this.server || typeof this.server.setSecureContext !== 'function') return false;
    const certPath = this.db.getSetting('ssl_cert_path', '');
    const keyPath = this.db.getSetting('ssl_key_path', '');
    if (!certPath || !keyPath || !fs.existsSync(certPath) || !fs.existsSync(keyPath)) return false;
    this.server.setSecureContext({
      cert: fs.readFileSync(certPath, 'utf8'),
      key: fs.readFileSync(keyPath, 'utf8'),
    });
    return true;
  }

  async restart() {
    const host = this.listenHost || '0.0.0.0';
    const port = Number(this.db.getSetting('panel_port', String(this.port))) || this.port;
    await this.stop();
    return this.start({ host, port });
  }

  async stop() {
    if (this.telegram) {
      try { this.telegram.stop(); } catch { /* ignore */ }
    }
    if (this.crimson) {
      try { this.crimson.stop(); } catch { /* ignore */ }
    }
    for (const res of this.sseClients) {
      try { res.end(); } catch { /* ignore */ }
    }
    this.sseClients.clear();
    if (!this.server) return;
    const srv = this.server;
    this.server = null;
    await new Promise((resolve) => srv.close(resolve));
  }

  _getAllowedOrigins() {
    const raw = this.db.getSetting('allowed_origins', '') || '';
    return raw
      .split(/[,\s]+/)
      .map((o) => o.trim().replace(/\/+$/, '').toLowerCase())
      .filter((o) => /^https?:\/\/[a-z0-9.-]+(?::\d+)?$/.test(o));
  }

  _applyCors(req, res) {
    const origin = String(req.headers.origin || '').trim().replace(/\/+$/, '');
    if (!origin) return { isCors: false, allowed: false, origin: '' };
    const allowlist = this._getAllowedOrigins();
    const allowed = allowlist.includes(origin.toLowerCase());
    if (allowed) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization, X-CSRF-Token');
      res.setHeader('Access-Control-Max-Age', '600');
    }
    return { isCors: true, allowed, origin };
  }

  async _handleRequest(req, res) {
    const parsedUrl = new URL(req.url || '/', 'http://127.0.0.1');
    const pathname = parsedUrl.pathname;
    const cors = this._applyCors(req, res);

    // Handle CORS preflight strictly for allowlisted origins (GitHub Pages / Custom Domain)
    if (req.method === 'OPTIONS') {
      if (cors.isCors && cors.allowed) {
        res.writeHead(204);
        res.end();
        return;
      }
      return send404(res);
    }

    // 1. Safe public static assets strictly for the Customer Subscription Portal (never exposes admin secret path)
    if (req.method === 'GET' && pathname.startsWith('/sub-assets/')) {
      const rel = pathname.slice('/sub-assets/'.length);
      const allowed = /^(css\/app\.css|js\/sub\.js|js\/qrcode\.min\.js|font\/IRANSansXFaNum-(Regular|Medium|Bold)\.ttf)$/;
      if (!allowed.test(rel)) return send404(res);
      return this._serveStatic(rel, res);
    }

    // 2. Public Subscription Portal & V2Ray App Subscription endpoint: /sub/<subId>
    const subPrefix = '/' + (this.db.getSetting('sub_path', 'sub').replace(/^\/+|\/+$/g, '') || 'sub') + '/';
    if (req.method === 'GET' && this.db.getSetting('sub_enabled', '1') === '1' && pathname.startsWith(subPrefix)) {
      return this._handleSubscription(pathname.slice(subPrefix.length), parsedUrl, req, res);
    }

    // 3. Secret Path Gate: anything outside /<SECRET_PATH> returns plain 404
    const secret = this.getSecretPath();
    const base = secret ? `/${secret}` : '';
    if (secret) {
      if (pathname !== base && !pathname.startsWith(base + '/')) {
        return send404(res);
      }
    }

    if (secret && pathname === base) {
      res.writeHead(302, { Location: base + '/' });
      res.end();
      return;
    }

    const subPath = secret ? pathname.slice(base.length) : pathname;
    const cookiePath = secret ? base : '/';

    // 4. Static assets under /<secret>/css/*, /js/*, /font/*
    if (req.method === 'GET' && (subPath.startsWith('/css/') || subPath.startsWith('/js/') || subPath.startsWith('/font/'))) {
      return this._serveStatic(subPath.slice(1), res);
    }

    // 5. Auth endpoints
    if (subPath === '/api/auth/login' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const result = this.auth.authenticate(body.username, body.password, getClientIp(req));
      if (!result.ok) return sendJson(res, result.status, { ok: false, error: result.error });
      const payload = {
        ok: true,
        username: result.username,
        csrfToken: result.csrfToken,
      };
      // For allowlisted cross-origin UIs (GitHub Pages / Custom Domain), also return Bearer session token
      if (cors.isCors && cors.allowed) {
        payload.sessionToken = result.token;
      }
      return sendJson(res, 200, payload, {
        'Set-Cookie': this.auth.buildSessionCookie(result.token, { secure: this.isHttps, pathPrefix: cookiePath }),
      });
    }

    if (subPath === '/api/auth/logout' && req.method === 'POST') {
      const session = this.auth.verifyRequest(req);
      if (session && !this.auth.verifyCsrf(req, session)) {
        return sendJson(res, 403, { ok: false, error: 'توکن امنیتی CSRF نامعتبر است.' });
      }
      this.auth.logout(req);
      return sendJson(res, 200, { ok: true }, {
        'Set-Cookie': this.auth.buildClearCookie({ secure: this.isHttps, pathPrefix: cookiePath }),
      });
    }

    // 6. Login page & App shell HTML
    const session = this.auth.verifyRequest(req);

    if (req.method === 'GET' && (subPath === '/' || subPath === '/index.html')) {
      if (!session) {
        return this._serveHtml('login.html', res, { basePath: base });
      }
      return this._serveHtml('index.html', res, { basePath: base, csrfToken: session.csrf_token });
    }

    if (req.method === 'GET' && subPath === '/login') {
      return this._serveHtml('login.html', res, { basePath: base });
    }

    // 7. Authenticated APIs
    if (subPath.startsWith('/api/')) {
      if (!session) {
        return sendJson(res, 401, { ok: false, error: 'نشست شما منقضی شده است. دوباره وارد شوید.' });
      }
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        if (!this.auth.verifyCsrf(req, session)) {
          return sendJson(res, 403, { ok: false, error: 'درخواست نامعتبر (CSRF).' });
        }
      }
      return this._handleApi(req, res, subPath, parsedUrl, session);
    }

    return send404(res);
  }

  _handleSubscription(rawTail, parsedUrl, req, res) {
    const isJsonInfo = rawTail.endsWith('/info');
    const cleanId = (isJsonInfo ? rawTail.slice(0, -5) : rawTail).replace(/\/+$/, '').trim();
    if (!cleanId || cleanId.includes('/')) return send404(res);

    const clients = this.db.getClientsBySubId(cleanId);
    if (!clients.length) return send404(res);

    const host = this.db.getSetting('panel_host', '127.0.0.1');
    const proto = this.isHttps ? 'https' : 'http';
    const subPrefix = this.db.getSetting('sub_path', 'sub').replace(/^\/+|\/+$/g, '') || 'sub';
    const subUrl = `${proto}://${host}:${this.port}/${subPrefix}/${cleanId}`;
    const brandName = this.db.getSetting('brand_name', 'VortexX Pro') || 'VortexX Pro';
    const linkOpts = this._getLinkOpts();

    const pairs = [];
    for (const c of clients) {
      const ib = this.db.getInbound(c.inbound_id);
      if (ib) pairs.push({ client: c, inbound: ib });
    }
    const payload = buildSubscriptionPayload(pairs, host, linkOpts);

    // JSON metadata for the Customer Subscription Web Portal
    if (isJsonInfo) {
      const primary = clients[0];
      let up = 0;
      let down = 0;
      let total = 0;
      let expire = 0;
      for (const c of clients) {
        up += c.up_bytes || 0;
        down += c.down_bytes || 0;
        if (c.total_bytes > 0) total += c.total_bytes;
        if (c.expiry_time > 0 && (expire === 0 || c.expiry_time < expire)) expire = c.expiry_time;
      }
      return sendJson(res, 200, {
        ok: true,
        brandName,
        customerName: primary.name,
        status: primary.status,
        enabled: primary.enabled,
        limitIp: primary.limit_ip || 0,
        upBytes: up,
        downBytes: down,
        usedBytes: up + down,
        totalBytes: total,
        expiryTime: expire,
        subUrl,
        configs: payload.configs,
      });
    }

    // Browser detection: show rich Customer Portal HTML unless `?raw=1` or non-browser client
    const accept = String(req.headers.accept || '').toLowerCase();
    const ua = String(req.headers['user-agent'] || '').toLowerCase();
    const isV2rayApp = /(v2ray|hiddify|nekobox|streisand|shadowrocket|clash|sing-box|singbox|karing|foxy|matsuri|curl|wget)/i.test(ua);
    const wantsHtml = parsedUrl.searchParams.get('raw') !== '1' && accept.includes('text/html') && !isV2rayApp;

    if (wantsHtml) {
      return this._serveHtml('sub.html', res, {
        subId: cleanId,
        subPrefix,
        brandName,
      });
    }

    // Standard V2Ray / Hiddify / v2rayNG Base64 subscription response with exact traffic & expiry headers
    res.writeHead(200, {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store',
      'Subscription-Userinfo': payload.userinfoHeader,
      'Profile-Update-Interval': '12',
      'Profile-Web-Page-Url': subUrl,
      'Profile-Title': 'base64:' + Buffer.from(brandName, 'utf8').toString('base64'),
    });
    res.end(payload.bodyBase64);
  }

  _serveStatic(relPath, res) {
    const normalized = path.normalize(relPath).replace(/^(\.\.(\/|\\|$))+/, '');
    const full = path.resolve(PUBLIC_DIR, normalized);
    if (!full.startsWith(PUBLIC_DIR + path.sep)) return send404(res);
    if (!fs.existsSync(full) || !fs.statSync(full).isFile()) return send404(res);
    const ext = path.extname(full).toLowerCase();
    setSecurityHeaders(res);
    res.writeHead(200, {
      'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
      'Cache-Control': ext === '.ttf' || ext === '.woff2' ? 'public, max-age=604800' : 'no-cache',
    });
    fs.createReadStream(full).pipe(res);
  }

  _serveHtml(filename, res, meta = {}) {
    const full = path.join(PUBLIC_DIR, filename);
    if (!fs.existsSync(full)) return send404(res);
    let html = fs.readFileSync(full, 'utf8');
    const brandName = meta.brandName || this.db.getSetting('brand_name', 'VortexX Pro') || 'VortexX Pro';
    html = html
      .replace(/__BASE_PATH__/g, meta.basePath || '')
      .replace(/__CSRF_TOKEN__/g, meta.csrfToken || '')
      .replace(/__SUB_ID__/g, meta.subId || '')
      .replace(/__SUB_PREFIX__/g, meta.subPrefix || 'sub')
      .replace(/__BRAND_NAME__/g, brandName.replace(/[<>"'&]/g, ''));
    setSecurityHeaders(res);
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
    });
    res.end(html);
  }

  async _handleApi(req, res, subPath, parsedUrl, session) {
    const method = req.method;

    // ── Auth info ──
    if (subPath === '/api/auth/me' && method === 'GET') {
      return sendJson(res, 200, {
        ok: true,
        username: session.username,
        csrfToken: session.csrf_token,
        brandName: this.db.getSetting('brand_name', 'VortexX Pro'),
        features: {
          telegramBot: this.db.getSetting('tg_feature_enabled', '0') === '1',
        },
      });
    }

    if (subPath === '/api/auth/change-password' && method === 'POST') {
      const body = await readJsonBody(req);
      const currentPass = String(body.currentPassword || '');
      const newPass = String(body.newPassword || '');
      const newUser = String(body.newUsername || this.db.getSetting('admin_username', 'admin')).trim();
      const storedHash = this.db.getSetting('admin_password_hash', '');
      if (!verifyPassword(currentPass, storedHash)) {
        return sendJson(res, 400, { ok: false, error: 'رمز عبور فعلی اشتباه است.' });
      }
      this.auth.setCredentials(newUser, newPass);
      return sendJson(res, 200, { ok: true, username: newUser });
    }

    // ── Live SSE stream ──
    if (subPath === '/api/events' && method === 'GET') {
      setSecurityHeaders(res);
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache',
        Connection: 'keep-alive',
      });
      res.write(`event: init\ndata: ${JSON.stringify({
        pool: this.lantern.getStatus(),
        core: this.xray.getStatus(),
        turbo: this.crimson ? this.crimson.getStatus() : null,
      })}\n\n`);
      this.sseClients.add(res);
      req.on('close', () => this.sseClients.delete(res));
      return;
    }

    // ── Overview ──
    if (subPath === '/api/overview' && method === 'GET') {
      const totalMem = os.totalmem();
      const freeMem = os.freemem();
      const certPath = this.db.getSetting('ssl_cert_path', '');
      const poolStatus = this.lantern.getStatus();
      const coreStatus = this.xray.getStatus();
      const online = this.xray.getOnlineSnapshot();
      const allClients = this.db.listClients();
      const now = Date.now();
      const threeDays = 3 * 24 * 60 * 60 * 1000;

      const onlineClients = allClients
        .filter((c) => online.byEmail[c.email])
        .map((c) => ({
          id: c.id,
          name: c.name,
          email: c.email,
          protocol: c.inbound_protocol,
          port: c.inbound_port,
          limitIp: c.limit_ip || 0,
          onlineCount: online.byEmail[c.email].onlineCount,
          onlineIps: online.byEmail[c.email].onlineIps,
          usedBytes: c.used_bytes,
          totalBytes: c.total_bytes,
        }));

      const topClients = allClients
        .slice()
        .sort((a, b) => (b.used_bytes || 0) - (a.used_bytes || 0))
        .slice(0, 5)
        .map((c) => ({
          id: c.id,
          name: c.name,
          usedBytes: c.used_bytes,
          totalBytes: c.total_bytes,
          status: c.status,
        }));

      const expiringSoon = allClients
        .filter((c) => c.enabled && c.expiry_time > now && (c.expiry_time - now) <= threeDays)
        .sort((a, b) => a.expiry_time - b.expiry_time)
        .slice(0, 6)
        .map((c) => ({
          id: c.id,
          name: c.name,
          expiryTime: c.expiry_time,
          usedBytes: c.used_bytes,
          totalBytes: c.total_bytes,
        }));

      return sendJson(res, 200, {
        ok: true,
        brandName: this.db.getSetting('brand_name', 'VortexX Pro'),
        features: {
          telegramBot: this.db.getSetting('tg_feature_enabled', '0') === '1',
        },
        panelUrl: buildPanelUrl(this.db),
        host: this.db.getSetting('panel_host', '127.0.0.1'),
        hostMode: this.db.getSetting('host_mode', 'ip'),
        sslEnabled: this.db.getSetting('ssl_enabled') === '1',
        sslMode: this.db.getSetting('ssl_mode', 'none'),
        sslInfo: acme.readCertInfo(certPath),
        summary: this.db.getSummaryStats(),
        online: {
          ...online,
          clients: onlineClients,
        },
        topClients,
        expiringSoon,
        pool: poolStatus,
        core: coreStatus,
        turbo: this.crimson ? this.crimson.getStatus() : null,
        lantern: poolStatus,
        xray: coreStatus,
        telegram: this.telegram ? this.telegram.getStatus() : null,
        accounting: this.db.getAccountingSummary(),
        system: {
          platform: process.platform,
          arch: process.arch,
          nodeVersion: process.version,
          uptimeSec: Math.floor(process.uptime()),
          osUptimeSec: Math.floor(os.uptime()),
          cpuCount: os.cpus().length,
          memTotal: totalMem,
          memUsed: totalMem - freeMem,
          memPct: Math.round(((totalMem - freeMem) / totalMem) * 100),
        },
      });
    }

    // ── Inbounds CRUD ──
    if (subPath === '/api/inbounds' && method === 'GET') {
      return sendJson(res, 200, { ok: true, inbounds: this.db.listInbounds() });
    }
    if (subPath === '/api/inbounds/gen-reality' && method === 'POST') {
      return sendJson(res, 200, { ok: true, ...generateRealityKeys() });
    }
    if (subPath === '/api/inbounds' && method === 'POST') {
      const body = await readJsonBody(req);
      const inbound = this.db.createInbound(body);
      await this.xray.reload();
      return sendJson(res, 201, { ok: true, inbound });
    }
    const ibMatch = /^\/api\/inbounds\/(\d+)$/.exec(subPath);
    if (ibMatch) {
      const id = Number(ibMatch[1]);
      if (method === 'PUT') {
        const body = await readJsonBody(req);
        const inbound = this.db.updateInbound(id, body);
        await this.xray.reload();
        return sendJson(res, 200, { ok: true, inbound });
      }
      if (method === 'DELETE') {
        this.db.deleteInbound(id);
        await this.xray.reload();
        return sendJson(res, 200, { ok: true });
      }
    }

    // ── Clients CRUD ──
    if (subPath === '/api/clients' && method === 'GET') {
      const host = this.db.getSetting('panel_host', '127.0.0.1');
      const proto = this.isHttps ? 'https' : 'http';
      const subPrefix = this.db.getSetting('sub_path', 'sub').replace(/^\/+|\/+$/g, '') || 'sub';
      const inbounds = new Map(this.db.listInbounds().map((i) => [i.id, i]));
      const linkOpts = this._getLinkOpts();
      const online = this.xray.getOnlineSnapshot();
      const clients = this.db.listClients().map((c) => {
        const ib = inbounds.get(c.inbound_id);
        const on = online.byEmail[c.email];
        const locationConfigs = ib ? buildMultiLocationConfigs(c, ib, host, linkOpts.nodes, linkOpts) : [];
        return {
          ...c,
          onlineCount: on ? on.onlineCount : 0,
          onlineIps: on ? on.onlineIps : [],
          link: locationConfigs[0]?.link || (ib ? buildClientLink(c, ib, host, linkOpts) : ''),
          locationConfigs,
          subUrl: `${proto}://${host}:${this.port}/${subPrefix}/${c.sub_id}`,
        };
      });
      return sendJson(res, 200, { ok: true, clients });
    }
    if (subPath === '/api/clients/bulk' && method === 'POST') {
      const body = await readJsonBody(req);
      const created = this.db.createBulkClients(body);
      await this.xray.reload();
      const ib = this.db.getInbound(Number(body.inbound_id));
      const host = this.db.getSetting('panel_host', '127.0.0.1');
      const proto = this.isHttps ? 'https' : 'http';
      const subPrefix = this.db.getSetting('sub_path', 'sub').replace(/^\/+|\/+$/g, '') || 'sub';
      const linkOpts = this._getLinkOpts();
      return sendJson(res, 201, {
        ok: true,
        clients: created.map((c) => ({
          ...c,
          link: ib ? buildClientLink(c, ib, host, linkOpts) : '',
          subUrl: `${proto}://${host}:${this.port}/${subPrefix}/${c.sub_id}`,
        })),
      });
    }
    if (subPath === '/api/clients' && method === 'POST') {
      const body = await readJsonBody(req);
      const client = this.db.createClient(body);
      await this.xray.reload();
      const ib = this.db.getInbound(client.inbound_id);
      const host = this.db.getSetting('panel_host', '127.0.0.1');
      const proto = this.isHttps ? 'https' : 'http';
      const subPrefix = this.db.getSetting('sub_path', 'sub').replace(/^\/+|\/+$/g, '') || 'sub';
      const linkOpts = this._getLinkOpts();
      const locationConfigs = ib ? buildMultiLocationConfigs(client, ib, host, linkOpts.nodes, linkOpts) : [];
      return sendJson(res, 201, {
        ok: true,
        client: {
          ...client,
          link: locationConfigs[0]?.link || (ib ? buildClientLink(client, ib, host, linkOpts) : ''),
          locationConfigs,
          subUrl: `${proto}://${host}:${this.port}/${subPrefix}/${client.sub_id}`,
        },
      });
    }
    const clRenewMatch = /^\/api\/clients\/(\d+)\/renew$/.exec(subPath);
    if (clRenewMatch && method === 'POST') {
      const body = await readJsonBody(req);
      const client = this.db.renewClient(Number(clRenewMatch[1]), {
        days: Number(body.days || 30),
        resetTraffic: body.resetTraffic !== false,
      });
      await this.xray.reload();
      return sendJson(res, 200, { ok: true, client });
    }
    const clResetMatch = /^\/api\/clients\/(\d+)\/reset-traffic$/.exec(subPath);
    if (clResetMatch && method === 'POST') {
      const client = this.db.resetClientTraffic(Number(clResetMatch[1]));
      await this.xray.reload();
      return sendJson(res, 200, { ok: true, client });
    }
    const clMatch = /^\/api\/clients\/(\d+)$/.exec(subPath);
    if (clMatch) {
      const id = Number(clMatch[1]);
      if (method === 'PUT') {
        const body = await readJsonBody(req);
        const client = this.db.updateClient(id, body);
        await this.xray.reload();
        return sendJson(res, 200, { ok: true, client });
      }
      if (method === 'DELETE') {
        this.db.deleteClient(id);
        await this.xray.reload();
        return sendJson(res, 200, { ok: true });
      }
    }

    // ── Exit Pool controls (white-label `/api/pool/*` + legacy `/api/lantern/*`) ──
    if ((subPath === '/api/pool/start' || subPath === '/api/lantern/start') && method === 'POST') {
      return sendJson(res, 200, await this.lantern.start());
    }
    if ((subPath === '/api/pool/stop' || subPath === '/api/lantern/stop') && method === 'POST') {
      return sendJson(res, 200, this.lantern.stop());
    }
    if ((subPath === '/api/pool/rotate' || subPath === '/api/lantern/rotate') && method === 'POST') {
      const body = await readJsonBody(req);
      return sendJson(res, 200, await this.lantern.rotateIdentity(body.nodeIndex));
    }
    if ((subPath === '/api/pool/logs' || subPath === '/api/lantern/logs') && method === 'GET') {
      return sendJson(res, 200, { ok: true, logs: this.lantern.getLogs() });
    }

    // ── Core (Xray) controls ──
    if ((subPath === '/api/core/start' || subPath === '/api/xray/start') && method === 'POST') {
      return sendJson(res, 200, await this.xray.start());
    }
    if ((subPath === '/api/core/stop' || subPath === '/api/xray/stop') && method === 'POST') {
      return sendJson(res, 200, this.xray.stop());
    }
    if ((subPath === '/api/core/reload' || subPath === '/api/xray/reload') && method === 'POST') {
      return sendJson(res, 200, await this.xray.reload());
    }
    if ((subPath === '/api/core/config' || subPath === '/api/xray/config') && method === 'GET') {
      return sendJson(res, 200, { ok: true, config: this.xray.buildConfig() });
    }
    if ((subPath === '/api/core/logs' || subPath === '/api/xray/logs') && method === 'GET') {
      return sendJson(res, 200, { ok: true, logs: this.xray.getLogs() });
    }

    // ── Client Groups (Sub-branches / Categories) ──
    if (subPath === '/api/groups' && method === 'GET') {
      return sendJson(res, 200, { ok: true, groups: this.db.listGroups() });
    }
    if (subPath === '/api/groups' && method === 'POST') {
      const body = await readJsonBody(req);
      const group = this.db.createGroup(body);
      return sendJson(res, 201, { ok: true, group });
    }
    const grpMatch = /^\/api\/groups\/(\d+)$/.exec(subPath);
    if (grpMatch) {
      const id = Number(grpMatch[1]);
      if (method === 'PUT') {
        const body = await readJsonBody(req);
        const group = this.db.updateGroup(id, body);
        return sendJson(res, 200, { ok: true, group });
      }
      if (method === 'DELETE') {
        this.db.deleteGroup(id);
        return sendJson(res, 200, { ok: true });
      }
    }

    // ── Telegram Bot Module Gate ──
    if (subPath.startsWith('/api/telegram/')) {
      if (this.db.getSetting('tg_feature_enabled', '0') !== '1') {
        return sendJson(res, 403, { ok: false, error: 'ماژول ربات تلگرام در این پنل غیرفعال است. (برای فعال‌سازی از menu.bat گزینه 10 استفاده کنید)' });
      }
    }

    // ── Telegram Bot Config, Admins, Plans & Orders ──
    if (subPath === '/api/telegram/config' && method === 'GET') {
      return sendJson(res, 200, {
        ok: true,
        config: this.db.getTelegramSettings(),
        status: this.telegram ? this.telegram.getStatus() : null,
        admins: this.db.listTgAdmins(),
        plans: this.db.listTgPlans(),
        groups: this.db.listGroups(),
        orders: this.db.listTgOrders({ limit: 80 }),
      });
    }

    if (subPath === '/api/telegram/config' && method === 'PUT') {
      const body = await readJsonBody(req);
      if (body.tg_bot_token !== undefined) this.db.setSetting('tg_bot_token', String(body.tg_bot_token).trim());
      if (body.tg_enabled !== undefined) this.db.setSetting('tg_enabled', body.tg_enabled ? '1' : '0');
      if (body.tg_use_proxy !== undefined) this.db.setSetting('tg_use_proxy', body.tg_use_proxy ? '1' : '0');
      if (body.tg_card_number !== undefined) this.db.setSetting('tg_card_number', String(body.tg_card_number).trim().slice(0, 64));
      if (body.tg_card_holder !== undefined) this.db.setSetting('tg_card_holder', String(body.tg_card_holder).trim().slice(0, 80));
      if (body.tg_price_per_gb_rial !== undefined) {
        const ppg = Math.max(0, Math.round(Number(body.tg_price_per_gb_rial || 0)));
        this.db.setSetting('tg_price_per_gb_rial', String(ppg));
      }
      if (body.tg_support_username !== undefined) {
        this.db.setSetting('tg_support_username', String(body.tg_support_username).replace(/^@+/, '').trim().slice(0, 64));
      }
      if (body.tg_channel_url !== undefined) {
        this.db.setSetting('tg_channel_url', String(body.tg_channel_url).trim().slice(0, 160));
      }
      if (body.tg_welcome_text !== undefined) {
        this.db.setSetting('tg_welcome_text', String(body.tg_welcome_text).slice(0, 1500));
      }
      if (body.tg_guide_text !== undefined) {
        this.db.setSetting('tg_guide_text', String(body.tg_guide_text).slice(0, 3000));
      }

      const touchesBotConn = (
        body.tg_bot_token !== undefined ||
        body.tg_enabled !== undefined ||
        body.tg_use_proxy !== undefined
      );

      let botResult = null;
      if (this.telegram && touchesBotConn) {
        const cfg = this.db.getTelegramSettings();
        if (cfg.tg_enabled && cfg.tg_bot_token) {
          botResult = await this.telegram.start();
        } else {
          this.telegram.stop();
        }
      }
      return sendJson(res, 200, {
        ok: true,
        config: this.db.getTelegramSettings(),
        status: this.telegram ? this.telegram.getStatus() : null,
        botResult,
      });
    }

    if (subPath === '/api/telegram/test' && method === 'POST') {
      if (!this.telegram) return sendJson(res, 500, { ok: false, error: 'موتور ربات تلگرام فعال نیست.' });
      const body = await readJsonBody(req);
      if (body.tg_use_proxy !== undefined) this.db.setSetting('tg_use_proxy', body.tg_use_proxy ? '1' : '0');
      const token = String(body.tg_bot_token || this.db.getSetting('tg_bot_token', '')).trim();
      if (!token) return sendJson(res, 400, { ok: false, error: 'ابتدا توکن BotFather را وارد کنید.' });
      const t0 = Date.now();
      try {
        const me = await this.telegram.verifyToken(token);
        return sendJson(res, 200, {
          ok: true,
          bot: me,
          route: this.telegram.lastRoute,
          ms: Date.now() - t0,
          status: this.telegram.getStatus(),
        });
      } catch (err) {
        return sendJson(res, 200, {
          ok: false,
          error: err.message,
          ms: Date.now() - t0,
          status: this.telegram.getStatus(),
        });
      }
    }

    if (subPath === '/api/telegram/start' && method === 'POST') {
      if (!this.telegram) return sendJson(res, 500, { ok: false, error: 'موتور ربات تلگرام فعال نیست.' });
      const body = await readJsonBody(req).catch(() => ({}));
      if (body.tg_bot_token !== undefined && String(body.tg_bot_token).trim()) {
        this.db.setSetting('tg_bot_token', String(body.tg_bot_token).trim());
      }
      if (body.tg_use_proxy !== undefined) {
        this.db.setSetting('tg_use_proxy', body.tg_use_proxy ? '1' : '0');
      }
      this.db.setSetting('tg_enabled', '1');
      const r = await this.telegram.start();
      return sendJson(res, 200, {
        ok: true,
        connected: Boolean(r.connected),
        bot: r.bot || null,
        route: r.route || this.telegram.lastRoute,
        connectError: r.connected ? '' : (r.error || ''),
        status: this.telegram.getStatus(),
      });
    }

    if (subPath === '/api/telegram/stop' && method === 'POST') {
      this.db.setSetting('tg_enabled', '0');
      const r = this.telegram ? this.telegram.stop() : { ok: true };
      return sendJson(res, 200, { ok: true, ...r, status: this.telegram ? this.telegram.getStatus() : null });
    }

    if (subPath === '/api/telegram/broadcast' && method === 'POST') {
      if (!this.telegram) return sendJson(res, 500, { ok: false, error: 'موتور ربات تلگرام فعال نیست.' });
      const body = await readJsonBody(req);
      const resBc = await this.telegram.broadcastMessage(body.message || body.text || '');
      return sendJson(res, 200, { ok: true, ...resBc });
    }

    if (subPath === '/api/telegram/admins' && method === 'POST') {
      const body = await readJsonBody(req);
      const admin = this.db.addTgAdmin(body);
      return sendJson(res, 201, { ok: true, admin, admins: this.db.listTgAdmins() });
    }
    const tgAdmMatch = /^\/api\/telegram\/admins\/(\d+)$/.exec(subPath);
    if (tgAdmMatch && method === 'DELETE') {
      this.db.removeTgAdmin(Number(tgAdmMatch[1]));
      return sendJson(res, 200, { ok: true, admins: this.db.listTgAdmins() });
    }

    if (subPath === '/api/telegram/plans' && method === 'GET') {
      return sendJson(res, 200, { ok: true, plans: this.db.listTgPlans() });
    }
    if (subPath === '/api/telegram/plans' && method === 'POST') {
      const body = await readJsonBody(req);
      const plan = this.db.createTgPlan(body);
      return sendJson(res, 201, { ok: true, plan, plans: this.db.listTgPlans() });
    }
    const tgPlanMatch = /^\/api\/telegram\/plans\/(\d+)$/.exec(subPath);
    if (tgPlanMatch) {
      const id = Number(tgPlanMatch[1]);
      if (method === 'PUT') {
        const body = await readJsonBody(req);
        const plan = this.db.updateTgPlan(id, body);
        return sendJson(res, 200, { ok: true, plan, plans: this.db.listTgPlans() });
      }
      if (method === 'DELETE') {
        this.db.deleteTgPlan(id);
        return sendJson(res, 200, { ok: true, plans: this.db.listTgPlans() });
      }
    }

    if (subPath === '/api/telegram/orders' && method === 'GET') {
      const status = parsedUrl.searchParams.get('status') || 'all';
      return sendJson(res, 200, { ok: true, orders: this.db.listTgOrders({ status, limit: 150 }) });
    }
    const tgOrdActMatch = /^\/api\/telegram\/orders\/(\d+)\/(approve|reject)$/.exec(subPath);
    if (tgOrdActMatch && method === 'POST') {
      if (!this.telegram) return sendJson(res, 500, { ok: false, error: 'ماژول ربات در دسترس نیست.' });
      const id = Number(tgOrdActMatch[1]);
      const action = tgOrdActMatch[2];
      const body = await readJsonBody(req);
      if (action === 'approve') {
        const r = await this.telegram.approveOrder(id, `پنل (${session.username})`);
        return sendJson(res, 200, { ok: true, ...r });
      }
      const r = await this.telegram.rejectOrder(id, `پنل (${session.username})`, body.reason || '');
      return sendJson(res, 200, { ok: true, ...r });
    }

    // ── Accounting & Financial Ledger ──
    if (subPath === '/api/accounting' && method === 'GET') {
      const type = parsedUrl.searchParams.get('type') || 'all';
      return sendJson(res, 200, {
        ok: true,
        summary: this.db.getAccountingSummary(),
        entries: this.db.listAccounting({ type, limit: 300 }),
        pendingOrders: this.db.listTgOrders({ status: 'pending', limit: 50 }),
        recentOrders: this.db.listTgOrders({ limit: 50 }),
      });
    }
    if (subPath === '/api/accounting/entries' && method === 'POST') {
      const body = await readJsonBody(req);
      const entry = this.db.addAccountingEntry({
        ...body,
        created_by: session.username,
      });
      return sendJson(res, 201, { ok: true, entry, summary: this.db.getAccountingSummary() });
    }
    const accDelMatch = /^\/api\/accounting\/entries\/(\d+)$/.exec(subPath);
    if (accDelMatch && method === 'DELETE') {
      this.db.deleteAccountingEntry(Number(accDelMatch[1]));
      return sendJson(res, 200, { ok: true, summary: this.db.getAccountingSummary() });
    }
    if (subPath === '/api/accounting/export.csv' && method === 'GET') {
      const entries = this.db.listAccounting({ limit: 1000 });
      const csvCell = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
      const header = ['ID', 'Type', 'Category', 'Amount_Rial', 'Title', 'Note', 'Telegram_User', 'By', 'Date'];
      const rows = entries.map((e) => [
        e.id, e.type, e.category, e.amount_rial, e.title, e.note, e.tg_username, e.created_by,
        new Date(e.created_at).toISOString(),
      ].map(csvCell).join(','));
      const csv = '\uFEFF' + [header.join(','), ...rows].join('\r\n');
      setSecurityHeaders(res);
      res.writeHead(200, {
        'Content-Type': 'text/csv; charset=utf-8',
        'Content-Disposition': 'attachment; filename="vortexx-accounting.csv"',
      });
      res.end(csv);
      return;
    }

    // ── CrimsonX Turbo Ultra-Speed Engine API ──
    if (subPath === '/api/turbo/status' && method === 'GET') {
      const status = await this.crimson.probe();
      return sendJson(res, 200, { ok: true, status });
    }

    if (subPath === '/api/turbo/settings' && method === 'PUT') {
      const body = await readJsonBody(req);
      this.db.setSetting('crimson_user_configured', '1');
      if (body.enabled !== undefined) this.db.setSetting('crimson_enabled', body.enabled ? '1' : '0');
      if (body.host !== undefined) {
        const h = String(body.host).trim() || '127.0.0.1';
        this.db.setSetting('crimson_host', h);
      }
      if (body.port !== undefined) {
        const p = Number(body.port);
        if (!Number.isInteger(p) || p < 1 || p > 65535) {
          return sendJson(res, 400, { ok: false, error: 'پورت CrimsonX باید بین 1 تا 65535 باشد.' });
        }
        this.db.setSetting('crimson_port', String(p));
      }
      if (body.label !== undefined) {
        const lbl = String(body.label).trim().slice(0, 40) || 'توربو فوق‌سریع';
        this.db.setSetting('crimson_label', lbl);
      }
      if (body.exePath !== undefined) {
        this.db.setSetting('crimson_exe_path', String(body.exePath).trim());
      }
      if (body.autoStart !== undefined) {
        this.db.setSetting('crimson_auto_start', body.autoStart ? '1' : '0');
      }

      if (this.db.getSetting('crimson_enabled') === '1') {
        await this.crimson.start();
      } else {
        this.crimson.stop();
      }
      await this.xray.reload();
      const status = await this.crimson.probe();
      return sendJson(res, 200, { ok: true, status });
    }

    if (subPath === '/api/turbo/test' && method === 'POST') {
      const body = await readJsonBody(req).catch(() => ({}));
      if (body.host) this.db.setSetting('crimson_host', String(body.host).trim());
      if (body.port && Number(body.port) > 0 && Number(body.port) <= 65535) {
        this.db.setSetting('crimson_port', String(Number(body.port)));
      }
      const result = await this.crimson.runSpeedTest();
      return sendJson(res, result.ok ? 200 : 400, result);
    }

    if (subPath === '/api/turbo/launch' && method === 'POST') {
      const r = this.crimson.launchExe();
      return sendJson(res, r.ok ? 200 : 400, { ...r, status: this.crimson.getStatus() });
    }

    // ── Online IP Unblock & Backup / Restore ──
    if (subPath === '/api/online/unblock' && method === 'POST') {
      const body = await readJsonBody(req);
      return sendJson(res, 200, await this.xray.unblockIp(body.ip || ''));
    }
    if (subPath === '/api/backup' && method === 'GET') {
      return sendJson(res, 200, { ok: true, backup: this.db.exportBackup() });
    }
    if (subPath === '/api/backup/restore' && method === 'POST') {
      const body = await readJsonBody(req);
      const result = this.db.importBackup(body.backup || body);
      await this.xray.reload();
      return sendJson(res, 200, { ok: true, ...result });
    }

    // ── Settings & Speed Tuning & SSL ──
    if (subPath === '/api/settings' && method === 'GET') {
      const certPath = this.db.getSetting('ssl_cert_path', '');
      return sendJson(res, 200, {
        ok: true,
        settings: this.db.getPublicSettings(),
        panelUrl: buildPanelUrl(this.db),
        sslInfo: acme.readCertInfo(certPath),
      });
    }

    if (subPath === '/api/settings' && method === 'PUT') {
      const body = await readJsonBody(req);
      let needXrayReload = false;
      let needPoolResize = false;
      let restartNeeded = false;

      if (body.outbound_mode === 'pool' || body.outbound_mode === 'lantern' || body.outbound_mode === 'direct') {
        this.db.setSetting('outbound_mode', body.outbound_mode === 'lantern' ? 'pool' : body.outbound_mode);
        needXrayReload = true;
      }
      if (body.pool_size !== undefined) {
        const ps = Math.min(8, Math.max(1, Math.round(Number(body.pool_size) || 4)));
        if (String(ps) !== this.db.getSetting('pool_size', '4')) {
          this.db.setSetting('pool_size', String(ps));
          needPoolResize = true;
          needXrayReload = true;
        }
      }
      if (body.ir_bypass !== undefined) {
        this.db.setSetting('ir_bypass', body.ir_bypass ? '1' : '0');
        needXrayReload = true;
      }
      if (body.brand_name !== undefined) {
        const bn = String(body.brand_name).trim().slice(0, 40);
        if (bn) this.db.setSetting('brand_name', bn);
      }
      if (body.panel_host !== undefined) {
        const h = String(body.panel_host).trim();
        if (h) this.db.setSetting('panel_host', h);
      }
      if (body.host_mode === 'ip' || body.host_mode === 'domain') {
        this.db.setSetting('host_mode', body.host_mode);
      }
      if (body.panel_port !== undefined) {
        const p = Number(body.panel_port);
        if (!Number.isInteger(p) || p < 1024 || p > 65535) {
          return sendJson(res, 400, { ok: false, error: 'پورت پنل باید بین 1024 تا 65535 باشد.' });
        }
        if (String(p) !== this.db.getSetting('panel_port')) restartNeeded = true;
        this.db.setSetting('panel_port', String(p));
      }
      if (body.panel_path !== undefined) {
        const clean = String(body.panel_path).replace(/^\/+|\/+$/g, '').replace(/[^a-zA-Z0-9_-]/g, '');
        if (clean.length < 6) {
          return sendJson(res, 400, { ok: false, error: 'مسیر مخفی باید حداقل ۶ کاراکتر باشد.' });
        }
        this.db.setSetting('panel_path', clean);
      }
      if (body.sub_enabled !== undefined) {
        this.db.setSetting('sub_enabled', body.sub_enabled ? '1' : '0');
      }
      if (body.new_password) {
        const u = body.new_username ? String(body.new_username).trim() : this.db.getSetting('admin_username');
        this.auth.setCredentials(u, body.new_password);
      }

      if (needPoolResize) await this.lantern.resizeAndRestart();
      if (needXrayReload) await this.xray.reload();

      return sendJson(res, 200, {
        ok: true,
        restartNeeded,
        panelUrl: buildPanelUrl(this.db),
        settings: this.db.getPublicSettings(),
      });
    }

    if (subPath === '/api/settings/random-path' && method === 'POST') {
      return sendJson(res, 200, { ok: true, path: generateSecretPath(22) });
    }

    if (subPath === '/api/ssl/issue' && method === 'POST') {
      const body = await readJsonBody(req);
      const mode = body.mode || 'ip';
      const identifier = String(body.identifier || this.db.getSetting('panel_host', '')).trim();
      if (!identifier) {
        return sendJson(res, 400, { ok: false, error: 'آدرس IP یا دامنه وارد نشده است.' });
      }
      const logs = [];
      try {
        let cert;
        if (mode === 'self-signed') {
          cert = acme.issueSelfSigned(identifier);
        } else {
          cert = await acme.issueLetsEncrypt({
            identifier,
            mode: mode === 'domain' ? 'domain' : 'ip',
            httpPort: Number(body.httpPort || 80),
            onLog: (m) => logs.push(m),
          });
        }
        this.db.setSetting('panel_host', identifier);
        this.db.setSetting('host_mode', mode === 'domain' ? 'domain' : 'ip');
        this.db.setSetting('ssl_enabled', '1');
        this.db.setSetting('ssl_mode', cert.mode);
        this.db.setSetting('ssl_cert_path', cert.certPath);
        this.db.setSetting('ssl_key_path', cert.keyPath);
        this.db.setSetting('ssl_expires_at', String(cert.expiresAt));

        const hotReloaded = this.reloadTlsContext();
        await this.xray.reload();

        const switchedLive = hotReloaded || !this.isHttps;
        sendJson(res, 200, {
          ok: true,
          mode: cert.mode,
          expiresAt: cert.expiresAt,
          hotReloaded: switchedLive,
          restartNeeded: false,
          panelUrl: buildPanelUrl(this.db),
          sslInfo: acme.readCertInfo(cert.certPath),
          logs,
        });

        if (!hotReloaded) {
          setTimeout(() => {
            this.restart().catch((e) => console.error('[SSL] HTTPS switch failed:', e.message));
          }, 350);
        }
        return;
      } catch (err) {
        return sendJson(res, 400, { ok: false, error: err.message, logs });
      }
    }

    if (subPath === '/api/firewall/open' && method === 'POST') {
      const body = await readJsonBody(req);
      const port = Number(body.port || this.port);
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        return sendJson(res, 400, { ok: false, error: 'پورت نامعتبر است.' });
      }
      const r = await openWindowsFirewallPort(port, `VortexX-Port-${port}`);
      return sendJson(res, r.ok ? 200 : 400, {
        ok: r.ok,
        error: r.ok ? undefined : 'باز کردن فایروال نیاز به اجرای برنامه با Run as Administrator دارد.',
      });
    }

    return sendJson(res, 404, { ok: false, error: 'مسیر API پیدا نشد.' });
  }
}

module.exports = { PanelServer };
