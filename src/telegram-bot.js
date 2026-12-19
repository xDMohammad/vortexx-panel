'use strict';

/**
 * Built-in Zero-Dependency Telegram Sales & Admin Bot Engine for VortexX Pro.
 *
 * Key architecture:
 *   - Pure Node.js HTTPS-over-SOCKS5 transport to `api.telegram.org:443` routed automatically
 *     through the panel's healthy Exit Pool SOCKS5 nodes (bypasses Telegram filtering on Iranian VPS!),
 *     with automatic failover across pool nodes and optional direct mode.
 *   - Button-driven Persian customer flow:
 *       Categories (Client Groups / Sub-branches) -> Plans (GB/Days/Price in Rials) ->
 *       Card-to-Card Payment Info -> Receipt Photo/Text Upload -> Admin Approval ->
 *       Auto-Create Client in Xray + Auto-Send Subscription Link & Guide + Auto-Record Accounting!
 *   - Full Telegram Admin Panel (auto-unlocked when an admin `@username` configured in Settings runs /start):
 *       Pending Receipts Queue (Approve / Reject), Accounting & Sales Report, Panel Stats,
 *       Broadcast Message, and Client Search.
 */

const net = require('node:net');
const tls = require('node:tls');
const http = require('node:http');
const https = require('node:https');
const { EventEmitter } = require('node:events');

const TG_HOST = 'api.telegram.org';
const TG_PORT = 443;

function escHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function fmtNum(n) {
  return Math.round(Number(n || 0)).toLocaleString('en-US');
}

function fmtRial(rial) {
  const r = Math.max(0, Math.round(Number(rial || 0)));
  const toman = Math.round(r / 10);
  return `${fmtNum(r)} ریال (${fmtNum(toman)} تومان)`;
}

function fmtBytes(bytes) {
  const b = Number(bytes || 0);
  if (b <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(units.length - 1, Math.floor(Math.log(b) / Math.log(1024)));
  return `${(b / Math.pow(1024, i)).toFixed(i >= 2 ? 2 : 0)} ${units[i]}`;
}

function decodeChunkedBody(buf) {
  const out = [];
  let pos = 0;
  while (pos < buf.length) {
    const crlf = buf.indexOf('\r\n', pos);
    if (crlf === -1) break;
    const sizeHex = buf.subarray(pos, crlf).toString('ascii').split(';')[0].trim();
    const size = parseInt(sizeHex, 16);
    if (!Number.isFinite(size) || size <= 0) break;
    const start = crlf + 2;
    const end = start + size;
    if (end > buf.length) {
      out.push(buf.subarray(start));
      break;
    }
    out.push(buf.subarray(start, end));
    pos = end + 2;
  }
  return Buffer.concat(out);
}

/**
 * Establish a verified TLS socket to api.telegram.org:443 through a local SOCKS5 proxy.
 * Properly buffers the complete SOCKS5 CONNECT reply (IPv4/IPv6/Domain) before TLS handshake.
 */
function openTlsViaSocks5(socksPort, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    const sock = new net.Socket();
    let stage = 0;
    let acc = Buffer.alloc(0);
    let done = false;

    const fail = (err) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { sock.destroy(); } catch {}
      reject(err);
    };

    const timer = setTimeout(() => fail(new Error(`SOCKS5(${socksPort}) timeout`)), timeoutMs);
    if (timer.unref) timer.unref();

    sock.on('error', (e) => fail(new Error(`SOCKS5(${socksPort}): ${e.message}`)));
    sock.on('close', () => {
      if (!done) fail(new Error(`SOCKS5(${socksPort}) closed during handshake`));
    });

    sock.connect(socksPort, '127.0.0.1', () => {
      sock.write(Buffer.from([0x05, 0x01, 0x00]));
    });

    sock.on('data', (chunk) => {
      acc = Buffer.concat([acc, chunk]);
      if (stage === 0) {
        if (acc.length < 2) return;
        if (acc[0] !== 0x05 || acc[1] !== 0x00) {
          return fail(new Error(`SOCKS5(${socksPort}) greeting rejected`));
        }
        acc = acc.subarray(2);
        stage = 1;
        const hBuf = Buffer.from(TG_HOST, 'ascii');
        sock.write(Buffer.concat([
          Buffer.from([0x05, 0x01, 0x00, 0x03, hBuf.length]),
          hBuf,
          Buffer.from([(TG_PORT >> 8) & 0xff, TG_PORT & 0xff]),
        ]));
        return;
      }

      if (stage === 1) {
        if (acc.length < 4) return;
        if (acc[0] !== 0x05 || acc[1] !== 0x00) {
          return fail(new Error(`SOCKS5(${socksPort}) connect refused (0x${acc[1].toString(16)})`));
        }
        const atyp = acc[3];
        let need = 10;
        if (atyp === 0x01) need = 10;
        else if (atyp === 0x04) need = 22;
        else if (atyp === 0x03) {
          if (acc.length < 5) return;
          need = 7 + acc[4];
        }
        if (acc.length < need) return;

        const leftover = acc.subarray(need);
        sock.removeAllListeners('data');
        sock.removeAllListeners('close');
        sock.removeAllListeners('error');
        if (leftover.length) sock.unshift(leftover);

        const tlsSock = tls.connect({
          socket: sock,
          servername: TG_HOST,
          rejectUnauthorized: true,
        });
        tlsSock.once('error', (e) => fail(new Error(`SOCKS5(${socksPort}) TLS: ${e.message}`)));
        tlsSock.once('secureConnect', () => {
          if (done) { try { tlsSock.destroy(); } catch {} return; }
          done = true;
          clearTimeout(timer);
          resolve(tlsSock);
        });
      }
    });
  });
}

/**
 * Establish a verified TLS socket to api.telegram.org:443 through a local HTTP CONNECT proxy
 * (Exit Pool HTTP port = socksPort + 1). Often even more reliable than SOCKS5 on Lantern!
 */
function openTlsViaHttpConnect(httpPort, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    const sock = new net.Socket();
    let acc = Buffer.alloc(0);
    let done = false;

    const fail = (err) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { sock.destroy(); } catch {}
      reject(err);
    };

    const timer = setTimeout(() => fail(new Error(`HTTP-Proxy(${httpPort}) timeout`)), timeoutMs);
    if (timer.unref) timer.unref();

    sock.on('error', (e) => fail(new Error(`HTTP-Proxy(${httpPort}): ${e.message}`)));
    sock.on('close', () => {
      if (!done) fail(new Error(`HTTP-Proxy(${httpPort}) closed during CONNECT`));
    });

    sock.connect(httpPort, '127.0.0.1', () => {
      sock.write(`CONNECT ${TG_HOST}:${TG_PORT} HTTP/1.1\r\nHost: ${TG_HOST}:${TG_PORT}\r\n\r\n`);
    });

    sock.on('data', (chunk) => {
      acc = Buffer.concat([acc, chunk]);
      const sep = acc.indexOf('\r\n\r\n');
      if (sep === -1) {
        if (acc.length > 8192) fail(new Error(`HTTP-Proxy(${httpPort}) invalid response`));
        return;
      }
      const head = acc.subarray(0, sep).toString('latin1');
      if (!/^HTTP\/1\.[01]\s+200\b/i.test(head)) {
        return fail(new Error(`HTTP-Proxy(${httpPort}) rejected: ${head.split('\r\n')[0]}`));
      }
      const leftover = acc.subarray(sep + 4);
      sock.removeAllListeners('data');
      sock.removeAllListeners('close');
      sock.removeAllListeners('error');
      if (leftover.length) sock.unshift(leftover);

      const tlsSock = tls.connect({
        socket: sock,
        servername: TG_HOST,
        rejectUnauthorized: true,
      });
      tlsSock.once('error', (e) => fail(new Error(`HTTP-Proxy(${httpPort}) TLS: ${e.message}`)));
      tlsSock.once('secureConnect', () => {
        if (done) { try { tlsSock.destroy(); } catch {} return; }
        done = true;
        clearTimeout(timer);
        resolve(tlsSock);
      });
    });
  });
}

/**
 * Send JSON POST to api.telegram.org using Node's native `https.request` parser over
 * an already-connected TLS tunnel socket (never hangs waiting for proxy TCP FIN!).
 */
function httpsPostOverTlsSocket(tlsSock, apiPath, payload, timeoutMs = 26000) {
  return new Promise((resolve, reject) => {
    const bodyBuf = Buffer.from(JSON.stringify(payload || {}), 'utf8');
    let settled = false;
    const finish = (err, data) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) {
        try { tlsSock.destroy(); } catch {}
        reject(err);
      } else {
        resolve(data);
      }
    };
    const timer = setTimeout(() => finish(new Error('Telegram HTTP response timeout')), timeoutMs);
    if (timer.unref) timer.unref();

    // CRITICAL for Node 22/24: pass custom http.Agent whose createConnection returns our
    // already-established proxied `tlsSock` (setting `agent: false` ignores `createConnection`!).
    const agent = new http.Agent({ keepAlive: false });
    agent.createConnection = () => tlsSock;
    const req = http.request({
      hostname: TG_HOST,
      port: TG_PORT,
      path: apiPath,
      method: 'POST',
      agent,
      headers: {
        Host: TG_HOST,
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': bodyBuf.length,
        Accept: 'application/json',
        Connection: 'close',
      },
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        try {
          finish(null, JSON.parse(text));
        } catch {
          finish(new Error(`Invalid JSON from Telegram (HTTP ${res.statusCode})`));
        }
      });
      res.on('error', (e) => finish(e));
    });
    req.on('error', (e) => finish(e));
    req.write(bodyBuf);
    req.end();
  });
}

async function httpsPostViaSocks5(socksPort, apiPath, payload, timeoutMs = 24000) {
  const tlsSock = await openTlsViaSocks5(socksPort, Math.min(timeoutMs, 10000));
  return httpsPostOverTlsSocket(tlsSock, apiPath, payload, timeoutMs);
}

async function httpsPostViaHttpConnect(httpPort, apiPath, payload, timeoutMs = 24000) {
  const tlsSock = await openTlsViaHttpConnect(httpPort, Math.min(timeoutMs, 10000));
  return httpsPostOverTlsSocket(tlsSock, apiPath, payload, timeoutMs);
}

function httpsPostDirect(apiPath, payload, timeoutMs = 28000) {
  return new Promise((resolve, reject) => {
    const bodyBuf = Buffer.from(JSON.stringify(payload || {}), 'utf8');
    const req = https.request({
      hostname: TG_HOST,
      port: TG_PORT,
      path: apiPath,
      method: 'POST',
      timeout: timeoutMs,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Content-Length': bodyBuf.length,
        Accept: 'application/json',
        Connection: 'close',
      },
    }, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        try {
          resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
        } catch {
          reject(new Error(`Invalid JSON from Telegram (HTTP ${res.statusCode})`));
        }
      });
    });
    req.on('timeout', () => req.destroy(new Error('Telegram direct request timeout')));
    req.on('error', reject);
    req.write(bodyBuf);
    req.end();
  });
}

class TelegramBotManager extends EventEmitter {
  constructor({ db, lantern, xray, getServerMeta }) {
    super();
    this.db = db;
    this.lantern = lantern;
    this.xray = xray;
    this.getServerMeta = typeof getServerMeta === 'function'
      ? getServerMeta
      : () => ({ isHttps: db.getSetting('ssl_enabled') === '1', port: Number(db.getSetting('panel_port', '8000')) || 8000 });

    this.running = false;
    this.connected = false;
    this.botInfo = null;
    this.lastError = '';
    this.lastRoute = '';
    this.preferredRoute = null; // { type: 'http' | 'socks5' | 'direct', port: number }
    this.updateOffset = 0;
    this.pollTimer = null;
    this.pollingInFlight = false;
    this.sessions = new Map(); // chatId -> { step, data, updatedAt }
    this.logs = [];

    // Immediately retry connecting when the Exit Pool comes online!
    if (this.lantern && typeof this.lantern.on === 'function') {
      this.lantern.on('status', (st) => {
        if (this.running && !this.connected && !this.pollingInFlight && st && st.connectedCount > 0) {
          this._schedulePoll(300);
        }
      });
    }
  }

  _log(msg) {
    const line = `[${new Date().toLocaleTimeString('en-GB')}] [TelegramBot] ${msg}`;
    this.logs.push(line);
    if (this.logs.length > 120) this.logs = this.logs.slice(-120);
    this.emit('log', line);
  }

  _emitStatus() {
    this.emit('status', this.getStatus());
  }

  getStatus() {
    const cfg = this.db.getTelegramSettings();
    const summary = this.db.getAccountingSummary();
    return {
      enabled: cfg.tg_enabled,
      hasToken: Boolean(cfg.tg_bot_token),
      running: this.running,
      connected: this.connected,
      botUsername: this.botInfo?.username || cfg.tg_bot_username || '',
      botFirstName: this.botInfo?.first_name || '',
      useProxy: cfg.tg_use_proxy,
      lastRoute: this.lastRoute,
      lastError: this.lastError,
      pendingOrders: summary.ordersPending,
      botUsersCount: summary.botUsersCount,
      logs: this.logs.slice(-25),
    };
  }

  _getCandidateRoutes(useProxy) {
    const routes = [];
    if (useProxy && this.lantern) {
      const st = this.lantern.getStatus();
      const nodes = Array.isArray(st.nodes) ? st.nodes.slice() : [];
      const sorted = nodes
        .filter((n) => n.running && n.socksPort > 0)
        .sort((a, b) => {
          if (a.connected !== b.connected) return a.connected ? -1 : 1;
          return (a.latencyMs || 9999) - (b.latencyMs || 9999);
        });
      for (const n of sorted) {
        if (n.httpPort > 0) routes.push({ type: 'http', port: n.httpPort, label: `ExitPool HTTP :${n.httpPort}` });
        routes.push({ type: 'socks5', port: n.socksPort, label: `ExitPool SOCKS5 :${n.socksPort}` });
      }
      if (!routes.length && st.socksPort) {
        routes.push({ type: 'http', port: st.socksPort + 1, label: `ExitPool HTTP :${st.socksPort + 1}` });
        routes.push({ type: 'socks5', port: st.socksPort, label: `ExitPool SOCKS5 :${st.socksPort}` });
      }
    }
    routes.push({ type: 'direct', port: 443, label: 'Direct HTTPS' });
    return routes;
  }

  async _execOnRoute(route, apiPath, payload, timeoutMs) {
    let res;
    if (route.type === 'http') {
      res = await httpsPostViaHttpConnect(route.port, apiPath, payload, timeoutMs);
    } else if (route.type === 'socks5') {
      res = await httpsPostViaSocks5(route.port, apiPath, payload, timeoutMs);
    } else {
      res = await httpsPostDirect(apiPath, payload, Math.min(timeoutMs, 10000));
    }
    return { route, res };
  }

  async callApi(method, payload = {}, { tokenOverride = null, timeoutMs = 26000, race = false } = {}) {
    const cfg = this.db.getTelegramSettings();
    const token = String(tokenOverride ?? cfg.tg_bot_token ?? '').trim();
    if (!token) throw new Error('توکن ربات تلگرام (BotFather) تنظیم نشده است.');

    const apiPath = `/bot${token}/${method}`;
    const useProxy = cfg.tg_use_proxy && this.db.getSetting('outbound_mode', 'pool') !== 'direct';

    // 1. Fast path: try last known working route first (except during explicit race/verify)
    if (!race && this.preferredRoute && (useProxy || this.preferredRoute.type === 'direct')) {
      try {
        const { route, res } = await this._execOnRoute(this.preferredRoute, apiPath, payload, timeoutMs);
        this.lastRoute = route.label;
        if (!res || res.ok === false) {
          throw new Error(res?.description || `Telegram API error (${method})`);
        }
        return res.result;
      } catch (err) {
        // Real Telegram API error (e.g. Unauthorized / Bad Request) -> surface immediately!
        if (err.message && !/SOCKS5|HTTP-Proxy|timeout|ECONN|socket|TLS|Invalid JSON|Empty HTTP/i.test(err.message)) {
          throw err;
        }
        this.preferredRoute = null;
      }
    }

    const routes = this._getCandidateRoutes(useProxy);

    // 2. Parallel Race across all healthy Exit Pool routes (HTTP CONNECT + SOCKS5) + Direct!
    // Never freezes for 87 seconds: fastest working route wins in ~0.5–3 seconds!
    const perRouteTimeout = race ? Math.min(timeoutMs, 9500) : Math.min(timeoutMs, 12000);
    const batch = routes.slice(0, 6);
    try {
      const winner = await Promise.any(
        batch.map(async (route) => {
          const out = await this._execOnRoute(route, apiPath, payload, perRouteTimeout);
          return out;
        })
      );
      this.preferredRoute = winner.route;
      this.lastRoute = winner.route.label;
      if (!winner.res || winner.res.ok === false) {
        throw new Error(winner.res?.description || `Telegram API error (${method})`);
      }
      return winner.res.result;
    } catch (aggErr) {
      if (aggErr && aggErr.name === 'AggregateError' && Array.isArray(aggErr.errors)) {
        // If Telegram replied with a real API error (like 401 Unauthorized) on any route, show it!
        const apiErr = aggErr.errors.find((e) => e && e.message && /Unauthorized|Not Found|Bad Request|Forbidden/i.test(e.message));
        if (apiErr) throw apiErr;
        const firstMsg = aggErr.errors[0]?.message || 'اتصال به سرورهای تلگرام برقرار نشد.';
        throw new Error(`عدم اتصال به api.telegram.org (${firstMsg}) — مطمئن شوید شبکه خروجی پنل متصل است.`);
      }
      throw aggErr;
    }
  }

  async verifyToken(token) {
    const me = await this.callApi('getMe', {}, { tokenOverride: token, timeoutMs: 11000, race: true });
    this.botInfo = me;
    if (me?.username) {
      this.db.setSetting('tg_bot_username', me.username);
    }
    return me;
  }

  async start() {
    const cfg = this.db.getTelegramSettings();
    if (!cfg.tg_bot_token) {
      this.running = false;
      this.connected = false;
      this.lastError = 'توکن ربات وارد نشده است.';
      this._emitStatus();
      return { ok: false, error: this.lastError };
    }

    this.stop();
    this.running = true;
    this.lastError = '';
    this._emitStatus();

    try {
      const me = await this.verifyToken(cfg.tg_bot_token);
      // Clear any old webhook that would block getUpdates long-polling with 409 Conflict
      await this.callApi('deleteWebhook', { drop_pending_updates: false }, { timeoutMs: 8000 }).catch(() => {});
      this.connected = true;
      this.lastError = '';
      this._log(`Connected as @${me.username} via ${this.lastRoute}`);
      this._emitStatus();
      this._schedulePoll(200);
      return { ok: true, connected: true, bot: me, route: this.lastRoute, status: this.getStatus() };
    } catch (err) {
      this.connected = false;
      this.lastError = err.message;
      this._log(`Connection wait (${err.message}) — will keep retrying automatically.`);
      this._emitStatus();
      // Keep running in retry mode (e.g., while Exit Pool finishes booting on startup)
      this._schedulePoll(4000);
      return { ok: false, connected: false, error: err.message, status: this.getStatus() };
    }
  }

  stop() {
    this.running = false;
    this.connected = false;
    if (this.pollTimer) {
      clearTimeout(this.pollTimer);
      this.pollTimer = null;
    }
    this._emitStatus();
    return { ok: true, status: this.getStatus() };
  }

  _schedulePoll(delayMs = 500) {
    if (!this.running) return;
    if (this.pollTimer) clearTimeout(this.pollTimer);
    this.pollTimer = setTimeout(() => this._pollOnce(), delayMs);
    if (this.pollTimer.unref) this.pollTimer.unref();
  }

  async _pollOnce() {
    if (!this.running || this.pollingInFlight) return;
    this.pollingInFlight = true;
    try {
      if (!this.connected) {
        const me = await this.verifyToken(this.db.getTelegramSettings().tg_bot_token);
        this.connected = true;
        this.lastError = '';
        this._log(`Reconnected as @${me.username} via ${this.lastRoute}`);
        this._emitStatus();
      }

      const updates = await this.callApi('getUpdates', {
        offset: this.updateOffset,
        timeout: 18,
        allowed_updates: ['message', 'callback_query'],
      }, { timeoutMs: 26000 });

      if (Array.isArray(updates) && updates.length) {
        for (const u of updates) {
          this.updateOffset = Math.max(this.updateOffset, Number(u.update_id) + 1);
          await this.handleUpdate(u).catch((e) => {
            this._log(`Update error: ${e.message}`);
          });
        }
      }
      this.lastError = '';
      this._schedulePoll(250);
    } catch (err) {
      this.connected = false;
      this.lastError = err.message;
      this._emitStatus();
      this._schedulePoll(4500);
    } finally {
      this.pollingInFlight = false;
    }
  }

  // ── Subscription URL Helper ──────────────────────────────────────────────

  buildSubUrl(subId) {
    const host = this.db.getSetting('panel_host', '127.0.0.1');
    const meta = this.getServerMeta();
    const proto = meta.isHttps ? 'https' : 'http';
    const subPrefix = this.db.getSetting('sub_path', 'sub').replace(/^\/+|\/+$/g, '') || 'sub';
    return `${proto}://${host}:${meta.port}/${subPrefix}/${subId}`;
  }

  // ── Shared Order Approval / Rejection (called from BOTH Telegram & Web Panel!) ──

  async approveOrder(orderId, reviewerName = 'admin') {
    const order = this.db.getTgOrder(orderId);
    if (!order) throw new Error('سفارش پیدا نشد.');
    if (order.status !== 'pending') {
      throw new Error(`این سفارش قبلاً بررسی شده است (${order.status}).`);
    }

    const totalBytes = order.gb > 0 ? Math.round(order.gb * 1024 * 1024 * 1024) : 0;
    const expiryTime = order.days > 0 ? Date.now() + order.days * 24 * 60 * 60 * 1000 : 0;
    let client = null;

    if (order.order_type === 'renew' && order.renew_client_id) {
      const existing = this.db.getClient(order.renew_client_id);
      if (existing) {
        if (totalBytes > 0) {
          this.db.updateClient(existing.id, { total_bytes: totalBytes, limit_ip: order.limit_ip });
        }
        client = this.db.renewClient(existing.id, { days: order.days || 30, resetTraffic: true });
      }
    }

    if (!client) {
      // Name client cleanly using buyer's Telegram username (or name / tg ID)
      const baseName = order.tg_username
        ? `@${order.tg_username}`
        : (order.tg_name || `tg_${order.chat_id}`);
      const existingInbound = this.db.getInbound(order.inbound_id) || this.db.listInbounds()[0];
      if (!existingInbound) throw new Error('هیچ ورودی (Inbound) فعالی در پنل وجود ندارد.');

      client = this.db.createClient({
        inbound_id: existingInbound.id,
        group_id: order.group_id || null,
        tg_user_id: order.chat_id,
        tg_username: order.tg_username || '',
        name: baseName,
        total_bytes: totalBytes,
        expiry_time: expiryTime,
        limit_ip: order.limit_ip || 1,
        note: `سفارش ربات ${order.order_code} · ${order.plan_name}`,
      });
    }

    if (this.xray) {
      await this.xray.reload();
    }

    const subUrl = this.buildSubUrl(client.sub_id);
    const updatedOrder = this.db.markTgOrderApproved(order.id, {
      reviewed_by: reviewerName,
      client_id: client.id,
      sub_url: subUrl,
    });

    // Automatic Accounting Entry!
    if (order.amount_rial > 0) {
      this.db.addAccountingEntry({
        type: 'income',
        category: order.order_type === 'renew' ? 'renew' : 'bot_sale',
        amount_rial: order.amount_rial,
        title: `${order.order_type === 'renew' ? 'تمدید' : 'فروش'} ربات: ${order.plan_name} (${order.tg_username ? '@' + order.tg_username : order.tg_name || order.chat_id})`,
        note: `کد سفارش: ${order.order_code}`,
        order_id: order.id,
        client_id: client.id,
        tg_username: order.tg_username || '',
        created_by: reviewerName,
      });
    }

    // Automatically deliver Subscription Link + Guide to buyer in Telegram!
    const cfg = this.db.getTelegramSettings();
    const volStr = order.gb > 0 ? `${order.gb} گیگابایت` : 'نامحدود';
    const dayStr = order.days > 0 ? `${order.days} روز` : 'نامحدود';
    const ipStr = order.limit_ip > 0 ? `${order.limit_ip} کاربر هم‌زمان` : 'نامحدود';
    const deliveryText = [
      `✅ <b>سفارش شما تایید و اشتراک شما فعال شد!</b>`,
      ``,
      `🧾 کد سفارش: <code>${escHtml(order.order_code)}</code>`,
      `📦 پلن: <b>${escHtml(order.plan_name)}</b>`,
      `📊 حجم: <b>${volStr}</b> | ⏳ مدت: <b>${dayStr}</b>`,
      `👥 سقف اتصال: <b>${ipStr}</b>`,
      ``,
      `🔗 <b>لینک اشتراک (Subscription Link):</b>`,
      `<code>${escHtml(subUrl)}</code>`,
      ``,
      `💡 <i>روی لینک بالا ضربه بزنید تا کپی شود؛ همچنین با باز کردن آن در مرورگر می‌توانید حجم باقی‌مانده، تاریخ انقضا و لوکیشن‌های مجزا را ببینید.</i>`,
      ``,
      `──────────────`,
      escHtml(cfg.tg_guide_text || ''),
    ].join('\n');

    let delivered = false;
    if (cfg.tg_bot_token) {
      try {
        await this.sendMessage(order.chat_id, deliveryText, {
          reply_markup: {
            inline_keyboard: [
              [{ text: '📦 مشاهده سرویس‌های من', callback_data: 'go_services' }],
            ],
          },
        });
        delivered = true;
      } catch (err) {
        this._log(`Failed sending sub link to ${order.chat_id}: ${err.message}`);
      }
    }

    this._emitStatus();
    return { order: updatedOrder, client, subUrl, delivered };
  }

  async rejectOrder(orderId, reviewerName = 'admin', reason = '') {
    const order = this.db.getTgOrder(orderId);
    if (!order) throw new Error('سفارش پیدا نشد.');
    if (order.status !== 'pending') {
      throw new Error(`این سفارش قبلاً بررسی شده است (${order.status}).`);
    }

    const updatedOrder = this.db.markTgOrderRejected(order.id, {
      reviewed_by: reviewerName,
      reject_reason: reason,
    });

    const cfg = this.db.getTelegramSettings();
    const supportLine = cfg.tg_support_username
      ? `\n💬 برای پیگیری به پشتیبانی پیام دهید: @${cfg.tg_support_username.replace(/^@+/, '')}`
      : '';
    const msg = [
      `❌ <b>سفارش ${escHtml(order.order_code)} تایید نشد.</b>`,
      reason ? `📝 دلیل: ${escHtml(reason)}` : 'در صورت اطمینان از صحت واریز، لطفاً دوباره فیش معتبر ارسال کنید یا با پشتیبانی در تماس باشید.',
      supportLine,
    ].filter(Boolean).join('\n');

    if (cfg.tg_bot_token) {
      await this.sendMessage(order.chat_id, msg).catch(() => {});
    }
    this._emitStatus();
    return { order: updatedOrder };
  }

  async broadcastMessage(text) {
    const clean = String(text || '').trim();
    if (!clean) throw new Error('متن پیام همگانی نمی‌تواند خالی باشد.');
    const users = this.db.listTgUsers();
    let sent = 0;
    let failed = 0;
    for (const u of users) {
      if (u.is_banned) continue;
      try {
        await this.sendMessage(u.chat_id, clean);
        sent++;
      } catch {
        failed++;
      }
      await new Promise((r) => setTimeout(r, 60));
    }
    return { total: users.length, sent, failed };
  }

  // ── Telegram Send Helpers ────────────────────────────────────────────────

  sendMessage(chatId, text, extra = {}) {
    return this.callApi('sendMessage', {
      chat_id: chatId,
      text: String(text),
      parse_mode: 'HTML',
      disable_web_page_preview: true,
      ...extra,
    });
  }

  sendPhoto(chatId, fileId, caption, extra = {}) {
    return this.callApi('sendPhoto', {
      chat_id: chatId,
      photo: fileId,
      caption: String(caption || ''),
      parse_mode: 'HTML',
      ...extra,
    });
  }

  answerCallback(callbackId, text = '', showAlert = false) {
    return this.callApi('answerCallbackQuery', {
      callback_query_id: callbackId,
      text,
      show_alert: showAlert,
    }).catch(() => {});
  }

  // ── Main Menu Keyboard ───────────────────────────────────────────────────

  mainKeyboard(isAdmin) {
    const rows = [
      [{ text: '🛒 خرید اشتراک جدید' }, { text: '📦 سرویس‌های من' }],
      [{ text: '🧾 سفارش‌های من' }, { text: '📘 آموزش اتصال' }],
      [{ text: '💬 پشتیبانی' }, { text: '👤 حساب کاربری' }],
    ];
    if (isAdmin) {
      rows.push([{ text: '👑 پنل مدیریت ادمین' }]);
    }
    return { keyboard: rows, resize_keyboard: true };
  }

  // ── Incoming Update Router ───────────────────────────────────────────────

  async handleUpdate(update) {
    if (update.callback_query) {
      return this._handleCallback(update.callback_query);
    }
    if (update.message) {
      return this._handleMessage(update.message);
    }
  }

  async _handleMessage(msg) {
    const chatId = String(msg.chat?.id || '');
    if (!chatId) return;
    const from = msg.from || {};
    const username = String(from.username || '').trim();
    const firstName = String(from.first_name || '').trim();
    const lastName = String(from.last_name || '').trim();
    const fullName = [firstName, lastName].filter(Boolean).join(' ') || username || `User ${chatId}`;
    const text = String(msg.text || '').trim();

    let ref = '';
    if (text.startsWith('/start ')) {
      const arg = text.slice(7).trim();
      if (arg.startsWith('ref_') && arg.slice(4) !== chatId) ref = arg.slice(4);
    }

    this.db.upsertTgUser({
      chat_id: chatId,
      username,
      first_name: firstName,
      last_name: lastName,
      referred_by: ref,
    });

    const isAdmin = this.db.isTgAdmin(username, chatId);

    // Commands & Cancel reset active session
    if (text === '/start' || text.startsWith('/start ') || text === '🔙 بازگشت به منوی اصلی' || text === '❌ انصراف') {
      this.sessions.delete(chatId);
      const cfg = this.db.getTelegramSettings();
      const brand = this.db.getSetting('brand_name', 'VortexX Pro');
      const welcome = cfg.tg_welcome_text || `🌟 به ربات فروش <b>${escHtml(brand)}</b> خوش آمدید!`;
      const adminNote = isAdmin ? '\n\n👑 <i>دسترسی مدیریت برای اکانت شما فعال است. از دکمه «پنل مدیریت ادمین» استفاده کنید.</i>' : '';
      return this.sendMessage(chatId, `${escHtml(welcome)}${adminNote}`, {
        reply_markup: this.mainKeyboard(isAdmin),
      });
    }

    // Active multi-step session handling (Receipt upload / Broadcast / Client search)
    const sess = this.sessions.get(chatId);
    if (sess) {
      if (sess.step === 'awaiting_receipt') {
        return this._handleReceiptSubmission(msg, chatId, username, fullName, isAdmin, sess.data);
      }
      if (sess.step === 'admin_broadcast' && isAdmin) {
        this.sessions.delete(chatId);
        if (!text) return this.sendMessage(chatId, 'لطفاً یک پیام متنی ارسال کنید.', { reply_markup: this.mainKeyboard(isAdmin) });
        await this.sendMessage(chatId, '⏳ در حال ارسال پیام همگانی به تمام کاربران ربات...');
        const res = await this.broadcastMessage(text);
        return this.sendMessage(
          chatId,
          `✅ <b>ارسال همگانی تکمیل شد!</b>\n\n👥 کل کاربران: ${res.total}\n📨 ارسال موفق: ${res.sent}\n⚠️ ناموفق: ${res.failed}`,
          { reply_markup: this.mainKeyboard(isAdmin) }
        );
      }
      if (sess.step === 'admin_search' && isAdmin) {
        this.sessions.delete(chatId);
        return this._sendAdminSearchResults(chatId, text, isAdmin);
      }
    }

    // Standard Reply-Keyboard Buttons
    if (text === '🛒 خرید اشتراک جدید') return this._sendBuyCategories(chatId);
    if (text === '📦 سرویس‌های من') return this._sendMyServices(chatId);
    if (text === '🧾 سفارش‌های من') return this._sendMyOrders(chatId);
    if (text === '📘 آموزش اتصال') return this._sendGuide(chatId);
    if (text === '💬 پشتیبانی') return this._sendSupport(chatId);
    if (text === '👤 حساب کاربری') return this._sendProfile(chatId, username, fullName);
    if (text === '👑 پنل مدیریت ادمین' && isAdmin) return this._sendAdminMenu(chatId);

    return this.sendMessage(chatId, 'لطفاً یکی از گزینه‌های منوی زیر را انتخاب کنید:', {
      reply_markup: this.mainKeyboard(isAdmin),
    });
  }

  async _handleCallback(cb) {
    const chatId = String(cb.message?.chat?.id || cb.from?.id || '');
    const msgId = cb.message?.message_id;
    const data = String(cb.data || '');
    const from = cb.from || {};
    const username = String(from.username || '').trim();
    const isAdmin = this.db.isTgAdmin(username, chatId);

    if (data === 'go_buy') {
      await this.answerCallback(cb.id);
      return this._sendBuyCategories(chatId);
    }
    if (data === 'go_services') {
      await this.answerCallback(cb.id);
      return this._sendMyServices(chatId);
    }

    // Buy flow: Category (Group) -> Plan -> Card Payment -> Upload Receipt
    if (data.startsWith('buy_grp:')) {
      await this.answerCallback(cb.id);
      const raw = data.slice('buy_grp:'.length);
      const groupId = raw === 'none' ? null : Number(raw);
      return this._sendPlansForGroup(chatId, groupId, null);
    }
    if (data.startsWith('renew_grp:')) {
      await this.answerCallback(cb.id);
      const [, clientIdStr, grpStr] = data.split(':');
      const groupId = grpStr === 'none' ? null : Number(grpStr);
      return this._sendPlansForGroup(chatId, groupId, Number(clientIdStr));
    }
    if (data.startsWith('buy_plan:')) {
      await this.answerCallback(cb.id);
      const planId = Number(data.slice('buy_plan:'.length));
      return this._sendPlanInvoice(chatId, planId, null);
    }
    if (data.startsWith('renew_plan:')) {
      await this.answerCallback(cb.id);
      const [, clientIdStr, planIdStr] = data.split(':');
      return this._sendPlanInvoice(chatId, Number(planIdStr), Number(clientIdStr));
    }
    if (data.startsWith('pay_receipt:')) {
      await this.answerCallback(cb.id);
      const parts = data.split(':');
      const planId = Number(parts[1]);
      const renewClientId = parts[2] ? Number(parts[2]) : null;
      const plan = this.db.getTgPlan(planId);
      if (!plan || !plan.enabled) {
        return this.sendMessage(chatId, '⚠️ این پلن دیگر فعال نیست. لطفاً پلن دیگری انتخاب کنید.');
      }
      this.sessions.set(chatId, {
        step: 'awaiting_receipt',
        data: { planId, renewClientId },
        updatedAt: Date.now(),
      });
      return this.sendMessage(
        chatId,
        `📤 <b>ارسال فیش واریزی برای «${escHtml(plan.name)}»</b>\n\nلطفاً <b>عکس فیش واریزی</b> (اسکرین‌شات رسید کارت‌به‌کارت) یا <b>کد پیگیری بانکی</b> خود را همین‌جا ارسال کنید.\n\nبرای لغو، دکمه «❌ انصراف» را بزنید.`,
        { reply_markup: { keyboard: [[{ text: '❌ انصراف' }]], resize_keyboard: true } }
      );
    }

    // My Services callbacks
    if (data.startsWith('my_sub:')) {
      await this.answerCallback(cb.id);
      const cid = Number(data.slice('my_sub:'.length));
      const client = this.db.getClient(cid);
      if (!client || client.tg_user_id !== chatId) {
        return this.sendMessage(chatId, '⚠️ اشتراک مورد نظر پیدا نشد.');
      }
      const subUrl = this.buildSubUrl(client.sub_id);
      return this.sendMessage(
        chatId,
        `🔗 <b>لینک اشتراک «${escHtml(client.name)}»:</b>\n\n<code>${escHtml(subUrl)}</code>\n\n💡 برای کپی روی لینک ضربه بزنید.`
      );
    }
    if (data.startsWith('renew_start:')) {
      await this.answerCallback(cb.id);
      const cid = Number(data.slice('renew_start:'.length));
      const client = this.db.getClient(cid);
      if (!client || client.tg_user_id !== chatId) {
        return this.sendMessage(chatId, '⚠️ اشتراک مورد نظر پیدا نشد.');
      }
      return this._sendBuyCategories(chatId, cid);
    }

    // Admin Panel callbacks (STRICT server-side admin check!)
    if (data.startsWith('adm_')) {
      if (!isAdmin) {
        return this.answerCallback(cb.id, 'شما دسترسی مدیریت ندارید.', true);
      }
      if (data === 'adm_pending') {
        await this.answerCallback(cb.id);
        return this._sendPendingOrdersToAdmin(chatId);
      }
      if (data === 'adm_accounting') {
        await this.answerCallback(cb.id);
        return this._sendAdminAccounting(chatId);
      }
      if (data === 'adm_stats') {
        await this.answerCallback(cb.id);
        return this._sendAdminStats(chatId);
      }
      if (data === 'adm_broadcast') {
        await this.answerCallback(cb.id);
        this.sessions.set(chatId, { step: 'admin_broadcast', data: {}, updatedAt: Date.now() });
        return this.sendMessage(
          chatId,
          '📢 <b>ارسال پیام همگانی</b>\n\nمتن پیامی که می‌خواهید برای تمام کاربران ربات ارسال شود را بفرستید:',
          { reply_markup: { keyboard: [[{ text: '❌ انصراف' }]], resize_keyboard: true } }
        );
      }
      if (data === 'adm_search') {
        await this.answerCallback(cb.id);
        this.sessions.set(chatId, { step: 'admin_search', data: {}, updatedAt: Date.now() });
        return this.sendMessage(
          chatId,
          '🔍 <b>جستجوی اشتراک</b>\n\nنام مشتری یا یوزرنیم تلگرام او را وارد کنید:',
          { reply_markup: { keyboard: [[{ text: '❌ انصراف' }]], resize_keyboard: true } }
        );
      }
      if (data.startsWith('adm_ok:')) {
        const orderId = Number(data.slice('adm_ok:'.length));
        try {
          const reviewer = username ? `@${username}` : `admin_${chatId}`;
          const res = await this.approveOrder(orderId, reviewer);
          await this.answerCallback(cb.id, 'تایید شد و لینک اشتراک خودکار برای مشتری ارسال شد!');
          if (msgId) {
            await this.callApi('editMessageReplyMarkup', {
              chat_id: chatId,
              message_id: msgId,
              reply_markup: { inline_keyboard: [] },
            }).catch(() => {});
          }
          return this.sendMessage(
            chatId,
            `✅ <b>سفارش ${escHtml(res.order.order_code)} تایید شد!</b>\n👤 مشتری: ${escHtml(res.client.name)}\n💰 مبلغ ثبت‌شده در حسابداری: ${fmtRial(res.order.amount_rial)}\n📨 ارسال خودکار به مشتری: ${res.delivered ? 'موفق ✓' : 'ناموفق'}\n🔗 <code>${escHtml(res.subUrl)}</code>`
          );
        } catch (err) {
          return this.answerCallback(cb.id, err.message, true);
        }
      }
      if (data.startsWith('adm_no:')) {
        const orderId = Number(data.slice('adm_no:'.length));
        try {
          const reviewer = username ? `@${username}` : `admin_${chatId}`;
          const res = await this.rejectOrder(orderId, reviewer, 'فیش ارسالی توسط مدیریت تایید نشد.');
          await this.answerCallback(cb.id, 'سفارش رد شد.');
          if (msgId) {
            await this.callApi('editMessageReplyMarkup', {
              chat_id: chatId,
              message_id: msgId,
              reply_markup: { inline_keyboard: [] },
            }).catch(() => {});
          }
          return this.sendMessage(chatId, `❌ سفارش <code>${escHtml(res.order.order_code)}</code> رد شد و به مشتری اطلاع داده شد.`);
        } catch (err) {
          return this.answerCallback(cb.id, err.message, true);
        }
      }
    }

    await this.answerCallback(cb.id);
  }

  // ── User Flow Renderers ──────────────────────────────────────────────────

  async _sendBuyCategories(chatId, renewClientId = null) {
    const enabledPlans = this.db.listTgPlans({ onlyEnabled: true });
    if (!enabledPlans.length) {
      return this.sendMessage(chatId, '⚠️ در حال حاضر هیچ پلن فروشی در ربات ثبت نشده است. لطفاً بعداً مراجعه کنید.');
    }

    const groups = this.db.listGroups().filter((g) => g.show_in_bot && g.plan_count > 0);
    const ungroupedCount = enabledPlans.filter((p) => !p.group_id).length;

    // If there are no groups configured, show all enabled plans directly
    if (!groups.length) {
      return this._sendPlansForGroup(chatId, undefined, renewClientId);
    }

    const buttons = groups.map((g) => [{
      text: `📂 ${g.name} (${g.plan_count} پلن)`,
      callback_data: renewClientId ? `renew_grp:${renewClientId}:${g.id}` : `buy_grp:${g.id}`,
    }]);
    if (ungroupedCount > 0) {
      buttons.push([{
        text: `⚡ سایر پلن‌ها (${ungroupedCount} پلن)`,
        callback_data: renewClientId ? `renew_grp:${renewClientId}:none` : 'buy_grp:none',
      }]);
    }

    const title = renewClientId
      ? '🔄 <b>تمدید اشتراک — انتخاب دسته‌بندی (نوع کانفیگ):</b>'
      : '🛒 <b>خرید اشتراک جدید — نوع سرویس (زیرشاخه) را انتخاب کنید:</b>';

    return this.sendMessage(chatId, title, {
      reply_markup: { inline_keyboard: buttons },
    });
  }

  async _sendPlansForGroup(chatId, groupId, renewClientId = null) {
    const plans = this.db.listTgPlans({ onlyEnabled: true, groupId });
    if (!plans.length) {
      return this.sendMessage(chatId, '⚠️ در این دسته‌بندی پلن فعالی یافت نشد.');
    }

    const grp = groupId ? this.db.getGroup(groupId) : null;
    const buttons = plans.map((p) => {
      const vol = p.gb > 0 ? `${p.gb}G` : 'نامحدود';
      const dur = p.days > 0 ? `${p.days}روز` : 'نامحدود';
      return [{
        text: `💎 ${p.name} · ${vol} / ${dur} — ${fmtNum(p.price_rial)} ریال`,
        callback_data: renewClientId ? `renew_plan:${renewClientId}:${p.id}` : `buy_plan:${p.id}`,
      }];
    });
    buttons.push([{ text: '🔙 بازگشت به دسته‌بندی‌ها', callback_data: 'go_buy' }]);

    const header = grp
      ? `📂 <b>دسته: ${escHtml(grp.name)}</b>${grp.description ? `\n<i>${escHtml(grp.description)}</i>` : ''}\n\nلطفاً پلن مورد نظر خود را انتخاب کنید:`
      : '💎 <b>پلن‌های قابل خرید:</b>\n\nیکی از بسته‌های زیر را انتخاب کنید:';

    return this.sendMessage(chatId, header, {
      reply_markup: { inline_keyboard: buttons },
    });
  }

  async _sendPlanInvoice(chatId, planId, renewClientId = null) {
    const plan = this.db.getTgPlan(planId);
    if (!plan || !plan.enabled) {
      return this.sendMessage(chatId, '⚠️ پلن انتخاب‌شده موجود نیست.');
    }
    const cfg = this.db.getTelegramSettings();
    const vol = plan.gb > 0 ? `${plan.gb} گیگابایت` : 'نامحدود';
    const dur = plan.days > 0 ? `${plan.days} روز` : 'نامحدود';
    const ipStr = plan.limit_ip > 0 ? `${plan.limit_ip} کاربر هم‌زمان` : 'نامحدود';

    const cardBlock = cfg.tg_card_number
      ? [
          `💳 <b>شماره کارت جهت واریز:</b>`,
          `<code>${escHtml(cfg.tg_card_number)}</code>`,
          cfg.tg_card_holder ? `👤 <b>به نام:</b> ${escHtml(cfg.tg_card_holder)}` : '',
        ].filter(Boolean).join('\n')
      : '⚠️ شماره کارت هنوز توسط مدیر در تنظیمات وارد نشده است.';

    const msg = [
      `🧾 <b>پیش‌فاکتور ${renewClientId ? 'تمدید' : 'خرید'} اشتراک</b>`,
      ``,
      plan.group_name ? `📂 دسته‌بندی: <b>${escHtml(plan.group_name)}</b>` : '',
      `💎 پلن: <b>${escHtml(plan.name)}</b>`,
      `📊 حجم: <b>${vol}</b>`,
      `⏳ مدت اعتبار: <b>${dur}</b>`,
      `👥 سقف کاربر هم‌زمان: <b>${ipStr}</b>`,
      plan.description ? `📝 توضیحات: ${escHtml(plan.description)}` : '',
      ``,
      `💰 <b>مبلغ قابل پرداخت:</b>`,
      `<b>${fmtRial(plan.price_rial)}</b>`,
      ``,
      `──────────────`,
      cardBlock,
      `──────────────`,
      `پس از واریز مبلغ دقیق، روی دکمه <b>«📤 ارسال فیش واریزی»</b> بزنید و عکس فیش را ارسال کنید تا بلافاصله پس از تایید، لینک اشتراک برای شما ارسال شود.`,
    ].filter(Boolean).join('\n');

    const cbPay = renewClientId ? `pay_receipt:${plan.id}:${renewClientId}` : `pay_receipt:${plan.id}`;
    return this.sendMessage(chatId, msg, {
      reply_markup: {
        inline_keyboard: [
          [{ text: '📤 ارسال فیش واریزی', callback_data: cbPay }],
          [{ text: '🔙 بازگشت به دسته‌بندی‌ها', callback_data: 'go_buy' }],
        ],
      },
    });
  }

  async _handleReceiptSubmission(msg, chatId, username, fullName, isAdmin, sessData) {
    const plan = this.db.getTgPlan(sessData.planId);
    if (!plan) {
      this.sessions.delete(chatId);
      return this.sendMessage(chatId, '⚠️ پلن یافت نشد. دوباره تلاش کنید.', { reply_markup: this.mainKeyboard(isAdmin) });
    }

    const photos = Array.isArray(msg.photo) ? msg.photo : [];
    const bestPhoto = photos.length ? photos[photos.length - 1] : null;
    const receiptFileId = bestPhoto ? bestPhoto.file_id : (msg.document?.file_id || '');
    const receiptText = String(msg.caption || msg.text || '').trim();

    if (!receiptFileId && !receiptText) {
      return this.sendMessage(chatId, '⚠️ لطفاً عکس فیش واریزی یا شماره پیگیری متنی را ارسال کنید.');
    }

    this.sessions.delete(chatId);

    const order = this.db.createTgOrder({
      chat_id: chatId,
      tg_username: username,
      tg_name: fullName,
      plan_id: plan.id,
      plan_name: plan.name,
      group_id: plan.group_id,
      group_name: plan.group_name,
      inbound_id: plan.inbound_id,
      gb: plan.gb,
      days: plan.days,
      limit_ip: plan.limit_ip,
      amount_rial: plan.price_rial,
      order_type: sessData.renewClientId ? 'renew' : 'new',
      renew_client_id: sessData.renewClientId || null,
      receipt_file_id: receiptFileId,
      receipt_text: receiptText,
    });

    await this.sendMessage(
      chatId,
      [
        `✅ <b>فیش واریزی شما با موفقیت ثبت شد!</b>`,
        ``,
        `🧾 کد سفارش: <code>${escHtml(order.order_code)}</code>`,
        `💎 پلن: <b>${escHtml(order.plan_name)}</b>`,
        `💰 مبلغ: <b>${fmtRial(order.amount_rial)}</b>`,
        ``,
        `⏳ <i>سفارش شما در صف بررسی ادمین قرار گرفت. به محض تایید، لینک اشتراک و آموزش اتصال به‌صورت خودکار همین‌جا برای شما ارسال می‌شود.</i>`,
      ].join('\n'),
      { reply_markup: this.mainKeyboard(isAdmin) }
    );

    // Notify ALL registered Telegram Admins who have started the bot!
    await this._notifyAdminsNewOrder(order);
    this._emitStatus();
  }

  async _notifyAdminsNewOrder(order) {
    const admins = this.db.listTgAdmins().filter((a) => a.chat_id);
    if (!admins.length) return;

    const caption = this._formatAdminOrderCard(order);
    const markup = {
      inline_keyboard: [
        [
          { text: '✅ تایید و ساخت خودکار', callback_data: `adm_ok:${order.id}` },
          { text: '❌ رد سفارش', callback_data: `adm_no:${order.id}` },
        ],
      ],
    };

    for (const adm of admins) {
      try {
        if (order.receipt_file_id) {
          await this.sendPhoto(adm.chat_id, order.receipt_file_id, caption, { reply_markup: markup });
        } else {
          await this.sendMessage(adm.chat_id, caption, { reply_markup: markup });
        }
      } catch (err) {
        this._log(`Failed notifying admin @${adm.username}: ${err.message}`);
      }
    }
  }

  _formatAdminOrderCard(order) {
    const userLabel = order.tg_username ? `@${order.tg_username}` : `${order.tg_name || 'بدون نام'} (${order.chat_id})`;
    return [
      `🔔 <b>فیش واریزی جدید — ${order.order_type === 'renew' ? 'تمدید' : 'خرید جدید'}</b>`,
      ``,
      `🧾 کد سفارش: <code>${escHtml(order.order_code)}</code>`,
      `👤 مشتری: <b>${escHtml(userLabel)}</b>`,
      `🆔 آیدی عددی: <code>${escHtml(order.chat_id)}</code>`,
      order.group_name ? `📂 زیرشاخه: <b>${escHtml(order.group_name)}</b>` : '',
      `💎 پلن: <b>${escHtml(order.plan_name)}</b> (${order.gb > 0 ? `${order.gb}GB` : 'نامحدود'} / ${order.days > 0 ? `${order.days} روز` : 'نامحدود'} / ${order.limit_ip || '∞'} کاربر)`,
      `💰 مبلغ: <b>${fmtRial(order.amount_rial)}</b>`,
      order.receipt_text ? `📝 متن/پیگیری: ${escHtml(order.receipt_text)}` : '',
    ].filter(Boolean).join('\n');
  }

  async _sendMyServices(chatId) {
    const list = this.db.listClientsByTgUser(chatId);
    if (!list.length) {
      return this.sendMessage(
        chatId,
        '📦 شما هنوز اشتراک فعالی در ربات ندارید.\nبرای خرید اولین اشتراک روی دکمه زیر بزنید:',
        { reply_markup: { inline_keyboard: [[{ text: '🛒 خرید اشتراک جدید', callback_data: 'go_buy' }]] } }
      );
    }

    for (const c of list.slice(0, 8)) {
      const statusMap = { active: '🟢 فعال', expired: '🔴 منقضی', depleted: '🟠 اتمام حجم', disabled: '⚪ غیرفعال' };
      const tot = c.total_bytes > 0 ? fmtBytes(c.total_bytes) : 'نامحدود';
      const used = fmtBytes(c.used_bytes);
      const exp = c.expiry_time > 0
        ? (c.expiry_time > Date.now()
            ? `${Math.ceil((c.expiry_time - Date.now()) / 86400000)} روز مانده`
            : 'منقضی شده')
        : 'نامحدود';

      const card = [
        `📦 <b>${escHtml(c.name)}</b>  ${statusMap[c.status] || c.status}`,
        c.group_name ? `📂 دسته: ${escHtml(c.group_name)}` : '',
        `📊 مصرف: <b>${used}</b> از <b>${tot}</b>`,
        `⏳ اعتبار: <b>${exp}</b> | 👥 سقف کاربر: <b>${c.limit_ip || 'نامحدود'}</b>`,
      ].filter(Boolean).join('\n');

      await this.sendMessage(chatId, card, {
        reply_markup: {
          inline_keyboard: [[
            { text: '🔗 لینک ساب', callback_data: `my_sub:${c.id}` },
            { text: '🔄 تمدید اشتراک', callback_data: `renew_start:${c.id}` },
          ]],
        },
      });
    }
  }

  async _sendMyOrders(chatId) {
    const orders = this.db.listTgOrders({ chatId, limit: 10 });
    if (!orders.length) {
      return this.sendMessage(chatId, '🧾 شما هنوز هیچ سفارشی ثبت نکرده‌اید.');
    }
    const statusMap = { pending: '⏳ در انتظار تایید', approved: '✅ تایید شده', rejected: '❌ رد شده' };
    const lines = ['🧾 <b>آخرین سفارش‌های شما:</b>', ''];
    for (const o of orders) {
      lines.push(`• <code>${escHtml(o.order_code)}</code> — <b>${escHtml(o.plan_name)}</b> — ${fmtNum(o.amount_rial)} ریال — ${statusMap[o.status] || o.status}`);
    }
    return this.sendMessage(chatId, lines.join('\n'));
  }

  async _sendGuide(chatId) {
    const cfg = this.db.getTelegramSettings();
    return this.sendMessage(chatId, escHtml(cfg.tg_guide_text || 'آموزش اتصال هنوز تنظیم نشده است.'));
  }

  async _sendSupport(chatId) {
    const cfg = this.db.getTelegramSettings();
    const lines = ['💬 <b>پشتیبانی و ارتباط با ما</b>', ''];
    if (cfg.tg_support_username) {
      lines.push(`👤 آیدی پشتیبانی: @${escHtml(cfg.tg_support_username.replace(/^@+/, ''))}`);
    } else {
      lines.push('آیدی پشتیبانی هنوز در تنظیمات پنل ثبت نشده است.');
    }
    if (cfg.tg_channel_url) {
      lines.push(`📣 کانال اطلاع‌رسانی: ${escHtml(cfg.tg_channel_url)}`);
    }
    return this.sendMessage(chatId, lines.join('\n'));
  }

  async _sendProfile(chatId, username, fullName) {
    const services = this.db.listClientsByTgUser(chatId);
    const orders = this.db.listTgOrders({ chatId, limit: 200 });
    const paidTotal = orders.filter((o) => o.status === 'approved').reduce((s, o) => s + Number(o.amount_rial || 0), 0);
    const botU = this.botInfo?.username || this.db.getSetting('tg_bot_username', '');
    const refLink = botU ? `https://t.me/${botU}?start=ref_${chatId}` : '';

    const lines = [
      `👤 <b>اطلاعات حساب کاربری</b>`,
      ``,
      `🏷 نام: <b>${escHtml(fullName)}</b>`,
      username ? `🆔 یوزرنیم: @${escHtml(username)}` : '',
      `🔢 آیدی عددی: <code>${escHtml(chatId)}</code>`,
      `📦 تعداد اشتراک‌ها: <b>${services.length}</b>`,
      `💰 مجموع خریدهای موفق: <b>${fmtRial(paidTotal)}</b>`,
      refLink ? `\n🎁 <b>لینک دعوت دوستان:</b>\n<code>${escHtml(refLink)}</code>` : '',
    ].filter(Boolean);

    return this.sendMessage(chatId, lines.join('\n'));
  }

  // ── Admin Menu Renderers ─────────────────────────────────────────────────

  async _sendAdminMenu(chatId) {
    const summary = this.db.getAccountingSummary();
    const text = [
      `👑 <b>پنل مدیریت ادمین</b>`,
      ``,
      `⏳ فیش‌های در انتظار تایید: <b>${summary.ordersPending}</b>`,
      `💰 فروش امروز: <b>${fmtRial(summary.todayIncomeRial)}</b>`,
      `📈 سود خالص کل: <b>${fmtRial(summary.netProfitRial)}</b>`,
      `👥 کل کاربران ربات: <b>${summary.botUsersCount}</b>`,
    ].join('\n');

    return this.sendMessage(chatId, text, {
      reply_markup: {
        inline_keyboard: [
          [{ text: `⏳ فیش‌های در انتظار تایید (${summary.ordersPending})`, callback_data: 'adm_pending' }],
          [
            { text: '💰 گزارش حسابداری', callback_data: 'adm_accounting' },
            { text: '📊 آمار سرور', callback_data: 'adm_stats' },
          ],
          [
            { text: '📢 پیام همگانی', callback_data: 'adm_broadcast' },
            { text: '🔍 جستجوی مشتری', callback_data: 'adm_search' },
          ],
        ],
      },
    });
  }

  async _sendPendingOrdersToAdmin(chatId) {
    const pending = this.db.listTgOrders({ status: 'pending', limit: 20 });
    if (!pending.length) {
      return this.sendMessage(chatId, '✅ هیچ فیش در انتظار تاییدی وجود ندارد!');
    }
    for (const o of pending) {
      const caption = this._formatAdminOrderCard(o);
      const markup = {
        inline_keyboard: [[
          { text: '✅ تایید و ساخت خودکار', callback_data: `adm_ok:${o.id}` },
          { text: '❌ رد سفارش', callback_data: `adm_no:${o.id}` },
        ]],
      };
      if (o.receipt_file_id) {
        await this.sendPhoto(chatId, o.receipt_file_id, caption, { reply_markup: markup }).catch(async () => {
          await this.sendMessage(chatId, caption, { reply_markup: markup });
        });
      } else {
        await this.sendMessage(chatId, caption, { reply_markup: markup });
      }
    }
  }

  async _sendAdminAccounting(chatId) {
    const a = this.db.getAccountingSummary();
    const msg = [
      `💰 <b>گزارش مالی و حسابداری</b>`,
      ``,
      `📅 درآمد امروز: <b>${fmtRial(a.todayIncomeRial)}</b>`,
      `🗓 درآمد این ماه: <b>${fmtRial(a.monthIncomeRial)}</b>`,
      `💵 کل درآمدها: <b>${fmtRial(a.totalIncomeRial)}</b>`,
      `📤 کل هزینه‌ها: <b>${fmtRial(a.totalExpenseRial)}</b>`,
      `✨ <b>سود خالص: ${fmtRial(a.netProfitRial)}</b>`,
      ``,
      `🤖 فروش از ربات: ${fmtNum(a.botSalesRial)} ریال`,
      `🖐 فروش دستی: ${fmtNum(a.manualSalesRial)} ریال`,
      `📦 سفارش‌ها: ✅ ${a.ordersApproved} تایید | ⏳ ${a.ordersPending} انتظار | ❌ ${a.ordersRejected} رد`,
    ].join('\n');
    return this.sendMessage(chatId, msg);
  }

  async _sendAdminStats(chatId) {
    const s = this.db.getSummaryStats();
    const online = this.xray ? this.xray.getOnlineSnapshot() : { totalOnlineUsers: 0, totalOnlineIps: 0 };
    const msg = [
      `📊 <b>آمار زنده پنل و کاربران</b>`,
      ``,
      `👥 کل مشتریان: <b>${s.totalClients}</b> (فعال: <b>${s.activeClients}</b>)`,
      `🟢 آنلاین هم‌اکنون: <b>${online.totalOnlineUsers}</b> کاربر (${online.totalOnlineIps} دستگاه)`,
      `⏰ منقضی: ${s.expiredClients} | 📉 اتمام حجم: ${s.depletedClients}`,
      `🌐 کل ترافیک مصرفی: <b>${fmtBytes(s.totalUp + s.totalDown)}</b>`,
      `🤖 کل کاربران ربات تلگرام: <b>${this.db.countTgUsers()}</b>`,
    ].join('\n');
    return this.sendMessage(chatId, msg);
  }

  async _sendAdminSearchResults(chatId, query, isAdmin) {
    const q = String(query || '').replace(/^@+/, '').trim().toLowerCase();
    const matches = this.db.listClients().filter((c) =>
      c.name.toLowerCase().includes(q) ||
      (c.tg_username && c.tg_username.toLowerCase().includes(q)) ||
      (c.note && c.note.toLowerCase().includes(q))
    ).slice(0, 6);

    if (!matches.length) {
      return this.sendMessage(chatId, `🔍 هیچ اشتراکی با عبارت «${escHtml(query)}» پیدا نشد.`, {
        reply_markup: this.mainKeyboard(isAdmin),
      });
    }

    const lines = [`🔍 <b>نتایج جستجو برای «${escHtml(query)}»:</b>`, ''];
    for (const c of matches) {
      const subUrl = this.buildSubUrl(c.sub_id);
      lines.push(`• <b>${escHtml(c.name)}</b> (${c.status}) — مصرف: ${fmtBytes(c.used_bytes)} / ${c.total_bytes > 0 ? fmtBytes(c.total_bytes) : '∞'}`);
      lines.push(`  🔗 <code>${escHtml(subUrl)}</code>`);
    }
    return this.sendMessage(chatId, lines.join('\n'), { reply_markup: this.mainKeyboard(isAdmin) });
  }
}

module.exports = {
  TelegramBotManager,
  fmtRial,
  httpsPostViaSocks5,
  httpsPostViaHttpConnect,
};
