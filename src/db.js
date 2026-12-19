'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const {
  ROOT_DIR,
  resolveInstanceArg,
  getInstanceDataDir,
} = require('./instances');

const INSTANCE_NAME = resolveInstanceArg() || 'default';
const DATA_DIR = getInstanceDataDir(INSTANCE_NAME);
const DEFAULT_DB_PATH = path.join(DATA_DIR, 'panel.db');

function generateSecretPath(len = 22) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
  const bytes = crypto.randomBytes(len);
  let out = '';
  for (let i = 0; i < len; i++) {
    out += alphabet[bytes[i] % alphabet.length];
  }
  return out;
}

function generateRealityKeys() {
  const kp = crypto.generateKeyPairSync('x25519');
  const privateKey = kp.privateKey.export({ type: 'pkcs8', format: 'der' }).subarray(-32).toString('base64url');
  const publicKey = kp.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64url');
  const shortId = crypto.randomBytes(4).toString('hex');
  return { privateKey, publicKey, shortId };
}

class PanelDB {
  constructor(dbPath = DEFAULT_DB_PATH) {
    this.dbPath = dbPath;
    if (dbPath !== ':memory:') {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec('PRAGMA journal_mode = WAL;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this._migrate();
  }

  _migrate() {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS settings (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS inbounds (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        remark TEXT NOT NULL,
        protocol TEXT NOT NULL CHECK(protocol IN ('vless','trojan','vmess','shadowsocks')),
        port INTEGER NOT NULL UNIQUE,
        listen TEXT NOT NULL DEFAULT '0.0.0.0',
        network TEXT NOT NULL DEFAULT 'tcp' CHECK(network IN ('tcp','ws','grpc','xhttp')),
        security TEXT NOT NULL DEFAULT 'tls' CHECK(security IN ('none','tls','reality')),
        enabled INTEGER NOT NULL DEFAULT 1,
        tag TEXT NOT NULL UNIQUE,
        settings_json TEXT NOT NULL DEFAULT '{}',
        stream_json TEXT NOT NULL DEFAULT '{}',
        up_bytes INTEGER NOT NULL DEFAULT 0,
        down_bytes INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS clients (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        inbound_id INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        email TEXT NOT NULL UNIQUE,
        uuid TEXT NOT NULL,
        password TEXT NOT NULL,
        flow TEXT NOT NULL DEFAULT '',
        sub_id TEXT NOT NULL,
        limit_ip INTEGER NOT NULL DEFAULT 0,
        total_bytes INTEGER NOT NULL DEFAULT 0,
        up_bytes INTEGER NOT NULL DEFAULT 0,
        down_bytes INTEGER NOT NULL DEFAULT 0,
        expiry_time INTEGER NOT NULL DEFAULT 0,
        enabled INTEGER NOT NULL DEFAULT 1,
        note TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS sessions (
        token_hash TEXT PRIMARY KEY,
        username TEXT NOT NULL,
        csrf_token TEXT NOT NULL,
        created_at INTEGER NOT NULL,
        expires_at INTEGER NOT NULL,
        ip TEXT NOT NULL DEFAULT ''
      );

      CREATE TABLE IF NOT EXISTS client_groups (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL UNIQUE,
        description TEXT NOT NULL DEFAULT '',
        default_inbound_id INTEGER DEFAULT NULL REFERENCES inbounds(id) ON DELETE SET NULL,
        show_in_bot INTEGER NOT NULL DEFAULT 1,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS tg_admins (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT NOT NULL UNIQUE,
        chat_id TEXT NOT NULL DEFAULT '',
        label TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS tg_users (
        chat_id TEXT PRIMARY KEY,
        username TEXT NOT NULL DEFAULT '',
        first_name TEXT NOT NULL DEFAULT '',
        last_name TEXT NOT NULL DEFAULT '',
        referred_by TEXT NOT NULL DEFAULT '',
        is_banned INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL,
        last_seen_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS tg_plans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        group_id INTEGER DEFAULT NULL REFERENCES client_groups(id) ON DELETE SET NULL,
        inbound_id INTEGER NOT NULL REFERENCES inbounds(id) ON DELETE CASCADE,
        name TEXT NOT NULL,
        gb REAL NOT NULL DEFAULT 30,
        days INTEGER NOT NULL DEFAULT 30,
        limit_ip INTEGER NOT NULL DEFAULT 1,
        price_rial INTEGER NOT NULL DEFAULT 0,
        description TEXT NOT NULL DEFAULT '',
        enabled INTEGER NOT NULL DEFAULT 1,
        sort_order INTEGER NOT NULL DEFAULT 0,
        created_at INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS tg_orders (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        order_code TEXT NOT NULL UNIQUE,
        chat_id TEXT NOT NULL,
        tg_username TEXT NOT NULL DEFAULT '',
        tg_name TEXT NOT NULL DEFAULT '',
        plan_id INTEGER DEFAULT NULL REFERENCES tg_plans(id) ON DELETE SET NULL,
        plan_name TEXT NOT NULL,
        group_id INTEGER DEFAULT NULL,
        group_name TEXT NOT NULL DEFAULT '',
        inbound_id INTEGER NOT NULL,
        gb REAL NOT NULL DEFAULT 0,
        days INTEGER NOT NULL DEFAULT 30,
        limit_ip INTEGER NOT NULL DEFAULT 1,
        amount_rial INTEGER NOT NULL DEFAULT 0,
        order_type TEXT NOT NULL DEFAULT 'new',
        renew_client_id INTEGER DEFAULT NULL,
        receipt_file_id TEXT NOT NULL DEFAULT '',
        receipt_text TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'pending',
        reviewed_by TEXT NOT NULL DEFAULT '',
        reject_reason TEXT NOT NULL DEFAULT '',
        client_id INTEGER DEFAULT NULL,
        sub_url TEXT NOT NULL DEFAULT '',
        created_at INTEGER NOT NULL,
        reviewed_at INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE IF NOT EXISTS accounting_entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        type TEXT NOT NULL CHECK(type IN ('income','expense')),
        category TEXT NOT NULL DEFAULT 'bot_sale',
        amount_rial INTEGER NOT NULL,
        title TEXT NOT NULL,
        note TEXT NOT NULL DEFAULT '',
        order_id INTEGER DEFAULT NULL,
        client_id INTEGER DEFAULT NULL,
        tg_username TEXT NOT NULL DEFAULT '',
        created_by TEXT NOT NULL DEFAULT 'system',
        created_at INTEGER NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_clients_inbound ON clients(inbound_id);
      CREATE INDEX IF NOT EXISTS idx_clients_sub_id ON clients(sub_id);
      CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at);
      CREATE INDEX IF NOT EXISTS idx_tg_orders_status ON tg_orders(status);
      CREATE INDEX IF NOT EXISTS idx_tg_orders_chat ON tg_orders(chat_id);
      CREATE INDEX IF NOT EXISTS idx_accounting_created ON accounting_entries(created_at);
    `);

    // Safe column migrations for existing panel.db files
    const clientCols = new Set(this.db.prepare('PRAGMA table_info(clients)').all().map((c) => c.name));
    if (!clientCols.has('group_id')) {
      this.db.exec('ALTER TABLE clients ADD COLUMN group_id INTEGER DEFAULT NULL REFERENCES client_groups(id) ON DELETE SET NULL');
    }
    if (!clientCols.has('tg_user_id')) {
      this.db.exec("ALTER TABLE clients ADD COLUMN tg_user_id TEXT NOT NULL DEFAULT ''");
    }
    if (!clientCols.has('tg_username')) {
      this.db.exec("ALTER TABLE clients ADD COLUMN tg_username TEXT NOT NULL DEFAULT ''");
    }
    this.db.exec('CREATE INDEX IF NOT EXISTS idx_clients_group ON clients(group_id)');
    this.db.exec('CREATE INDEX IF NOT EXISTS idx_clients_tg_user ON clients(tg_user_id)');

    const defaultWelcome = [
      '🌟 به ربات فروش و مدیریت اشتراک پرسرعت خوش آمدید!',
      '',
      'با استفاده از دکمه‌های زیر می‌توانید اشتراک جدید خریداری کنید، سرویس‌های فعال خود را ببینید یا آموزش اتصال را مطالعه کنید.',
    ].join('\n');

    const defaultGuide = [
      '📘 راهنمای سریع اتصال به لینک اشتراک (Subscription):',
      '',
      '📱 اندروید (v2rayNG / Hiddify):',
      '1️⃣ اپلیکیشن v2rayNG را نصب و باز کنید.',
      '2️⃣ از منوی بالا سمت چپ وارد «Subscription group setting» شوید و روی «+» بزنید.',
      '3️⃣ لینک اشتراک ارسالی را در بخش URL وارد کرده و ذخیره کنید.',
      '4️⃣ در صفحه اصلی روی سه نقطه بالا بزنید و «Update subscription» را انتخاب کنید تا لوکیشن‌ها اضافه شوند.',
      '',
      '🍏 آیفون (V2Box / Streisand):',
      '1️⃣ وارد تب Configs / Subscriptions شوید و روی «+» بزنید.',
      '2️⃣ گزینه «Add Subscription» را انتخاب کرده و لینک اشتراک را وارد کنید.',
      '',
      '💻 ویندوز (v2rayN / Hiddify):',
      '1️⃣ از منوی Subscription گزینه Subscription group setting را باز کرده و لینک را اضافه کنید.',
      '2️⃣ سپس Update subscription without proxy را بزنید و لوکیشن دلخواه را فعال کنید.',
    ].join('\n');

    const defaults = {
      setup_complete: '0',
      admin_username: '',
      admin_password_hash: '',
      panel_port: '8000',
      panel_path: generateSecretPath(22),
      host_mode: 'ip',
      panel_host: '',
      ssl_enabled: '0',
      ssl_mode: 'none', // none | acme-ip | acme-domain | self-signed | custom
      ssl_cert_path: '',
      ssl_key_path: '',
      ssl_expires_at: '0',
      outbound_mode: 'pool', // pool | direct
      pool_size: '4',        // 1..8 parallel exit tunnels for aggregated speed
      ir_bypass: '1',        // bypass Iranian domains/IPs directly via VPS
      lantern_socks_port: '20840',
      lantern_http_port: '20841',
      lantern_proxy_all: '1',
      xray_api_port: '10085',
      sub_enabled: '1',
      sub_path: 'sub',
      brand_name: 'VortexX Pro',
      github_repo: '',
      github_branch: 'main',
      allowed_origins: '', // Comma-separated GitHub Pages / Custom Domain origins allowed for remote UI mode
      // CrimsonX High-Speed Turbo Exit Bridge settings
      crimson_enabled: '0',
      crimson_host: '127.0.0.1',
      crimson_port: '10919',
      crimson_label: 'CrimsonX توربو',
      crimson_exe_path: '',
      crimson_auto_start: '0',
      crimson_user_configured: '0',
      // Telegram Bot & Sales settings
      tg_feature_enabled: '0', // Master module toggle (asked in Setup; OFF by default on updates)
      tg_enabled: '0',
      tg_bot_token: '',
      tg_bot_username: '',
      tg_use_proxy: '1',
      tg_card_number: '',
      tg_card_holder: '',
      tg_price_per_gb_rial: '50000',
      tg_support_username: '',
      tg_channel_url: '',
      tg_welcome_text: defaultWelcome,
      tg_guide_text: defaultGuide,
    };

    const insertDefault = this.db.prepare('INSERT OR IGNORE INTO settings (key, value) VALUES (?, ?)');
    for (const [k, v] of Object.entries(defaults)) {
      insertDefault.run(k, String(v));
    }
  }

  close() {
    try { this.db.close(); } catch { /* ignore */ }
  }

  // ── Settings ─────────────────────────────────────────────────────────────

  getSetting(key, fallback = '') {
    const row = this.db.prepare('SELECT value FROM settings WHERE key = ?').get(key);
    return row ? row.value : fallback;
  }

  setSetting(key, value) {
    this.db.prepare('INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
      .run(key, String(value ?? ''));
  }

  getAllSettings() {
    const rows = this.db.prepare('SELECT key, value FROM settings').all();
    const out = {};
    for (const r of rows) out[r.key] = r.value;
    return out;
  }

  getPublicSettings() {
    const s = this.getAllSettings();
    delete s.admin_password_hash;
    if (s.tg_bot_token) {
      s.tg_bot_token_masked = s.tg_bot_token.length > 10
        ? `${s.tg_bot_token.slice(0, 6)}••••••${s.tg_bot_token.slice(-4)}`
        : '••••••';
    } else {
      s.tg_bot_token_masked = '';
    }
    delete s.tg_bot_token;
    return s;
  }

  getTelegramSettings() {
    const s = this.getAllSettings();
    return {
      tg_enabled: s.tg_enabled === '1',
      tg_bot_token: s.tg_bot_token || '',
      tg_bot_username: s.tg_bot_username || '',
      tg_use_proxy: s.tg_use_proxy !== '0',
      tg_card_number: s.tg_card_number || '',
      tg_card_holder: s.tg_card_holder || '',
      tg_price_per_gb_rial: Number(s.tg_price_per_gb_rial || 50000) || 0,
      tg_support_username: s.tg_support_username || '',
      tg_channel_url: s.tg_channel_url || '',
      tg_welcome_text: s.tg_welcome_text || '',
      tg_guide_text: s.tg_guide_text || '',
    };
  }

  // ── Sessions ─────────────────────────────────────────────────────────────

  createSession(tokenHash, username, csrfToken, expiresAt, ip = '') {
    this.db.prepare('INSERT INTO sessions (token_hash, username, csrf_token, created_at, expires_at, ip) VALUES (?, ?, ?, ?, ?, ?)')
      .run(tokenHash, username, csrfToken, Date.now(), expiresAt, ip);
  }

  getSession(tokenHash) {
    const now = Date.now();
    const row = this.db.prepare('SELECT * FROM sessions WHERE token_hash = ? AND expires_at > ?').get(tokenHash, now);
    return row ? { ...row } : null;
  }

  deleteSession(tokenHash) {
    this.db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(tokenHash);
  }

  deleteAllSessions() {
    this.db.prepare('DELETE FROM sessions').run();
  }

  pruneSessions() {
    this.db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(Date.now());
  }

  // ── Inbounds ─────────────────────────────────────────────────────────────

  listInbounds() {
    const inbounds = this.db.prepare('SELECT * FROM inbounds ORDER BY id ASC').all();
    const clients = this.db.prepare('SELECT * FROM clients ORDER BY id DESC').all();
    const byInbound = new Map();
    for (const c of clients) {
      const obj = this._formatClient(c);
      if (!byInbound.has(obj.inbound_id)) byInbound.set(obj.inbound_id, []);
      byInbound.get(obj.inbound_id).push(obj);
    }
    return inbounds.map((row) => this._formatInbound(row, byInbound.get(row.id) || []));
  }

  getInbound(id) {
    const row = this.db.prepare('SELECT * FROM inbounds WHERE id = ?').get(Number(id));
    if (!row) return null;
    const clients = this.db.prepare('SELECT * FROM clients WHERE inbound_id = ? ORDER BY id DESC').all(Number(id))
      .map((c) => this._formatClient(c));
    return this._formatInbound(row, clients);
  }

  createInbound(input) {
    const protocol = String(input.protocol || 'vless').toLowerCase();
    const network = String(input.network || 'tcp').toLowerCase();
    const security = String(input.security || 'tls').toLowerCase();
    const port = Number(input.port);
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('پورت باید عددی بین ۱ تا ۶۵۵۳۵ باشد.');
    }
    if (!['vless', 'trojan', 'vmess', 'shadowsocks'].includes(protocol)) {
      throw new Error('پروتکل نامعتبر است.');
    }
    if (!['tcp', 'ws', 'grpc', 'xhttp'].includes(network)) {
      throw new Error('نوع شبکه (Transport) نامعتبر است.');
    }
    if (!['none', 'tls', 'reality'].includes(security)) {
      throw new Error('نوع امنیت (TLS/Reality) نامعتبر است.');
    }
    const remark = String(input.remark || `${protocol.toUpperCase()}-${port}`).trim().slice(0, 80);
    const listen = String(input.listen || '0.0.0.0').trim() || '0.0.0.0';
    const enabled = input.enabled === false || input.enabled === 0 ? 0 : 1;
    const tag = `inbound-${port}-${crypto.randomBytes(3).toString('hex')}`;

    const settings = { ...(input.settings || {}) };
    if (protocol === 'shadowsocks') {
      settings.method = settings.method || '2022-blake3-aes-128-gcm';
      settings.password = settings.password || crypto.randomBytes(16).toString('base64');
    }

    const stream = { ...(input.stream || {}) };
    if (network === 'ws') {
      stream.wsPath = stream.wsPath || '/' + crypto.randomBytes(4).toString('hex');
      stream.wsHost = stream.wsHost || '';
    } else if (network === 'grpc') {
      stream.grpcServiceName = stream.grpcServiceName || 'grpc-' + crypto.randomBytes(3).toString('hex');
    } else if (network === 'xhttp') {
      stream.xhttpPath = stream.xhttpPath || '/' + crypto.randomBytes(4).toString('hex');
      stream.xhttpMode = stream.xhttpMode || 'auto';
    }
    if (security === 'reality') {
      const keys = generateRealityKeys();
      stream.realityPrivateKey = stream.realityPrivateKey || keys.privateKey;
      stream.realityPublicKey = stream.realityPublicKey || keys.publicKey;
      stream.realityShortId = stream.realityShortId || keys.shortId;
      stream.realityDest = stream.realityDest || 'www.microsoft.com:443';
      stream.realityServerNames = stream.realityServerNames || ['www.microsoft.com'];
      stream.fingerprint = stream.fingerprint || 'chrome';
    } else if (security === 'tls') {
      stream.sni = stream.sni || '';
      stream.alpn = stream.alpn || (network === 'ws' ? ['http/1.1'] : network === 'grpc' ? ['h2'] : ['http/1.1']);
      stream.fingerprint = stream.fingerprint || 'chrome';
    }

    const stmt = this.db.prepare(`
      INSERT INTO inbounds (remark, protocol, port, listen, network, security, enabled, tag, settings_json, stream_json, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    const info = stmt.run(
      remark, protocol, port, listen, network, security, enabled, tag,
      JSON.stringify(settings), JSON.stringify(stream), Date.now()
    );
    return this.getInbound(info.lastInsertRowid);
  }

  updateInbound(id, patch) {
    const current = this.getInbound(id);
    if (!current) throw new Error('ورودی (Inbound) پیدا نشد.');

    const protocol = patch.protocol ? String(patch.protocol).toLowerCase() : current.protocol;
    const network = patch.network ? String(patch.network).toLowerCase() : current.network;
    const security = patch.security ? String(patch.security).toLowerCase() : current.security;
    const port = patch.port !== undefined ? Number(patch.port) : current.port;
    const remark = patch.remark !== undefined ? String(patch.remark).trim().slice(0, 80) : current.remark;
    const listen = patch.listen !== undefined ? String(patch.listen).trim() || '0.0.0.0' : current.listen;
    const enabled = patch.enabled !== undefined ? (patch.enabled ? 1 : 0) : (current.enabled ? 1 : 0);

    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('پورت نامعتبر است.');
    }
    if (!['vless', 'trojan', 'vmess', 'shadowsocks'].includes(protocol)) {
      throw new Error('پروتکل نامعتبر است.');
    }
    if (!['tcp', 'ws', 'grpc', 'xhttp'].includes(network)) {
      throw new Error('نوع شبکه نامعتبر است.');
    }
    if (!['none', 'tls', 'reality'].includes(security)) {
      throw new Error('نوع امنیت نامعتبر است.');
    }

    const settings = patch.settings ? { ...current.settings, ...patch.settings } : current.settings;
    const stream = patch.stream ? { ...current.stream, ...patch.stream } : current.stream;

    if (security === 'reality' && (!stream.realityPrivateKey || !stream.realityPublicKey)) {
      const keys = generateRealityKeys();
      stream.realityPrivateKey = keys.privateKey;
      stream.realityPublicKey = keys.publicKey;
      stream.realityShortId = stream.realityShortId || keys.shortId;
      stream.realityDest = stream.realityDest || 'www.microsoft.com:443';
      stream.realityServerNames = stream.realityServerNames || ['www.microsoft.com'];
    }

    this.db.prepare(`
      UPDATE inbounds
      SET remark = ?, protocol = ?, port = ?, listen = ?, network = ?, security = ?, enabled = ?, settings_json = ?, stream_json = ?
      WHERE id = ?
    `).run(
      remark, protocol, port, listen, network, security, enabled,
      JSON.stringify(settings), JSON.stringify(stream), Number(id)
    );
    return this.getInbound(id);
  }

  deleteInbound(id) {
    const info = this.db.prepare('DELETE FROM inbounds WHERE id = ?').run(Number(id));
    if (!info.changes) throw new Error('ورودی پیدا نشد.');
    return true;
  }

  // ── Clients ──────────────────────────────────────────────────────────────

  listClients({ groupId = null } = {}) {
    const baseSql = `
      SELECT c.*, i.remark AS inbound_remark, i.protocol AS inbound_protocol,
             i.port AS inbound_port, i.network AS inbound_network, i.security AS inbound_security,
             g.name AS group_name
      FROM clients c
      JOIN inbounds i ON i.id = c.inbound_id
      LEFT JOIN client_groups g ON g.id = c.group_id
    `;
    const rows = groupId !== null && groupId !== undefined && groupId !== ''
      ? this.db.prepare(`${baseSql} WHERE c.group_id = ? ORDER BY c.id DESC`).all(Number(groupId))
      : this.db.prepare(`${baseSql} ORDER BY c.id DESC`).all();
    return rows.map((r) => this._formatClient(r));
  }

  listClientsByTgUser(chatId) {
    const rows = this.db.prepare(`
      SELECT c.*, i.remark AS inbound_remark, i.protocol AS inbound_protocol,
             i.port AS inbound_port, i.network AS inbound_network, i.security AS inbound_security,
             g.name AS group_name
      FROM clients c
      JOIN inbounds i ON i.id = c.inbound_id
      LEFT JOIN client_groups g ON g.id = c.group_id
      WHERE c.tg_user_id = ?
      ORDER BY c.id DESC
    `).all(String(chatId));
    return rows.map((r) => this._formatClient(r));
  }

  getClient(id) {
    const row = this.db.prepare(`
      SELECT c.*, g.name AS group_name
      FROM clients c
      LEFT JOIN client_groups g ON g.id = c.group_id
      WHERE c.id = ?
    `).get(Number(id));
    return row ? this._formatClient(row) : null;
  }

  getClientsBySubId(subId) {
    const rows = this.db.prepare('SELECT * FROM clients WHERE sub_id = ?').all(String(subId));
    return rows.map((r) => this._formatClient(r));
  }

  createClient(input) {
    const inboundId = Number(input.inbound_id);
    const inbound = this.getInbound(inboundId);
    if (!inbound) throw new Error('ورودی انتخاب‌شده وجود ندارد.');

    const name = String(input.name || '').trim().slice(0, 64);
    if (!name) throw new Error('نام کاربر/مشتری الزامی است.');

    const cleanSlug = name.replace(/[^a-zA-Z0-9_-]/g, '').toLowerCase() || 'user';
    const email = String(input.email || `${cleanSlug}-${crypto.randomBytes(3).toString('hex')}`).trim().slice(0, 80);
    const uuid = String(input.uuid || crypto.randomUUID()).trim();
    const defaultPassword = inbound.protocol === 'shadowsocks'
      ? crypto.randomBytes(16).toString('base64')
      : crypto.randomBytes(12).toString('base64url');
    const password = String(input.password || defaultPassword).trim();
    const subId = String(input.sub_id || crypto.randomBytes(10).toString('base64url')).trim();
    const totalBytes = Math.max(0, Math.round(Number(input.total_bytes || 0)));
    const expiryTime = Math.max(0, Math.round(Number(input.expiry_time || 0)));
    const limitIp = Math.max(0, Math.round(Number(input.limit_ip || 0)));
    const flow = String(input.flow || (inbound.protocol === 'vless' && inbound.network === 'tcp' && inbound.security === 'reality' ? 'xtls-rprx-vision' : '')).trim();
    const note = String(input.note || '').trim().slice(0, 200);
    const enabled = input.enabled === false || input.enabled === 0 ? 0 : 1;
    const rawGroupId = input.group_id !== undefined && input.group_id !== null && input.group_id !== '' ? Number(input.group_id) : null;
    const groupId = rawGroupId && this.getGroup(rawGroupId) ? rawGroupId : null;
    const tgUserId = String(input.tg_user_id || '').trim().slice(0, 40);
    const tgUsername = String(input.tg_username || '').replace(/^@+/, '').trim().toLowerCase().slice(0, 64);

    const info = this.db.prepare(`
      INSERT INTO clients (inbound_id, group_id, tg_user_id, tg_username, name, email, uuid, password, flow, sub_id, limit_ip, total_bytes, expiry_time, enabled, note, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      inboundId, groupId, tgUserId, tgUsername, name, email, uuid, password, flow, subId, limitIp,
      totalBytes, expiryTime, enabled, note, Date.now()
    );
    return this.getClient(info.lastInsertRowid);
  }

  updateClient(id, patch) {
    const cur = this.getClient(id);
    if (!cur) throw new Error('کاربر پیدا نشد.');

    const inboundId = patch.inbound_id !== undefined ? Number(patch.inbound_id) : cur.inbound_id;
    if (inboundId !== cur.inbound_id && !this.getInbound(inboundId)) {
      throw new Error('ورودی جدید پیدا نشد.');
    }
    const name = patch.name !== undefined ? String(patch.name).trim().slice(0, 64) : cur.name;
    if (!name) throw new Error('نام کاربر نمی‌تواند خالی باشد.');
    const uuid = patch.uuid !== undefined ? String(patch.uuid).trim() : cur.uuid;
    const password = patch.password !== undefined ? String(patch.password).trim() : cur.password;
    const flow = patch.flow !== undefined ? String(patch.flow).trim() : cur.flow;
    const limitIp = patch.limit_ip !== undefined ? Math.max(0, Math.round(Number(patch.limit_ip))) : cur.limit_ip;
    const totalBytes = patch.total_bytes !== undefined ? Math.max(0, Math.round(Number(patch.total_bytes))) : cur.total_bytes;
    const expiryTime = patch.expiry_time !== undefined ? Math.max(0, Math.round(Number(patch.expiry_time))) : cur.expiry_time;
    const enabled = patch.enabled !== undefined ? (patch.enabled ? 1 : 0) : (cur.enabled ? 1 : 0);
    const note = patch.note !== undefined ? String(patch.note).trim().slice(0, 200) : cur.note;
    let groupId = cur.group_id ?? null;
    if (patch.group_id !== undefined) {
      const g = patch.group_id === null || patch.group_id === '' ? null : Number(patch.group_id);
      groupId = g && this.getGroup(g) ? g : null;
    }

    this.db.prepare(`
      UPDATE clients
      SET inbound_id = ?, group_id = ?, name = ?, uuid = ?, password = ?, flow = ?, limit_ip = ?, total_bytes = ?, expiry_time = ?, enabled = ?, note = ?
      WHERE id = ?
    `).run(inboundId, groupId, name, uuid, password, flow, limitIp, totalBytes, expiryTime, enabled, note, Number(id));

    return this.getClient(id);
  }

  resetClientTraffic(id) {
    const info = this.db.prepare('UPDATE clients SET up_bytes = 0, down_bytes = 0 WHERE id = ?').run(Number(id));
    if (!info.changes) throw new Error('کاربر پیدا نشد.');
    return this.getClient(id);
  }

  renewClient(id, { days = 30, resetTraffic = true } = {}) {
    const cur = this.getClient(id);
    if (!cur) throw new Error('کاربر پیدا نشد.');
    const addMs = Math.max(1, Math.round(Number(days) || 30)) * 24 * 60 * 60 * 1000;
    const baseTime = cur.expiry_time > Date.now() ? cur.expiry_time : Date.now();
    const nextExpiry = baseTime + addMs;
    if (resetTraffic) {
      this.db.prepare('UPDATE clients SET expiry_time = ?, up_bytes = 0, down_bytes = 0, enabled = 1 WHERE id = ?')
        .run(nextExpiry, Number(id));
    } else {
      this.db.prepare('UPDATE clients SET expiry_time = ?, enabled = 1 WHERE id = ?')
        .run(nextExpiry, Number(id));
    }
    return this.getClient(id);
  }

  createBulkClients({ inbound_id, group_id = null, prefix = 'VIP', count = 5, total_bytes = 0, expiry_time = 0, limit_ip = 1, note = '' }) {
    const n = Math.min(50, Math.max(1, Math.round(Number(count) || 1)));
    const cleanPrefix = String(prefix || 'VIP').trim().slice(0, 30) || 'VIP';
    const created = [];
    for (let i = 1; i <= n; i++) {
      const num = String(i).padStart(2, '0');
      const client = this.createClient({
        inbound_id,
        group_id,
        name: `${cleanPrefix}-${num}`,
        total_bytes,
        expiry_time,
        limit_ip,
        note,
        enabled: true,
      });
      created.push(client);
    }
    return created;
  }

  exportBackup() {
    const settings = this.getPublicSettings();
    const inbounds = this.db.prepare('SELECT * FROM inbounds ORDER BY id ASC').all().map((r) => ({ ...r }));
    const clients = this.db.prepare('SELECT * FROM clients ORDER BY id ASC').all().map((r) => ({ ...r }));
    return {
      format: 'vortexx-backup',
      version: 1,
      exportedAt: new Date().toISOString(),
      settings,
      inbounds,
      clients,
    };
  }

  importBackup(data) {
    if (!data || data.format !== 'vortexx-backup' || !Array.isArray(data.inbounds) || !Array.isArray(data.clients)) {
      throw new Error('فایل بکاپ معتبر نیست.');
    }
    const safeSettingKeys = ['brand_name', 'outbound_mode', 'pool_size', 'ir_bypass', 'sub_enabled', 'sub_path'];
    if (data.settings && typeof data.settings === 'object') {
      for (const k of safeSettingKeys) {
        if (data.settings[k] !== undefined) this.setSetting(k, data.settings[k]);
      }
    }

    const idMap = new Map();
    const existingPorts = new Set(this.db.prepare('SELECT port FROM inbounds').all().map((r) => r.port));
    const existingEmails = new Set(this.db.prepare('SELECT email FROM clients').all().map((r) => r.email));
    let importedInbounds = 0;
    let importedClients = 0;

    for (const ib of data.inbounds) {
      let port = Number(ib.port);
      while (existingPorts.has(port) && port < 65535) port++;
      existingPorts.add(port);
      const created = this.createInbound({
        remark: ib.remark,
        protocol: ib.protocol,
        port,
        listen: ib.listen || '0.0.0.0',
        network: ib.network,
        security: ib.security,
        enabled: Boolean(ib.enabled),
        settings: JSON.parse(ib.settings_json || '{}'),
        stream: JSON.parse(ib.stream_json || '{}'),
      });
      idMap.set(ib.id, created.id);
      importedInbounds++;
    }

    for (const cl of data.clients) {
      const targetIbId = idMap.get(cl.inbound_id);
      if (!targetIbId) continue;
      let email = String(cl.email || '');
      if (!email || existingEmails.has(email)) {
        email = `${email || 'user'}-${crypto.randomBytes(2).toString('hex')}`;
      }
      existingEmails.add(email);
      const created = this.createClient({
        inbound_id: targetIbId,
        name: cl.name,
        email,
        uuid: cl.uuid,
        password: cl.password,
        flow: cl.flow || '',
        sub_id: cl.sub_id,
        limit_ip: cl.limit_ip || 0,
        total_bytes: cl.total_bytes || 0,
        expiry_time: cl.expiry_time || 0,
        enabled: Boolean(cl.enabled),
        note: cl.note || '',
      });
      if (cl.up_bytes || cl.down_bytes) {
        this.addClientTraffic(created.email, cl.up_bytes || 0, cl.down_bytes || 0);
      }
      importedClients++;
    }
    return { importedInbounds, importedClients };
  }

  deleteClient(id) {
    const info = this.db.prepare('DELETE FROM clients WHERE id = ?').run(Number(id));
    if (!info.changes) throw new Error('کاربر پیدا نشد.');
    return true;
  }

  addClientTraffic(email, upDelta, downDelta) {
    if (!upDelta && !downDelta) return;
    this.db.prepare('UPDATE clients SET up_bytes = up_bytes + ?, down_bytes = down_bytes + ? WHERE email = ?')
      .run(Math.max(0, Math.round(upDelta)), Math.max(0, Math.round(downDelta)), String(email));
  }

  addInboundTraffic(tag, upDelta, downDelta) {
    if (!upDelta && !downDelta) return;
    this.db.prepare('UPDATE inbounds SET up_bytes = up_bytes + ?, down_bytes = down_bytes + ? WHERE tag = ?')
      .run(Math.max(0, Math.round(upDelta)), Math.max(0, Math.round(downDelta)), String(tag));
  }

  /**
   * Automatically disables any enabled client whose quota is exhausted or whose expiry date has passed.
   * Returns count of newly disabled clients so Xray config can be reloaded only when needed.
   */
  enforceQuotasAndExpiry(now = Date.now()) {
    const info = this.db.prepare(`
      UPDATE clients
      SET enabled = 0
      WHERE enabled = 1 AND (
        (total_bytes > 0 AND (up_bytes + down_bytes) >= total_bytes)
        OR (expiry_time > 0 AND expiry_time <= ?)
      )
    `).run(now);
    return info.changes || 0;
  }

  ensureDefaultInbound(preferredPort = 443) {
    const existing = this.db.prepare('SELECT COUNT(*) AS c FROM inbounds').get();
    if (existing && existing.c > 0) return;

    const port = Number.isInteger(Number(preferredPort)) && Number(preferredPort) > 0 && Number(preferredPort) <= 65535
      ? Number(preferredPort)
      : 443;
    const sslEnabled = this.getSetting('ssl_enabled') === '1';
    const host = this.getSetting('panel_host', '');
    if (sslEnabled) {
      this.createInbound({
        remark: 'VLESS-WS-TLS (پیش‌فرض)',
        protocol: 'vless',
        port,
        network: 'ws',
        security: 'tls',
        stream: { wsPath: '/ws-' + crypto.randomBytes(3).toString('hex'), sni: host, alpn: ['http/1.1'], fingerprint: 'chrome' },
      });
    } else {
      this.createInbound({
        remark: 'VLESS-Reality (پیش‌فرض)',
        protocol: 'vless',
        port,
        network: 'tcp',
        security: 'reality',
      });
    }
  }

  getSummaryStats() {
    const clients = this.listClients();
    const inbounds = this.db.prepare('SELECT COUNT(*) AS total, SUM(CASE WHEN enabled=1 THEN 1 ELSE 0 END) AS active FROM inbounds').get();
    const now = Date.now();
    let activeClients = 0;
    let expiredClients = 0;
    let depletedClients = 0;
    let totalUp = 0;
    let totalDown = 0;
    for (const c of clients) {
      totalUp += c.up_bytes;
      totalDown += c.down_bytes;
      const isExpired = c.expiry_time > 0 && c.expiry_time <= now;
      const isDepleted = c.total_bytes > 0 && (c.up_bytes + c.down_bytes) >= c.total_bytes;
      if (isExpired) expiredClients++;
      if (isDepleted) depletedClients++;
      if (c.enabled && !isExpired && !isDepleted) activeClients++;
    }
    return {
      totalInbounds: inbounds.total || 0,
      activeInbounds: inbounds.active || 0,
      totalClients: clients.length,
      activeClients,
      expiredClients,
      depletedClients,
      totalUp,
      totalDown,
    };
  }

  _formatInbound(row, clients) {
    let settings = {};
    let stream = {};
    try { settings = JSON.parse(row.settings_json || '{}'); } catch { settings = {}; }
    try { stream = JSON.parse(row.stream_json || '{}'); } catch { stream = {}; }
    return {
      id: row.id,
      remark: row.remark,
      protocol: row.protocol,
      port: row.port,
      listen: row.listen,
      network: row.network,
      security: row.security,
      enabled: Boolean(row.enabled),
      tag: row.tag,
      settings,
      stream,
      up_bytes: row.up_bytes || 0,
      down_bytes: row.down_bytes || 0,
      created_at: row.created_at,
      clients,
    };
  }

  _formatClient(row) {
    const now = Date.now();
    const used = (row.up_bytes || 0) + (row.down_bytes || 0);
    const expired = row.expiry_time > 0 && row.expiry_time <= now;
    const depleted = row.total_bytes > 0 && used >= row.total_bytes;
    let status = 'active';
    if (!row.enabled) status = 'disabled';
    if (expired) status = 'expired';
    else if (depleted) status = 'depleted';
    return {
      id: row.id,
      inbound_id: row.inbound_id,
      group_id: row.group_id ?? null,
      group_name: row.group_name || '',
      tg_user_id: row.tg_user_id || '',
      tg_username: row.tg_username || '',
      name: row.name,
      email: row.email,
      uuid: row.uuid,
      password: row.password,
      flow: row.flow || '',
      sub_id: row.sub_id,
      limit_ip: row.limit_ip || 0,
      total_bytes: row.total_bytes || 0,
      up_bytes: row.up_bytes || 0,
      down_bytes: row.down_bytes || 0,
      used_bytes: used,
      expiry_time: row.expiry_time || 0,
      enabled: Boolean(row.enabled),
      status,
      note: row.note || '',
      created_at: row.created_at,
      inbound_remark: row.inbound_remark || undefined,
      inbound_protocol: row.inbound_protocol || undefined,
      inbound_port: row.inbound_port || undefined,
      inbound_network: row.inbound_network || undefined,
      inbound_security: row.inbound_security || undefined,
    };
  }

  // ── Client Groups (Sub-branches / Categories) ────────────────────────────

  listGroups() {
    const rows = this.db.prepare(`
      SELECT g.*,
             (SELECT COUNT(*) FROM clients c WHERE c.group_id = g.id) AS client_count,
             (SELECT COUNT(*) FROM tg_plans p WHERE p.group_id = g.id AND p.enabled = 1) AS plan_count,
             i.remark AS default_inbound_remark
      FROM client_groups g
      LEFT JOIN inbounds i ON i.id = g.default_inbound_id
      ORDER BY g.id ASC
    `).all();
    return rows.map((r) => ({
      id: r.id,
      name: r.name,
      description: r.description || '',
      default_inbound_id: r.default_inbound_id ?? null,
      default_inbound_remark: r.default_inbound_remark || '',
      show_in_bot: Boolean(r.show_in_bot),
      client_count: r.client_count || 0,
      plan_count: r.plan_count || 0,
      created_at: r.created_at,
    }));
  }

  getGroup(id) {
    const r = this.db.prepare('SELECT * FROM client_groups WHERE id = ?').get(Number(id));
    if (!r) return null;
    return {
      id: r.id,
      name: r.name,
      description: r.description || '',
      default_inbound_id: r.default_inbound_id ?? null,
      show_in_bot: Boolean(r.show_in_bot),
      created_at: r.created_at,
    };
  }

  createGroup({ name, description = '', default_inbound_id = null, show_in_bot = true }) {
    const cleanName = String(name || '').trim().slice(0, 64);
    if (!cleanName) throw new Error('نام گروه/زیرشاخه الزامی است.');
    const desc = String(description || '').trim().slice(0, 200);
    const defIb = default_inbound_id ? Number(default_inbound_id) : null;
    const validIb = defIb && this.getInbound(defIb) ? defIb : null;
    const show = show_in_bot === false || show_in_bot === 0 ? 0 : 1;
    try {
      const info = this.db.prepare(`
        INSERT INTO client_groups (name, description, default_inbound_id, show_in_bot, created_at)
        VALUES (?, ?, ?, ?, ?)
      `).run(cleanName, desc, validIb, show, Date.now());
      return this.getGroup(info.lastInsertRowid);
    } catch (err) {
      if (String(err.message).includes('UNIQUE')) {
        throw new Error('گروهی با این نام قبلاً ساخته شده است.');
      }
      throw err;
    }
  }

  updateGroup(id, patch) {
    const cur = this.getGroup(id);
    if (!cur) throw new Error('گروه پیدا نشد.');
    const name = patch.name !== undefined ? String(patch.name).trim().slice(0, 64) : cur.name;
    if (!name) throw new Error('نام گروه نمی‌تواند خالی باشد.');
    const description = patch.description !== undefined ? String(patch.description).trim().slice(0, 200) : cur.description;
    let defIb = cur.default_inbound_id;
    if (patch.default_inbound_id !== undefined) {
      const n = patch.default_inbound_id ? Number(patch.default_inbound_id) : null;
      defIb = n && this.getInbound(n) ? n : null;
    }
    const showInBot = patch.show_in_bot !== undefined ? (patch.show_in_bot ? 1 : 0) : (cur.show_in_bot ? 1 : 0);
    this.db.prepare(`
      UPDATE client_groups SET name = ?, description = ?, default_inbound_id = ?, show_in_bot = ? WHERE id = ?
    `).run(name, description, defIb, showInBot, Number(id));
    return this.getGroup(id);
  }

  deleteGroup(id) {
    const info = this.db.prepare('DELETE FROM client_groups WHERE id = ?').run(Number(id));
    if (!info.changes) throw new Error('گروه پیدا نشد.');
    return true;
  }

  // ── Telegram Bot Admins ──────────────────────────────────────────────────

  listTgAdmins() {
    return this.db.prepare('SELECT * FROM tg_admins ORDER BY id ASC').all().map((r) => ({ ...r }));
  }

  addTgAdmin({ username, label = '' }) {
    const clean = String(username || '').replace(/^@+/, '').trim().toLowerCase().slice(0, 64);
    if (!clean || clean.length < 2) throw new Error('یوزرنیم تلگرام ادمین معتبر نیست.');
    const cleanLabel = String(label || '').trim().slice(0, 64);
    // If this user has already messaged the bot, pre-fill their chat_id automatically!
    const existingUser = this.db.prepare('SELECT chat_id FROM tg_users WHERE LOWER(username) = ?').get(clean);
    const chatId = existingUser ? String(existingUser.chat_id) : '';
    try {
      const info = this.db.prepare(`
        INSERT INTO tg_admins (username, chat_id, label, created_at) VALUES (?, ?, ?, ?)
      `).run(clean, chatId, cleanLabel, Date.now());
      return this.db.prepare('SELECT * FROM tg_admins WHERE id = ?').get(info.lastInsertRowid);
    } catch (err) {
      if (String(err.message).includes('UNIQUE')) {
        throw new Error(`ادمین @${clean} قبلاً اضافه شده است.`);
      }
      throw err;
    }
  }

  bindTgAdminChatId(username, chatId) {
    const clean = String(username || '').replace(/^@+/, '').trim().toLowerCase();
    if (!clean || !chatId) return false;
    const info = this.db.prepare('UPDATE tg_admins SET chat_id = ? WHERE LOWER(username) = ?')
      .run(String(chatId), clean);
    return info.changes > 0;
  }

  isTgAdmin(username, chatId) {
    const clean = String(username || '').replace(/^@+/, '').trim().toLowerCase();
    const cid = String(chatId || '').trim();
    if (clean) {
      const byUser = this.db.prepare('SELECT id, chat_id FROM tg_admins WHERE LOWER(username) = ?').get(clean);
      if (byUser) {
        if (cid && byUser.chat_id !== cid) {
          this.db.prepare('UPDATE tg_admins SET chat_id = ? WHERE id = ?').run(cid, byUser.id);
        }
        return true;
      }
    }
    if (cid) {
      const byCid = this.db.prepare('SELECT id FROM tg_admins WHERE chat_id = ?').get(cid);
      if (byCid) return true;
    }
    return false;
  }

  removeTgAdmin(id) {
    const info = this.db.prepare('DELETE FROM tg_admins WHERE id = ?').run(Number(id));
    if (!info.changes) throw new Error('ادمین پیدا نشد.');
    return true;
  }

  // ── Telegram Bot Users ───────────────────────────────────────────────────

  upsertTgUser({ chat_id, username = '', first_name = '', last_name = '', referred_by = '' }) {
    const cid = String(chat_id);
    const uname = String(username || '').replace(/^@+/, '').trim();
    const fname = String(first_name || '').trim().slice(0, 80);
    const lname = String(last_name || '').trim().slice(0, 80);
    const ref = String(referred_by || '').trim().slice(0, 40);
    const now = Date.now();
    this.db.prepare(`
      INSERT INTO tg_users (chat_id, username, first_name, last_name, referred_by, created_at, last_seen_at)
      VALUES (?, ?, ?, ?, ?, ?, ?)
      ON CONFLICT(chat_id) DO UPDATE SET
        username = excluded.username,
        first_name = excluded.first_name,
        last_name = excluded.last_name,
        last_seen_at = excluded.last_seen_at
    `).run(cid, uname, fname, lname, ref, now, now);
    if (uname) this.bindTgAdminChatId(uname, cid);
    return this.getTgUser(cid);
  }

  getTgUser(chatId) {
    const r = this.db.prepare('SELECT * FROM tg_users WHERE chat_id = ?').get(String(chatId));
    return r ? { ...r, is_banned: Boolean(r.is_banned) } : null;
  }

  listTgUsers() {
    return this.db.prepare('SELECT * FROM tg_users ORDER BY last_seen_at DESC').all()
      .map((r) => ({ ...r, is_banned: Boolean(r.is_banned) }));
  }

  countTgUsers() {
    const r = this.db.prepare('SELECT COUNT(*) AS c FROM tg_users').get();
    return r ? r.c : 0;
  }

  // ── Telegram Shop Plans ──────────────────────────────────────────────────

  listTgPlans({ onlyEnabled = false, groupId = undefined } = {}) {
    let sql = `
      SELECT p.*, g.name AS group_name, i.remark AS inbound_remark, i.protocol AS inbound_protocol
      FROM tg_plans p
      LEFT JOIN client_groups g ON g.id = p.group_id
      JOIN inbounds i ON i.id = p.inbound_id
    `;
    const clauses = [];
    const params = [];
    if (onlyEnabled) clauses.push('p.enabled = 1');
    if (groupId !== undefined) {
      if (groupId === null) clauses.push('p.group_id IS NULL');
      else { clauses.push('p.group_id = ?'); params.push(Number(groupId)); }
    }
    if (clauses.length) sql += ' WHERE ' + clauses.join(' AND ');
    sql += ' ORDER BY p.sort_order ASC, p.gb ASC, p.id ASC';
    return this.db.prepare(sql).all(...params).map((r) => ({
      ...r,
      group_id: r.group_id ?? null,
      group_name: r.group_name || '',
      enabled: Boolean(r.enabled),
    }));
  }

  getTgPlan(id) {
    const r = this.db.prepare(`
      SELECT p.*, g.name AS group_name, i.remark AS inbound_remark
      FROM tg_plans p
      LEFT JOIN client_groups g ON g.id = p.group_id
      JOIN inbounds i ON i.id = p.inbound_id
      WHERE p.id = ?
    `).get(Number(id));
    if (!r) return null;
    return { ...r, group_id: r.group_id ?? null, group_name: r.group_name || '', enabled: Boolean(r.enabled) };
  }

  createTgPlan(input) {
    const name = String(input.name || '').trim().slice(0, 80);
    if (!name) throw new Error('نام پلن/کانفیگ الزامی است.');
    const inboundId = Number(input.inbound_id);
    if (!this.getInbound(inboundId)) throw new Error('ورودی (Inbound) انتخاب‌شده معتبر نیست.');
    const rawGroup = input.group_id !== undefined && input.group_id !== null && input.group_id !== '' ? Number(input.group_id) : null;
    const groupId = rawGroup && this.getGroup(rawGroup) ? rawGroup : null;
    const gb = Math.max(0, Number(input.gb || 0));
    const days = Math.max(0, Math.round(Number(input.days || 30)));
    const limitIp = Math.max(0, Math.round(Number(input.limit_ip || 1)));
    const perGb = Number(this.getSetting('tg_price_per_gb_rial', '50000')) || 0;
    const priceRial = input.price_rial !== undefined && input.price_rial !== '' && input.price_rial !== null
      ? Math.max(0, Math.round(Number(input.price_rial)))
      : Math.max(0, Math.round(gb * perGb));
    const description = String(input.description || '').trim().slice(0, 240);
    const enabled = input.enabled === false || input.enabled === 0 ? 0 : 1;
    const sortOrder = Math.round(Number(input.sort_order || 0));

    const info = this.db.prepare(`
      INSERT INTO tg_plans (group_id, inbound_id, name, gb, days, limit_ip, price_rial, description, enabled, sort_order, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(groupId, inboundId, name, gb, days, limitIp, priceRial, description, enabled, sortOrder, Date.now());
    return this.getTgPlan(info.lastInsertRowid);
  }

  updateTgPlan(id, patch) {
    const cur = this.getTgPlan(id);
    if (!cur) throw new Error('پلن پیدا نشد.');
    const name = patch.name !== undefined ? String(patch.name).trim().slice(0, 80) : cur.name;
    if (!name) throw new Error('نام پلن نمی‌تواند خالی باشد.');
    const inboundId = patch.inbound_id !== undefined ? Number(patch.inbound_id) : cur.inbound_id;
    if (!this.getInbound(inboundId)) throw new Error('ورودی انتخاب‌شده معتبر نیست.');
    let groupId = cur.group_id;
    if (patch.group_id !== undefined) {
      const g = patch.group_id === null || patch.group_id === '' ? null : Number(patch.group_id);
      groupId = g && this.getGroup(g) ? g : null;
    }
    const gb = patch.gb !== undefined ? Math.max(0, Number(patch.gb)) : cur.gb;
    const days = patch.days !== undefined ? Math.max(0, Math.round(Number(patch.days))) : cur.days;
    const limitIp = patch.limit_ip !== undefined ? Math.max(0, Math.round(Number(patch.limit_ip))) : cur.limit_ip;
    const priceRial = patch.price_rial !== undefined ? Math.max(0, Math.round(Number(patch.price_rial))) : cur.price_rial;
    const description = patch.description !== undefined ? String(patch.description).trim().slice(0, 240) : cur.description;
    const enabled = patch.enabled !== undefined ? (patch.enabled ? 1 : 0) : (cur.enabled ? 1 : 0);
    const sortOrder = patch.sort_order !== undefined ? Math.round(Number(patch.sort_order)) : cur.sort_order;

    this.db.prepare(`
      UPDATE tg_plans
      SET group_id = ?, inbound_id = ?, name = ?, gb = ?, days = ?, limit_ip = ?, price_rial = ?, description = ?, enabled = ?, sort_order = ?
      WHERE id = ?
    `).run(groupId, inboundId, name, gb, days, limitIp, priceRial, description, enabled, sortOrder, Number(id));
    return this.getTgPlan(id);
  }

  deleteTgPlan(id) {
    const info = this.db.prepare('DELETE FROM tg_plans WHERE id = ?').run(Number(id));
    if (!info.changes) throw new Error('پلن پیدا نشد.');
    return true;
  }

  // ── Telegram Orders & Payment Receipts ───────────────────────────────────

  listTgOrders({ status = null, chatId = null, limit = 100 } = {}) {
    const clauses = [];
    const params = [];
    if (status && status !== 'all') { clauses.push('status = ?'); params.push(String(status)); }
    if (chatId) { clauses.push('chat_id = ?'); params.push(String(chatId)); }
    const where = clauses.length ? 'WHERE ' + clauses.join(' AND ') : '';
    return this.db.prepare(`SELECT * FROM tg_orders ${where} ORDER BY id DESC LIMIT ?`)
      .all(...params, Math.min(500, Math.max(1, Number(limit) || 100)))
      .map((r) => ({ ...r }));
  }

  getTgOrder(id) {
    const r = this.db.prepare('SELECT * FROM tg_orders WHERE id = ?').get(Number(id));
    return r ? { ...r } : null;
  }

  createTgOrder(input) {
    const code = `VX-${crypto.randomInt(100000, 999999)}`;
    const info = this.db.prepare(`
      INSERT INTO tg_orders (
        order_code, chat_id, tg_username, tg_name, plan_id, plan_name,
        group_id, group_name, inbound_id, gb, days, limit_ip, amount_rial,
        order_type, renew_client_id, receipt_file_id, receipt_text, status, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?)
    `).run(
      code,
      String(input.chat_id),
      String(input.tg_username || '').replace(/^@+/, '').trim(),
      String(input.tg_name || '').trim().slice(0, 80),
      input.plan_id ? Number(input.plan_id) : null,
      String(input.plan_name || 'اشتراک VPN').slice(0, 80),
      input.group_id ? Number(input.group_id) : null,
      String(input.group_name || '').slice(0, 64),
      Number(input.inbound_id),
      Number(input.gb || 0),
      Math.round(Number(input.days || 30)),
      Math.round(Number(input.limit_ip || 1)),
      Math.max(0, Math.round(Number(input.amount_rial || 0))),
      input.order_type === 'renew' ? 'renew' : 'new',
      input.renew_client_id ? Number(input.renew_client_id) : null,
      String(input.receipt_file_id || ''),
      String(input.receipt_text || '').slice(0, 500),
      Date.now()
    );
    return this.getTgOrder(info.lastInsertRowid);
  }

  markTgOrderApproved(id, { reviewed_by = 'admin', client_id = null, sub_url = '' }) {
    this.db.prepare(`
      UPDATE tg_orders
      SET status = 'approved', reviewed_by = ?, client_id = ?, sub_url = ?, reviewed_at = ?
      WHERE id = ?
    `).run(String(reviewed_by), client_id ? Number(client_id) : null, String(sub_url || ''), Date.now(), Number(id));
    return this.getTgOrder(id);
  }

  markTgOrderRejected(id, { reviewed_by = 'admin', reject_reason = '' }) {
    this.db.prepare(`
      UPDATE tg_orders
      SET status = 'rejected', reviewed_by = ?, reject_reason = ?, reviewed_at = ?
      WHERE id = ?
    `).run(String(reviewed_by), String(reject_reason || '').slice(0, 240), Date.now(), Number(id));
    return this.getTgOrder(id);
  }

  // ── Accounting & Financial Ledger ────────────────────────────────────────

  listAccounting({ type = null, category = null, limit = 200 } = {}) {
    const clauses = [];
    const params = [];
    if (type && type !== 'all') { clauses.push('type = ?'); params.push(String(type)); }
    if (category && category !== 'all') { clauses.push('category = ?'); params.push(String(category)); }
    const where = clauses.length ? 'WHERE ' + clauses.join(' AND ') : '';
    return this.db.prepare(`SELECT * FROM accounting_entries ${where} ORDER BY created_at DESC, id DESC LIMIT ?`)
      .all(...params, Math.min(1000, Math.max(1, Number(limit) || 200)))
      .map((r) => ({ ...r }));
  }

  addAccountingEntry({
    type = 'income',
    category = 'manual_sale',
    amount_rial,
    title,
    note = '',
    order_id = null,
    client_id = null,
    tg_username = '',
    created_by = 'admin',
  }) {
    const t = type === 'expense' ? 'expense' : 'income';
    const amt = Math.round(Number(amount_rial || 0));
    if (!Number.isFinite(amt) || amt <= 0) throw new Error('مبلغ به ریال باید بزرگ‌تر از صفر باشد.');
    const cleanTitle = String(title || '').trim().slice(0, 120);
    if (!cleanTitle) throw new Error('عنوان تراکنش الزامی است.');
    const cleanCat = String(category || (t === 'expense' ? 'server_cost' : 'manual_sale')).slice(0, 40);
    const info = this.db.prepare(`
      INSERT INTO accounting_entries (type, category, amount_rial, title, note, order_id, client_id, tg_username, created_by, created_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      t, cleanCat, amt, cleanTitle, String(note || '').trim().slice(0, 240),
      order_id ? Number(order_id) : null,
      client_id ? Number(client_id) : null,
      String(tg_username || '').replace(/^@+/, '').trim(),
      String(created_by || 'admin').slice(0, 64),
      Date.now()
    );
    return this.db.prepare('SELECT * FROM accounting_entries WHERE id = ?').get(info.lastInsertRowid);
  }

  deleteAccountingEntry(id) {
    const info = this.db.prepare('DELETE FROM accounting_entries WHERE id = ?').run(Number(id));
    if (!info.changes) throw new Error('تراکنش پیدا نشد.');
    return true;
  }

  getAccountingSummary() {
    const now = new Date();
    const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime();
    const startOfMonth = new Date(now.getFullYear(), now.getMonth(), 1).getTime();
    const last30Days = Date.now() - 30 * 24 * 60 * 60 * 1000;

    const entries = this.db.prepare('SELECT type, category, amount_rial, created_at FROM accounting_entries').all();
    let totalIncome = 0;
    let totalExpense = 0;
    let todayIncome = 0;
    let monthIncome = 0;
    let last30Income = 0;
    let botSalesTotal = 0;
    let manualSalesTotal = 0;

    for (const e of entries) {
      const amt = Number(e.amount_rial || 0);
      if (e.type === 'income') {
        totalIncome += amt;
        if (e.created_at >= startOfToday) todayIncome += amt;
        if (e.created_at >= startOfMonth) monthIncome += amt;
        if (e.created_at >= last30Days) last30Income += amt;
        if (e.category === 'bot_sale' || e.category === 'renew') botSalesTotal += amt;
        else manualSalesTotal += amt;
      } else {
        totalExpense += amt;
      }
    }

    const orderStats = this.db.prepare(`
      SELECT
        SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END) AS pending,
        SUM(CASE WHEN status = 'approved' THEN 1 ELSE 0 END) AS approved,
        SUM(CASE WHEN status = 'rejected' THEN 1 ELSE 0 END) AS rejected,
        COUNT(*) AS total
      FROM tg_orders
    `).get();

    return {
      totalIncomeRial: totalIncome,
      totalExpenseRial: totalExpense,
      netProfitRial: totalIncome - totalExpense,
      todayIncomeRial: todayIncome,
      monthIncomeRial: monthIncome,
      last30IncomeRial: last30Income,
      botSalesRial: botSalesTotal,
      manualSalesRial: manualSalesTotal,
      totalEntries: entries.length,
      ordersPending: orderStats?.pending || 0,
      ordersApproved: orderStats?.approved || 0,
      ordersRejected: orderStats?.rejected || 0,
      ordersTotal: orderStats?.total || 0,
      botUsersCount: this.countTgUsers(),
    };
  }
}

module.exports = {
  PanelDB,
  ROOT_DIR,
  INSTANCE_NAME,
  DATA_DIR,
  DEFAULT_DB_PATH,
  generateSecretPath,
  generateRealityKeys,
};
