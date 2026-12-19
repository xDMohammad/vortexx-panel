'use strict';

/**
 * High-Speed Multi-Node Exit Pool Manager (White-Label).
 *
 * Runs N parallel exit worker instances (default: 4, configurable 1..8), each with its own
 * isolated device identity, proxy pool, and local SOCKS5 port (basePort + i*2).
 * Xray's Observatory + `leastLoad` Load Balancer spreads concurrent streams across all
 * healthy exit nodes — dramatically increasing aggregate throughput and eliminating stalls.
 */

const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const tls = require('node:tls');
const crypto = require('node:crypto');
const { EventEmitter } = require('node:events');
const { spawn, execFile } = require('node:child_process');
const { ROOT_DIR, DATA_DIR } = require('./db');

const PROBE_HOSTS = ['www.youtube.com', 'www.instagram.com'];
const MAX_LOGS = 300;

const COUNTRY_FA = {
  Germany: 'آلمان', Netherlands: 'هلند', 'United States': 'آمریکا', France: 'فرانسه',
  'United Kingdom': 'انگلیس', Canada: 'کانادا', Sweden: 'سوئد', Finland: 'فنلاند',
  Singapore: 'سنگاپور', Japan: 'ژاپن', Ireland: 'ایرلند', Poland: 'لهستان',
  Switzerland: 'سوئیس', Austria: 'اتریش', Spain: 'اسپانیا', Italy: 'ایتالیا',
  Belgium: 'بلژیک', Norway: 'نروژ', Denmark: 'دانمارک', India: 'هند',
  Australia: 'استرالیا', Brazil: 'برزیل', Romania: 'رومانی', Turkey: 'ترکیه',
};

function socksTlsProbe(socksPort, host, timeoutMs = 9000) {
  return new Promise((resolve) => {
    const start = Date.now();
    const sock = new net.Socket();
    let stage = 0;
    let done = false;
    let secure = null;

    const finish = (ok) => {
      if (done) return;
      done = true;
      try { if (secure) secure.destroy(); } catch { /* ignore */ }
      try { sock.destroy(); } catch { /* ignore */ }
      resolve({ ok, ms: ok ? Math.max(1, Date.now() - start) : -1 });
    };

    sock.setTimeout(timeoutMs, () => finish(false));
    sock.on('error', () => finish(false));
    sock.on('close', () => finish(false));
    sock.connect(socksPort, '127.0.0.1', () => {
      sock.write(Buffer.from([0x05, 0x01, 0x00]));
    });

    sock.on('data', (data) => {
      if (stage === 0) {
        if (data.length < 2 || data[0] !== 0x05 || data[1] !== 0x00) return finish(false);
        stage = 1;
        const h = Buffer.from(host, 'utf8');
        sock.write(Buffer.concat([
          Buffer.from([0x05, 0x01, 0x00, 0x03, h.length]),
          h,
          Buffer.from([0x01, 0xbb]),
        ]));
        return;
      }
      if (stage === 1) {
        if (data.length < 2 || data[0] !== 0x05 || data[1] !== 0x00) return finish(false);
        stage = 2;
        sock.removeAllListeners('data');
        sock.setTimeout(0);
        secure = tls.connect({ socket: sock, servername: host, rejectUnauthorized: false });
        secure.setTimeout(timeoutMs, () => finish(false));
        secure.on('secureConnect', () => finish(true));
        secure.on('error', () => finish(false));
        secure.on('close', () => finish(false));
      }
    });
  });
}

class ExitNodeWorker {
  constructor(index, { binPath, socksPort, httpPort, proxyAll, onLog, onUpdate }) {
    this.index = index;
    this.tag = `exit-${index}`;
    this.binPath = binPath;
    this.socksPort = socksPort;
    this.httpPort = httpPort;
    this.proxyAll = proxyAll;
    this.dataDir = path.join(DATA_DIR, 'pool', `node-${index}`);
    this.onLog = onLog;
    this.onUpdate = onUpdate;
    this.proc = null;
    this.wanted = false;
    this.watchTimer = null;
    this.restartTimer = null;
    this.state = {
      index,
      tag: this.tag,
      socksPort,
      httpPort,
      running: false,
      connected: false,
      stage: 'idle',
      detail: 'آماده',
      exitCity: '',
      exitCountry: '',
      exitCode: '',
      latencyMs: 0,
      proxyOk: false,
      since: null,
      error: null,
    };
  }

  _ensureDir() {
    fs.mkdirSync(this.dataDir, { recursive: true });
    return this.dataDir;
  }

  getDeviceId() {
    const f = path.join(this._ensureDir(), 'node-id');
    try {
      const existing = fs.readFileSync(f, 'utf8').trim();
      if (existing) return existing;
    } catch { /* first run */ }
    const id = `vx-n${this.index}-${crypto.randomBytes(6).toString('hex')}`;
    try { fs.writeFileSync(f, id, 'utf8'); } catch { /* ignore */ }
    return id;
  }

  exitLabel() {
    if (!this.state.exitCountry && !this.state.exitCity) return '';
    const c = COUNTRY_FA[this.state.exitCountry] || this.state.exitCountry || this.state.exitCode;
    return this.state.exitCity ? `${this.state.exitCity} — ${c}` : c;
  }

  getStatus() {
    return {
      ...this.state,
      exitLabel: this.exitLabel(),
      nodeId: this.getDeviceId(),
    };
  }

  start() {
    if (this.proc) return;
    this.wanted = true;
    clearTimeout(this.restartTimer);
    this._stopWatch();

    this.state = {
      ...this.state,
      running: true,
      connected: false,
      stage: 'starting',
      detail: 'راه‌اندازی نود...',
      exitCity: '',
      exitCountry: '',
      exitCode: '',
      latencyMs: 0,
      proxyOk: false,
      since: null,
      error: null,
    };
    this.onUpdate();

    const args = [
      '-socks', `127.0.0.1:${this.socksPort}`,
      '-http', `127.0.0.1:${this.httpPort}`,
      '-configdir', this._ensureDir(),
      '-deviceid', this.getDeviceId(),
      this.proxyAll ? '-proxyall=true' : '-proxyall=false',
    ];

    this.onLog(`Node #${this.index} starting on 127.0.0.1:${this.socksPort}`);
    const child = spawn(this.binPath, args, {
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    this.proc = child;

    child.on('error', (err) => {
      if (this.proc === child) this.proc = null;
      this.state.running = false;
      this.state.connected = false;
      this.state.stage = 'error';
      this.state.error = err.message;
      this.onLog(`Node #${this.index} spawn error: ${err.message}`);
      this.onUpdate();
    });

    let buf = '';
    const onChunk = (chunk) => {
      buf += chunk.toString('utf8');
      const lines = buf.split(/\r?\n/);
      buf = lines.pop() || '';
      for (const l of lines) this._parseLine(l);
    };
    child.stdout.on('data', onChunk);
    child.stderr.on('data', onChunk);

    child.on('exit', (code) => {
      if (this.proc === child) this.proc = null;
      this._stopWatch();
      this.state.running = false;
      this.state.connected = false;
      this.state.stage = this.wanted ? 'error' : 'idle';
      this.state.detail = this.wanted ? `خروج غیرمنتظره (${code}) — تلاش مجدد` : 'متوقف';
      this.onUpdate();

      if (this.wanted) {
        this.restartTimer = setTimeout(() => {
          if (this.wanted && !this.proc) this.start();
        }, 5000);
        if (this.restartTimer.unref) this.restartTimer.unref();
      }
    });
  }

  _parseLine(raw) {
    const s = String(raw).trim();
    if (!s) return;
    const m = /^\[lantern\]\s*(.*)$/.exec(s);
    if (!m) return;
    const ev = m[1];

    if (/^listening/.test(ev)) {
      this.state.stage = 'testing';
      this.state.detail = 'تست مسیر پرسرعت...';
      this.onUpdate();
      this._startWatch();
      return;
    }
    if (/^proxy ok/.test(ev)) {
      this.state.proxyOk = true;
      this.onUpdate();
      return;
    }
    const ex = /^exit\s+(.*)$/.exec(ev);
    if (ex) {
      const [city, country, code] = ex[1].split('|');
      this.state.exitCity = (city || '').trim();
      this.state.exitCountry = (country || '').trim();
      this.state.exitCode = (code || '').trim();
      this.onLog(`Node #${this.index} exit -> ${this.state.exitCity || ''} ${this.state.exitCountry || ''}`.trim());
      this.onUpdate();
    }
  }

  _startWatch() {
    this._stopWatch();
    const tick = async () => {
      if (!this.proc || !this.wanted) return;
      const r1 = await socksTlsProbe(this.socksPort, PROBE_HOSTS[0], 9000);
      let ok = r1.ok;
      let latency = r1.ms;
      if (ok) {
        const r2 = await socksTlsProbe(this.socksPort, PROBE_HOSTS[1], 9000);
        ok = r2.ok;
        if (r2.ok) latency = Math.round((r1.ms + r2.ms) / 2);
      }
      if (!this.proc || !this.wanted) return;
      if (ok) {
        const wasConnected = this.state.connected;
        this.state.connected = true;
        this.state.stage = 'up';
        this.state.latencyMs = latency;
        this.state.detail = `متصل (${latency} ms)`;
        if (!this.state.since) this.state.since = Date.now();
        if (!wasConnected) {
          this.onLog(`Node #${this.index} ONLINE (${latency}ms)${this.state.exitCountry ? ' · ' + this.state.exitCountry : ''}`);
        }
        this.onUpdate();
      } else {
        this.state.connected = false;
        this.state.stage = 'listening';
        this.state.detail = 'در حال یافتن مسیر...';
        this.onUpdate();
      }
      this.watchTimer = setTimeout(tick, this.state.connected ? 35000 : 8000);
      if (this.watchTimer.unref) this.watchTimer.unref();
    };
    tick();
  }

  _stopWatch() {
    if (this.watchTimer) {
      clearTimeout(this.watchTimer);
      this.watchTimer = null;
    }
  }

  stop() {
    this.wanted = false;
    clearTimeout(this.restartTimer);
    this._stopWatch();
    const p = this.proc;
    this.proc = null;
    if (p) {
      try { p.kill(); } catch { /* ignore */ }
      if (process.platform === 'win32' && p.pid) {
        try { execFile('taskkill', ['/F', '/PID', String(p.pid)], { windowsHide: true }, () => {}); } catch { /* ignore */ }
      }
    }
    this.state.running = false;
    this.state.connected = false;
    this.state.stage = 'idle';
    this.state.detail = 'متوقف';
    this.onUpdate();
  }

  async rotate() {
    const wasWanted = this.wanted || !!this.proc;
    this.stop();
    await new Promise((r) => setTimeout(r, 500));
    try {
      for (const f of fs.readdirSync(this._ensureDir())) {
        try { fs.rmSync(path.join(this.dataDir, f), { recursive: true, force: true }); } catch { /* ignore */ }
      }
    } catch { /* ignore */ }
    this.getDeviceId();
    this.onLog(`Node #${this.index} rotated to fresh route identity.`);
    if (wasWanted) this.start();
  }
}

class LanternEngine extends EventEmitter {
  constructor(db) {
    super();
    this.db = db;
    this.nodes = [];
    this.logs = [];
    this.running = false;
  }

  binPath() {
    return path.join(ROOT_DIR, 'bin', 'lantern.exe');
  }

  isInstalled() {
    return fs.existsSync(this.binPath());
  }

  getPoolSize() {
    const n = Number(this.db.getSetting('pool_size', '4'));
    return Math.min(8, Math.max(1, Number.isFinite(n) ? Math.round(n) : 4));
  }

  getBaseSocksPort() {
    return Number(this.db.getSetting('lantern_socks_port', '20840')) || 20840;
  }

  /** Returns the configured SOCKS5 endpoints for Xray Load Balancer. */
  getPoolEndpoints() {
    const size = this.getPoolSize();
    const base = this.getBaseSocksPort();
    const out = [];
    for (let i = 1; i <= size; i++) {
      out.push({
        index: i,
        tag: `exit-${i}`,
        socksPort: base + (i - 1) * 2,
        httpPort: base + (i - 1) * 2 + 1,
      });
    }
    return out;
  }

  _log(msg) {
    const line = `[${new Date().toLocaleTimeString('en-GB')}] [ExitPool] ${msg}`;
    this.logs.push(line);
    if (this.logs.length > MAX_LOGS) this.logs = this.logs.slice(-MAX_LOGS);
    this.emit('log', line);
  }

  _emitStatus() {
    this.emit('status', this.getStatus());
  }

  getLogs() {
    return this.logs.slice();
  }

  getStatus() {
    const nodes = this.nodes.length
      ? this.nodes.map((n) => n.getStatus())
      : this.getPoolEndpoints().map((ep) => ({
          index: ep.index,
          tag: ep.tag,
          socksPort: ep.socksPort,
          httpPort: ep.httpPort,
          running: false,
          connected: false,
          stage: 'idle',
          detail: 'متوقف',
          exitLabel: '',
          latencyMs: 0,
        }));

    const connectedNodes = nodes.filter((n) => n.connected);
    const runningNodes = nodes.filter((n) => n.running);
    const bestNode = connectedNodes.slice().sort((a, b) => (a.latencyMs || 9999) - (b.latencyMs || 9999))[0] || null;
    const avgLatency = connectedNodes.length
      ? Math.round(connectedNodes.reduce((sum, n) => sum + (n.latencyMs || 0), 0) / connectedNodes.length)
      : 0;

    return {
      installed: this.isInstalled(),
      poolSize: this.getPoolSize(),
      running: runningNodes.length > 0,
      connected: connectedNodes.length > 0,
      connectedCount: connectedNodes.length,
      runningCount: runningNodes.length,
      stage: connectedNodes.length > 0 ? 'up' : (runningNodes.length > 0 ? 'testing' : 'idle'),
      detail: connectedNodes.length > 0
        ? `${connectedNodes.length} از ${nodes.length} مسیر پرسرعت فعال`
        : (runningNodes.length > 0 ? 'در حال برقراری مسیرهای موازی...' : 'متوقف'),
      exitLabel: bestNode?.exitLabel || '',
      avgLatency,
      socksPort: this.getBaseSocksPort(),
      nodes,
    };
  }

  async start() {
    if (!this.isInstalled()) {
      const err = 'فایل هسته خروج در پوشه bin پیدا نشد.';
      this._log(err);
      this._emitStatus();
      return { ok: false, error: err };
    }

    const endpoints = this.getPoolEndpoints();
    const proxyAll = this.db.getSetting('lantern_proxy_all', '1') !== '0';

    // Stop excess nodes if pool size shrank
    while (this.nodes.length > endpoints.length) {
      const removed = this.nodes.pop();
      removed.stop();
    }

    // Create missing nodes
    for (let i = 0; i < endpoints.length; i++) {
      const ep = endpoints[i];
      if (!this.nodes[i]) {
        this.nodes[i] = new ExitNodeWorker(ep.index, {
          binPath: this.binPath(),
          socksPort: ep.socksPort,
          httpPort: ep.httpPort,
          proxyAll,
          onLog: (m) => this._log(m),
          onUpdate: () => this._emitStatus(),
        });
      }
    }

    this.running = true;
    this._log(`Launching ${endpoints.length} parallel exit nodes (Load Balanced)...`);
    // Stagger starts slightly (300ms) so CPU spikes stay smooth on Windows VPS
    for (let i = 0; i < this.nodes.length; i++) {
      this.nodes[i].start();
      if (i < this.nodes.length - 1) {
        await new Promise((r) => setTimeout(r, 300));
      }
    }

    this._emitStatus();
    return { ok: true, status: this.getStatus() };
  }

  stop() {
    this.running = false;
    for (const n of this.nodes) n.stop();
    this._log('All exit pool nodes stopped.');
    this._emitStatus();
    return { ok: true };
  }

  async resizeAndRestart() {
    const wasRunning = this.running || this.nodes.some((n) => n.state.running);
    this.stop();
    this.nodes = [];
    if (wasRunning) {
      await new Promise((r) => setTimeout(r, 400));
      return this.start();
    }
    this._emitStatus();
    return { ok: true };
  }

  async rotateIdentity(nodeIndex = null) {
    if (nodeIndex !== null && nodeIndex !== undefined) {
      const target = this.nodes.find((n) => n.index === Number(nodeIndex));
      if (!target) return { ok: false, error: 'نود مورد نظر پیدا نشد.' };
      await target.rotate();
      return { ok: true, status: this.getStatus() };
    }
    this._log('Rotating all exit pool routes...');
    await Promise.all(this.nodes.map((n) => n.rotate()));
    return { ok: true, status: this.getStatus() };
  }
}

module.exports = { LanternEngine, socksTlsProbe };
