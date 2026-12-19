'use strict';

/**
 * CrimsonX Turbo Ultra-Speed Exit Bridge (`127.0.0.1:10919` mixed SOCKS5/HTTP).
 *
 * Connects VortexX Pro Panel (Xray-core) to a running CrimsonX high-speed proxy
 * alongside the standard exit pool, providing:
 *   - Dedicated `@node-turbo` high-speed subscription config placed #1 in every customer's sub
 *   - Real-time SOCKS5 health, Geo-IP (country flag + city), and latency monitoring
 *   - Live 2 MB Cloudflare speed benchmark (`mbps` + `latencyMs`) from the admin panel
 *   - Auto-detection & optional launch of `CrimsonX.exe` on Windows VPS
 */

const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const tls = require('node:tls');
const { EventEmitter } = require('node:events');
const { spawn } = require('node:child_process');
const { ROOT_DIR } = require('./db');

const PROBE_INTERVAL_MS = 10000;
const MAX_LOGS = 80;

function firstExistingFile(list) {
  for (const p of list) {
    if (!p) continue;
    try {
      if (fs.existsSync(p) && fs.statSync(p).isFile()) return p;
    } catch { /* ignore */ }
  }
  return '';
}

function detectCrimsonExe(customPath = '') {
  const userProfile = process.env.USERPROFILE || '';
  const localApp = process.env.LOCALAPPDATA || '';
  const pf = process.env.ProgramFiles || 'C:\\Program Files';
  return firstExistingFile([
    customPath,
    path.join(ROOT_DIR, 'bin', 'crimsonx', 'CrimsonX.exe'),
    path.join(ROOT_DIR, 'bin', 'CrimsonX.exe'),
    userProfile ? path.join(userProfile, 'Desktop', 'CrimsonX', 'CrimsonX.exe') : '',
    localApp ? path.join(localApp, 'CrimsonX', 'CrimsonX.exe') : '',
    path.join(pf, 'CrimsonX', 'CrimsonX.exe'),
    'C:\\CrimsonX\\CrimsonX.exe',
    'D:\\CrimsonX\\CrimsonX.exe',
  ]);
}

function isTcpPortOpen(host, port, timeoutMs = 600) {
  return new Promise((resolve) => {
    const s = net.createConnection({ host, port });
    let done = false;
    const finish = (ok) => {
      if (done) return;
      done = true;
      try { s.destroy(); } catch {}
      resolve(ok);
    };
    s.setTimeout(timeoutMs, () => finish(false));
    s.once('connect', () => finish(true));
    s.once('error', () => finish(false));
  });
}

/**
 * Pure Node.js SOCKS5 + TLS HTTPS fetcher (supports small JSON lookups and 2MB speed tests).
 */
function socks5HttpsFetch({ proxyHost, proxyPort, targetHost, targetPath, maxBytes = 64 * 1024, timeoutMs = 9000 }) {
  return new Promise((resolve) => {
    const t0 = Date.now();
    let ttfbMs = 0;
    let bodyBytes = 0;
    let bodyText = '';
    let finished = false;
    const sock = net.createConnection({ host: proxyHost, port: proxyPort });

    const finish = (result) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      try { sock.destroy(); } catch {}
      resolve(result);
    };

    const timer = setTimeout(() => {
      finish({ ok: false, error: 'پاسخی از پروکسی CrimsonX دریافت نشد (Timeout)', latencyMs: Date.now() - t0 });
    }, timeoutMs);

    sock.on('error', (err) => finish({ ok: false, error: err.message, latencyMs: 0 }));
    sock.on('connect', () => sock.write(Buffer.from([0x05, 0x01, 0x00])));

    let step = 0;
    let buf = Buffer.alloc(0);
    sock.on('data', (chunk) => {
      if (step === 2) return;
      buf = Buffer.concat([buf, chunk]);
      if (step === 0 && buf.length >= 2) {
        if (buf[0] !== 0x05 || buf[1] !== 0x00) {
          return finish({ ok: false, error: 'پاسخ SOCKS5 نامعتبر از CrimsonX', latencyMs: 0 });
        }
        step = 1;
        buf = buf.subarray(2);
        const hb = Buffer.from(targetHost, 'ascii');
        sock.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00, 0x03, hb.length]), hb, Buffer.from([0x01, 0xbb])]));
      } else if (step === 1 && buf.length >= 4) {
        const rep = buf[1];
        const atyp = buf[3];
        let need = 4;
        if (atyp === 1) need = 10;
        else if (atyp === 3) need = 5 + (buf[4] || 0) + 2;
        else if (atyp === 4) need = 22;
        if (buf.length < need) return;
        if (rep !== 0) {
          return finish({ ok: false, error: `خطای اتصال SOCKS5 (کد ${rep})`, latencyMs: 0 });
        }

        step = 2;
        sock.removeAllListeners('data');
        const ts = tls.connect({ socket: sock, servername: targetHost, rejectUnauthorized: false }, () => {
          ts.write(`GET ${targetPath} HTTP/1.1\r\nHost: ${targetHost}\r\nUser-Agent: VortexX-Turbo/1.0\r\nConnection: close\r\n\r\n`);
        });

        let headerRaw = '';
        let headersDone = false;
        let statusLine = '';
        ts.on('data', (d) => {
          if (!ttfbMs) ttfbMs = Date.now() - t0;
          if (!headersDone) {
            headerRaw += d.toString('latin1');
            const idx = headerRaw.indexOf('\r\n\r\n');
            if (idx !== -1) {
              headersDone = true;
              statusLine = headerRaw.slice(0, headerRaw.indexOf('\r\n')).trim();
              const rest = Buffer.from(headerRaw.slice(idx + 4), 'latin1');
              bodyBytes += rest.length;
              if (maxBytes <= 64 * 1024) bodyText += rest.toString('utf8');
            }
          } else {
            bodyBytes += d.length;
            if (maxBytes <= 64 * 1024 && bodyText.length < maxBytes) bodyText += d.toString('utf8');
          }
          if (bodyBytes >= maxBytes) {
            try { ts.destroy(); } catch {}
          }
        });
        ts.on('error', (err) => finish({ ok: false, error: `خطای TLS: ${err.message}`, latencyMs: ttfbMs }));
        ts.on('close', () => {
          const totalMs = Math.max(1, Date.now() - t0);
          const mbps = Number(((bodyBytes * 8) / (totalMs / 1000) / 1e6).toFixed(2));
          finish({
            ok: statusLine.startsWith('HTTP/') && / 200\b/.test(statusLine),
            statusLine,
            latencyMs: ttfbMs || totalMs,
            totalMs,
            bytes: bodyBytes,
            mbps,
            body: bodyText,
          });
        });
      }
    });
  });
}

class CrimsonEngine extends EventEmitter {
  constructor(db) {
    super();
    this.db = db;
    this.timer = null;
    this.logs = [];
    this.state = {
      connected: false,
      portOpen: false,
      exitIp: '',
      exitCode: '',
      exitLabel: '',
      latencyMs: 0,
      speedMbps: 0,
      lastChecked: 0,
      error: '',
    };
  }

  _log(msg) {
    const line = `[${new Date().toLocaleTimeString('en-GB')}] [CrimsonX] ${msg}`;
    this.logs.push(line);
    if (this.logs.length > MAX_LOGS) this.logs = this.logs.slice(-MAX_LOGS);
    this.emit('log', line);
  }

  _emit() {
    this.emit('status', this.getStatus());
  }

  getConfig() {
    const enabled = this.db.getSetting('crimson_enabled', '0') === '1';
    const host = this.db.getSetting('crimson_host', '127.0.0.1').trim() || '127.0.0.1';
    const port = Math.min(65535, Math.max(1, Number(this.db.getSetting('crimson_port', '10919')) || 10919));
    const label = this.db.getSetting('crimson_label', 'CrimsonX توربو').trim() || 'CrimsonX توربو';
    const exePath = this.db.getSetting('crimson_exe_path', '').trim();
    const autoStart = this.db.getSetting('crimson_auto_start', '0') === '1';
    const detectedExe = detectCrimsonExe(exePath);
    return { enabled, host, port, label, exePath, autoStart, detectedExe };
  }

  getStatus() {
    const cfg = this.getConfig();
    return {
      ...cfg,
      connected: this.state.connected,
      portOpen: this.state.portOpen,
      exitIp: this.state.exitIp,
      exitCode: this.state.exitCode,
      exitLabel: this.state.exitLabel,
      latencyMs: this.state.latencyMs,
      speedMbps: this.state.speedMbps,
      lastChecked: this.state.lastChecked,
      error: this.state.error,
    };
  }

  async probe() {
    const cfg = this.getConfig();
    const open = await isTcpPortOpen(cfg.host, cfg.port, 700);
    this.state.portOpen = open;
    this.state.lastChecked = Date.now();

    if (!open) {
      this.state.connected = false;
      this.state.error = `پورت ${cfg.host}:${cfg.port} باز نیست (برنامه CrimsonX را اجرا و متصل کنید).`;
      this._emit();
      return this.getStatus();
    }

    // Fetch foreign IP & country via ipwho.is (fallback to api.ipify.org)
    let res = await socks5HttpsFetch({
      proxyHost: cfg.host,
      proxyPort: cfg.port,
      targetHost: 'ipwho.is',
      targetPath: '/',
      maxBytes: 16 * 1024,
      timeoutMs: 6500,
    });

    let ip = '';
    let code = '';
    let label = '';
    if (res.ok && res.body) {
      try {
        const j = JSON.parse(res.body.trim());
        if (j && j.ip) {
          ip = String(j.ip);
          code = String(j.country_code || '').toUpperCase();
          label = [j.country, j.city].filter(Boolean).join(' · ');
        }
      } catch { /* fallback below */ }
    }

    if (!ip) {
      res = await socks5HttpsFetch({
        proxyHost: cfg.host,
        proxyPort: cfg.port,
        targetHost: 'api.ipify.org',
        targetPath: '/?format=json',
        maxBytes: 4096,
        timeoutMs: 6500,
      });
      if (res.ok && res.body) {
        try { ip = String(JSON.parse(res.body.trim()).ip || ''); } catch { /* ignore */ }
      }
    }

    if (res.ok && ip) {
      const wasDown = !this.state.connected;
      this.state.connected = true;
      this.state.exitIp = ip;
      if (code) this.state.exitCode = code;
      if (label) this.state.exitLabel = label;
      this.state.latencyMs = res.latencyMs || 0;
      this.state.error = '';
      if (wasDown) {
        this._log(`Connected via ${cfg.host}:${cfg.port} -> ${ip} (${label || code || 'Turbo'}, ${this.state.latencyMs}ms)`);
      }
    } else {
      this.state.connected = false;
      this.state.error = res.error || 'پروکسی CrimsonX پاسخ معتبر نداد.';
    }

    this._emit();
    return this.getStatus();
  }

  async runSpeedTest() {
    const st = await this.probe();
    if (!st.connected) {
      return { ok: false, error: st.error || 'CrimsonX متصل نیست.', status: st };
    }
    const cfg = this.getConfig();
    const bench = await socks5HttpsFetch({
      proxyHost: cfg.host,
      proxyPort: cfg.port,
      targetHost: 'speed.cloudflare.com',
      targetPath: '/__down?bytes=2000000',
      maxBytes: 2 * 1024 * 1024,
      timeoutMs: 14000,
    });
    if (!bench.ok || bench.bytes < 64 * 1024) {
      return { ok: false, error: bench.error || 'تست سرعت ناموفق بود.', status: this.getStatus() };
    }
    this.state.speedMbps = bench.mbps;
    this.state.latencyMs = bench.latencyMs || this.state.latencyMs;
    this._log(`Live speed test: ${bench.mbps} Mbps (${bench.bytes} bytes in ${bench.totalMs}ms, TTFB ${bench.latencyMs}ms)`);
    this._emit();
    return {
      ok: true,
      mbps: bench.mbps,
      latencyMs: bench.latencyMs,
      totalMs: bench.totalMs,
      bytes: bench.bytes,
      status: this.getStatus(),
    };
  }

  launchExe() {
    const cfg = this.getConfig();
    if (!cfg.detectedExe) {
      return { ok: false, error: 'فایل CrimsonX.exe روی سیستم پیدا نشد. مسیر فایل را وارد کنید یا پوشه CrimsonX را در bin/crimsonx قرار دهید.' };
    }
    try {
      const child = spawn(cfg.detectedExe, [], {
        cwd: path.dirname(cfg.detectedExe),
        detached: true,
        stdio: 'ignore',
      });
      child.on('error', () => {});
      child.unref();
      this._log(`Launched ${cfg.detectedExe}`);
      setTimeout(() => this.probe().catch(() => {}), 3500);
      return { ok: true, exe: cfg.detectedExe };
    } catch (err) {
      return { ok: false, error: err.message };
    }
  }

  async start() {
    this.stop();
    const cfg = this.getConfig();
    if (cfg.autoStart && cfg.detectedExe) {
      const open = await isTcpPortOpen(cfg.host, cfg.port, 400);
      if (!open) this.launchExe();
    }
    // Initial non-blocking probe
    this.probe().catch(() => {});
    this.timer = setInterval(() => {
      if (this.db.getSetting('crimson_enabled', '0') === '1') {
        this.probe().catch(() => {});
      }
    }, PROBE_INTERVAL_MS);
    if (this.timer.unref) this.timer.unref();
    return this.getStatus();
  }

  stop() {
    if (this.timer) {
      clearInterval(this.timer);
      this.timer = null;
    }
  }
}

module.exports = { CrimsonEngine, detectCrimsonExe, isTcpPortOpen, socks5HttpsFetch };
