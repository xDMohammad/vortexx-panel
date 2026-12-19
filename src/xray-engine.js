'use strict';

/**
 * High-Speed Xray-core Engine Manager, Load-Balanced Config Builder & Real IP Limiter.
 *
 * Key capabilities:
 *   1. Multi-node Exit Pool routing with Observatory + `leastLoad` Load Balancer.
 *   2. Direct Iranian traffic bypass (`.ir` + `geoip:ir`).
 *   3. Real Per-Client Concurrent IP/User Limiting (`limit_ip`):
 *      - Tracks live client IPs from Xray's access stream AND `statsonlineiplist -all`.
 *      - Keeps the earliest `limit_ip` IP(s) connected (User #1 stays completely uninterrupted).
 *      - Immediately blocks excess IP(s) (User #2+) in-memory via Xray's native
 *        `xray api sib -outbound=block -ruletag=ipLimitBlock -reset ...` (zero restart,
 *        works without Windows Firewall admin hacks, auto-unblocks on cooldown or admin click).
 */

const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const { EventEmitter } = require('node:events');
const { spawn, execFile } = require('node:child_process');
const { ROOT_DIR, DATA_DIR } = require('./db');
const { deriveNodeClient, baseEmailOf } = require('./link-builder');

const CONFIG_FILE = path.join(DATA_DIR, 'xray-config.json');
const MAX_LOGS = 250;
const ACTIVE_IP_WINDOW_MS = 60 * 1000;   // Consider an IP active if seen in last 60s
const BLOCK_COOLDOWN_MS = 120 * 1000;    // Block 2nd/excess IP for 2 minutes (auto-renews if still trying)
const IP_BLOCK_RULE_TAG = 'ipLimitBlock';

const ACCESS_LINE_RE = /from\s+(?:tcp:|udp:)?(?:\[([0-9a-fA-F:]+)\]|(\d{1,3}(?:\.\d{1,3}){3})):\d+\s+accepted\s+.*?email:\s*(\S+)/;

class XrayEngine extends EventEmitter {
  constructor(db) {
    super();
    this.db = db;
    this.proc = null;
    this.wantedRunning = false;
    this.statsTimer = null;
    this.restartTimer = null;
    this.logs = [];
    this.throughputHistory = [];

    // Live per-user IP tracking & enforcement state
    this.activeIpsByEmail = new Map(); // email -> Map<ip, { firstSeen, lastSeen }>
    this.blockedIps = new Map();       // ip -> { email, clientName, blockedAt, expiresAt }
    this._appliedBlockedKey = '';

    this.state = {
      running: false,
      since: null,
      error: null,
      activeInbounds: 0,
      activeClients: 0,
      outboundMode: 'pool',
      poolSize: 4,
      liveUpBps: 0,
      liveDownBps: 0,
    };
  }

  binPath() {
    return path.join(ROOT_DIR, 'bin', 'xray.exe');
  }

  isInstalled() {
    return fs.existsSync(this.binPath());
  }

  _log(msg) {
    const line = `[${new Date().toLocaleTimeString('en-GB')}] [Core] ${msg}`;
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
    const online = this.getOnlineSnapshot();
    return {
      installed: this.isInstalled(),
      binPath: this.binPath(),
      configPath: CONFIG_FILE,
      running: this.state.running,
      since: this.state.since,
      error: this.state.error,
      activeInbounds: this.state.activeInbounds,
      activeClients: this.state.activeClients,
      outboundMode: this.db.getSetting('outbound_mode', 'pool'),
      poolSize: Math.min(8, Math.max(1, Number(this.db.getSetting('pool_size', '4')) || 4)),
      irBypass: this.db.getSetting('ir_bypass', '1') === '1',
      apiPort: Number(this.db.getSetting('xray_api_port', '10085')) || 10085,
      liveUpBps: this.state.liveUpBps,
      liveDownBps: this.state.liveDownBps,
      throughputHistory: this.throughputHistory.slice(),
      onlineUsersCount: online.totalOnlineUsers,
      onlineIpsCount: online.totalOnlineIps,
      blockedIpsCount: online.blockedList.length,
    };
  }

  // ── Real Concurrent IP Limiter ───────────────────────────────────────────

  /** Record an IP observation for a user email (normalizes `@node-N` so all locations share 1 limit_ip!). */
  recordUserIp(email, ip, now = Date.now()) {
    const cleanEmail = baseEmailOf(String(email || '').trim());
    const cleanIp = String(ip || '').trim().replace(/^::ffff:/, '');
    if (!cleanEmail || !cleanIp || !net.isIP(cleanIp)) return { allowed: true };
    if (cleanIp === '127.0.0.1' || cleanIp === '::1') {
      // Still track loopback for local testing unless ignored
    }

    // If IP is already in active blocklist, extend cooldown slightly and reject
    const existingBlock = this.blockedIps.get(cleanIp);
    if (existingBlock && existingBlock.expiresAt > now) {
      return { allowed: false, blocked: true, reason: 'ip_limit_exceeded' };
    }

    let ipMap = this.activeIpsByEmail.get(cleanEmail);
    if (!ipMap) {
      ipMap = new Map();
      this.activeIpsByEmail.set(cleanEmail, ipMap);
    }

    // Prune stale IPs for this user
    for (const [k, v] of ipMap) {
      if (now - v.lastSeen > ACTIVE_IP_WINDOW_MS) ipMap.delete(k);
    }

    const rec = ipMap.get(cleanIp);
    if (rec) {
      rec.lastSeen = now;
    } else {
      ipMap.set(cleanIp, { firstSeen: now, lastSeen: now });
    }

    return this.evaluateIpLimitForEmail(cleanEmail, now);
  }

  evaluateIpLimitForEmail(email, now = Date.now()) {
    const ipMap = this.activeIpsByEmail.get(email);
    if (!ipMap || ipMap.size === 0) return { allowed: true, blockedIps: [] };

    // Look up client's configured limit_ip
    const client = this.db.listClients().find((c) => c.email === email);
    if (!client || !client.limit_ip || client.limit_ip <= 0) {
      return { allowed: true, blockedIps: [] };
    }

    if (ipMap.size <= client.limit_ip) {
      return { allowed: true, blockedIps: [] };
    }

    // Sort active IPs by firstSeen ascending: oldest `limit_ip` user(s) stay connected!
    const sorted = [...ipMap.entries()].sort((a, b) => a[1].firstSeen - b[1].firstSeen);
    const excess = sorted.slice(client.limit_ip);
    const newlyBlocked = [];

    for (const [excessIp] of excess) {
      ipMap.delete(excessIp);
      this.blockedIps.set(excessIp, {
        ip: excessIp,
        email,
        clientName: client.name,
        blockedAt: now,
        expiresAt: now + BLOCK_COOLDOWN_MS,
      });
      newlyBlocked.push(excessIp);
    }

    if (newlyBlocked.length) {
      this._log(`IP limit (${client.limit_ip}) exceeded for "${client.name}" — blocked excess IP(s): ${newlyBlocked.join(', ')}`);
      this._syncXrayIpBlockRule().catch(() => {});
    }

    return { allowed: false, blockedIps: newlyBlocked };
  }

  pruneIpState(now = Date.now()) {
    for (const [email, ipMap] of this.activeIpsByEmail) {
      for (const [ip, rec] of ipMap) {
        if (now - rec.lastSeen > ACTIVE_IP_WINDOW_MS) ipMap.delete(ip);
      }
      if (ipMap.size === 0) this.activeIpsByEmail.delete(email);
    }

    let expiredAny = false;
    for (const [ip, rec] of this.blockedIps) {
      if (rec.expiresAt <= now) {
        this.blockedIps.delete(ip);
        expiredAny = true;
      }
    }
    if (expiredAny) {
      this._syncXrayIpBlockRule().catch(() => {});
    }
  }

  async unblockIp(ip) {
    const clean = String(ip || '').trim();
    if (!clean) {
      this.blockedIps.clear();
    } else {
      this.blockedIps.delete(clean);
    }
    await this._syncXrayIpBlockRule(true);
    this._emitStatus();
    return { ok: true };
  }

  getOnlineSnapshot(now = Date.now()) {
    this.pruneIpState(now);
    const byEmail = {};
    let totalOnlineIps = 0;

    for (const [email, ipMap] of this.activeIpsByEmail) {
      const ips = [...ipMap.keys()];
      if (ips.length) {
        byEmail[email] = { onlineIps: ips, onlineCount: ips.length };
        totalOnlineIps += ips.length;
      }
    }

    const blockedList = [...this.blockedIps.values()].map((b) => ({
      ip: b.ip,
      email: b.email,
      clientName: b.clientName,
      blockedAt: b.blockedAt,
      expiresAt: b.expiresAt,
      remainingSec: Math.max(0, Math.ceil((b.expiresAt - now) / 1000)),
    }));

    return {
      totalOnlineUsers: Object.keys(byEmail).length,
      totalOnlineIps,
      byEmail,
      blockedList,
    };
  }

  _syncXrayIpBlockRule(force = false) {
    return new Promise((resolve) => {
      if (!this.proc || !this.isInstalled()) return resolve(false);
      const ips = [...this.blockedIps.keys()].sort();
      const key = ips.join(',');
      if (!force && key === this._appliedBlockedKey) return resolve(true);
      this._appliedBlockedKey = key;

      const apiPort = Number(this.db.getSetting('xray_api_port', '10085')) || 10085;
      const args = ips.length
        ? ['api', 'sib', `--server=127.0.0.1:${apiPort}`, '-outbound=block', `-ruletag=${IP_BLOCK_RULE_TAG}`, '-reset', ...ips]
        : ['api', 'rmrules', `--server=127.0.0.1:${apiPort}`, IP_BLOCK_RULE_TAG];

      execFile(this.binPath(), args, { windowsHide: true, timeout: 3000 }, () => resolve(true));
    });
  }

  // ── Xray Config Builder ──────────────────────────────────────────────────

  buildConfig() {
    const now = Date.now();
    const apiPort = Number(this.db.getSetting('xray_api_port', '10085')) || 10085;
    const outboundMode = this.db.getSetting('outbound_mode', 'pool');
    const baseSocksPort = Number(this.db.getSetting('lantern_socks_port', '20840')) || 20840;
    const poolSize = Math.min(8, Math.max(1, Number(this.db.getSetting('pool_size', '4')) || 4));
    const irBypass = this.db.getSetting('ir_bypass', '1') === '1';
    const crimsonEnabled = this.db.getSetting('crimson_enabled', '0') === '1';
    const crimsonHost = this.db.getSetting('crimson_host', '127.0.0.1').trim() || '127.0.0.1';
    const crimsonPort = Math.min(65535, Math.max(1, Number(this.db.getSetting('crimson_port', '10919')) || 10919));
    const certPath = this.db.getSetting('ssl_cert_path', '');
    const keyPath = this.db.getSetting('ssl_key_path', '');

    const allInbounds = this.db.listInbounds();
    const xrayInbounds = [
      {
        tag: 'api',
        listen: '127.0.0.1',
        port: apiPort,
        protocol: 'dokodemo-door',
        settings: { address: '127.0.0.1' },
      },
    ];

    let activeInbounds = 0;
    let activeClientsCount = 0;
    const usePool = outboundMode !== 'direct';
    const nodeUserBuckets = new Map(); // nodeIndex -> Set<email@node-i>
    for (let i = 1; i <= poolSize; i++) nodeUserBuckets.set(i, new Set());
    const turboUserBucket = new Set(); // Set<email@node-turbo>

    for (const ib of allInbounds) {
      if (!ib.enabled) continue;

      const activeClients = (ib.clients || []).filter((c) => {
        if (!c.enabled) return false;
        if (c.expiry_time > 0 && c.expiry_time <= now) return false;
        if (c.total_bytes > 0 && (c.up_bytes + c.down_bytes) >= c.total_bytes) return false;
        return true;
      });

      // Expand each active client into dedicated sub-identities (Turbo + per-location exit nodes)
      const expandedClients = [];
      for (const c of activeClients) {
        expandedClients.push(c);
        if (crimsonEnabled) {
          const tSub = deriveNodeClient(c, 'turbo', ib.protocol);
          expandedClients.push(tSub);
          turboUserBucket.add(tSub.email);
        }
        if (usePool) {
          for (let i = 1; i <= poolSize; i++) {
            const sub = deriveNodeClient(c, i, ib.protocol);
            expandedClients.push(sub);
            nodeUserBuckets.get(i).add(sub.email);
          }
        }
      }

      const inboundObj = {
        tag: ib.tag,
        listen: ib.listen || '0.0.0.0',
        port: ib.port,
        protocol: ib.protocol,
        sniffing: {
          enabled: true,
          destOverride: ['http', 'tls', 'quic'],
          routeOnly: false,
        },
        settings: this._buildInboundSettings(ib, expandedClients),
        streamSettings: this._buildStreamSettings(ib, certPath, keyPath),
      };

      xrayInbounds.push(inboundObj);
      activeInbounds++;
      activeClientsCount += activeClients.length;
    }

    const outbounds = [];
    const balancers = [];
    let observatory;

    if (usePool) {
      for (let i = 1; i <= poolSize; i++) {
        outbounds.push({
          tag: `exit-${i}`,
          protocol: 'socks',
          settings: {
            servers: [{ address: '127.0.0.1', port: baseSocksPort + (i - 1) * 2 }],
          },
          streamSettings: {
            sockopt: { tcpNoDelay: true, tcpKeepAliveIdle: 60 },
          },
        });
      }

      if (poolSize > 1) {
        observatory = {
          subjectSelector: crimsonEnabled ? ['exit-', 'turbo-crimson'] : ['exit-'],
          probeURL: 'https://www.gstatic.com/generate_204',
          probeInterval: '15s',
          enableConcurrency: true,
        };
        balancers.push({
          tag: 'exit-balancer',
          selector: ['exit-'],
          strategy: {
            type: 'leastLoad',
            settings: {
              expected: Math.min(3, poolSize),
              maxRTT: '2500ms',
              tolerance: 0.15,
              baselines: ['1s'],
            },
          },
          fallbackTag: 'exit-1',
        });
      }
    }

    // High-Speed CrimsonX Turbo Exit Outbound (with automatic fallback to exit-1 if CrimsonX goes offline)
    if (crimsonEnabled) {
      outbounds.push({
        tag: 'turbo-crimson',
        protocol: 'socks',
        settings: {
          servers: [{ address: crimsonHost, port: crimsonPort }],
        },
        streamSettings: {
          sockopt: { tcpNoDelay: true, tcpKeepAliveIdle: 30 },
        },
      });
      if (usePool) {
        if (!observatory) {
          observatory = {
            subjectSelector: ['turbo-crimson'],
            probeURL: 'https://www.gstatic.com/generate_204',
            probeInterval: '15s',
            enableConcurrency: true,
          };
        }
        balancers.push({
          tag: 'turbo-balancer',
          selector: ['turbo-crimson'],
          strategy: { type: 'leastPing' },
          fallbackTag: 'exit-1',
        });
      }
    }

    outbounds.push({
      tag: 'direct',
      protocol: 'freedom',
      settings: {},
      streamSettings: {
        sockopt: { domainStrategy: 'UseIPv4', tcpNoDelay: true, tcpKeepAliveIdle: 60 },
      },
    });
    outbounds.push({ tag: 'block', protocol: 'blackhole', settings: {} });

    const rules = [
      { type: 'field', inboundTag: ['api'], outboundTag: 'api' },
      {
        type: 'field',
        ip: ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '169.254.0.0/16', '::1/128', 'fc00::/7'],
        outboundTag: 'block',
      },
    ];

    const hasGeoIp = fs.existsSync(path.join(ROOT_DIR, 'bin', 'geoip.dat'));
    if (irBypass) {
      rules.push({ type: 'field', domain: ['regexp:.*\\.ir$'], outboundTag: 'direct' });
      if (hasGeoIp) {
        rules.push({ type: 'field', ip: ['geoip:ir'], outboundTag: 'direct' });
      }
    }

    // Route Turbo sub-identities (`email@node-turbo`) strictly through CrimsonX Turbo (with seamless exit-1 failover!)
    if (crimsonEnabled && turboUserBucket.size > 0) {
      const turboUsers = [...turboUserBucket];
      if (usePool) {
        rules.push({ type: 'field', user: turboUsers, balancerTag: 'turbo-balancer' });
      } else {
        rules.push({ type: 'field', user: turboUsers, outboundTag: 'turbo-crimson' });
      }
    }

    // Pin each per-location sub-identity (`email@node-i`) strictly to its dedicated exit node `exit-i`!
    if (usePool) {
      for (let i = 1; i <= poolSize; i++) {
        const users = [...nodeUserBuckets.get(i)];
        if (users.length > 0) {
          rules.push({ type: 'field', user: users, outboundTag: `exit-${i}` });
        }
      }
    }

    if (!usePool) {
      rules.push({ type: 'field', port: '0-65535', outboundTag: 'direct' });
    } else if (poolSize > 1) {
      rules.push({ type: 'field', port: '0-65535', balancerTag: 'exit-balancer' });
    } else {
      rules.push({ type: 'field', port: '0-65535', outboundTag: 'exit-1' });
    }

    const config = {
      log: { loglevel: 'warning' },
      stats: {},
      api: {
        tag: 'api',
        services: ['StatsService', 'RoutingService'],
      },
      policy: {
        levels: {
          '0': {
            handshake: 4,
            connIdle: 300,
            uplinkOnly: 1,
            downlinkOnly: 1,
            statsUserUplink: true,
            statsUserDownlink: true,
            statsUserOnline: true,
            bufferSize: 1024,
          },
        },
        system: {
          statsInboundUplink: true,
          statsInboundDownlink: true,
        },
      },
      inbounds: xrayInbounds,
      outbounds,
      routing: {
        domainStrategy: 'AsIs',
        ...(balancers.length ? { balancers } : {}),
        rules,
      },
    };

    if (observatory) config.observatory = observatory;

    this.state.activeInbounds = activeInbounds;
    this.state.activeClients = activeClientsCount;
    this.state.outboundMode = outboundMode;
    this.state.poolSize = poolSize;
    return config;
  }

  _buildInboundSettings(ib, clients) {
    if (ib.protocol === 'vless') {
      return {
        decryption: 'none',
        clients: clients.map((c) => {
          const entry = { id: c.uuid, email: c.email, level: 0 };
          if (c.flow && ib.network === 'tcp' && (ib.security === 'reality' || ib.security === 'tls')) {
            entry.flow = c.flow;
          }
          return entry;
        }),
      };
    }
    if (ib.protocol === 'trojan') {
      return {
        clients: clients.map((c) => ({
          password: c.password || c.uuid,
          email: c.email,
          level: 0,
        })),
      };
    }
    if (ib.protocol === 'vmess') {
      return {
        clients: clients.map((c) => ({
          id: c.uuid,
          alterId: 0,
          email: c.email,
          level: 0,
        })),
      };
    }
    if (ib.protocol === 'shadowsocks') {
      return {
        network: 'tcp,udp',
        method: ib.settings?.method || '2022-blake3-aes-128-gcm',
        password: ib.settings?.password || 'default-ss-password',
        clients: clients.map((c) => ({
          password: c.password || c.uuid,
          email: c.email,
          level: 0,
        })),
      };
    }
    return {};
  }

  _buildStreamSettings(ib, certPath, keyPath) {
    const st = ib.stream || {};
    const out = {
      network: ib.network === 'xhttp' ? 'xhttp' : ib.network,
      security: ib.security || 'none',
      sockopt: { tcpNoDelay: true, tcpKeepAliveIdle: 60 },
    };

    if (ib.network === 'ws') {
      out.wsSettings = { path: st.wsPath || '/ws' };
      if (st.wsHost) out.wsSettings.host = st.wsHost;
    } else if (ib.network === 'grpc') {
      out.grpcSettings = { serviceName: st.grpcServiceName || 'grpc' };
    } else if (ib.network === 'xhttp') {
      out.xhttpSettings = { path: st.xhttpPath || '/xhttp', mode: st.xhttpMode || 'auto' };
    }

    if (ib.security === 'tls') {
      if (certPath && keyPath && fs.existsSync(certPath) && fs.existsSync(keyPath)) {
        let alpn;
        if (ib.network === 'ws') alpn = ['http/1.1'];
        else if (ib.network === 'grpc') alpn = ['h2'];
        else if (ib.network === 'xhttp') alpn = Array.isArray(st.alpn) && st.alpn.length ? st.alpn : ['h2', 'http/1.1'];
        else alpn = ['http/1.1'];

        const tlsSettings = {
          alpn,
          certificates: [{ certificateFile: certPath, keyFile: keyPath }],
        };
        const sniCandidate = st.sni || this.db.getSetting('panel_host', '');
        if (sniCandidate && !net.isIP(sniCandidate)) {
          tlsSettings.serverName = sniCandidate;
        }
        out.tlsSettings = tlsSettings;
      } else {
        out.security = 'none';
      }
    } else if (ib.security === 'reality') {
      out.realitySettings = {
        show: false,
        dest: st.realityDest || 'www.microsoft.com:443',
        xver: 0,
        serverNames: Array.isArray(st.realityServerNames) && st.realityServerNames.length
          ? st.realityServerNames
          : ['www.microsoft.com'],
        privateKey: st.realityPrivateKey || '',
        shortIds: [st.realityShortId || ''],
      };
    }

    return out;
  }

  writeConfigFile() {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    const cfg = this.buildConfig();
    fs.writeFileSync(CONFIG_FILE, JSON.stringify(cfg, null, 2), 'utf8');
    return cfg;
  }

  async start() {
    this.writeConfigFile();

    if (!this.isInstalled()) {
      const err = `فایل ${this.binPath()} پیدا نشد.`;
      this.state.running = false;
      this.state.error = err;
      this._log(err);
      this._emitStatus();
      return { ok: false, error: err };
    }

    if (this.proc) {
      return this.reload();
    }

    this.wantedRunning = true;
    clearTimeout(this.restartTimer);
    this._appliedBlockedKey = '';

    this._log(`Starting Xray Core (${this.state.activeInbounds} inbounds, ${this.state.activeClients} users, pool=${this.state.poolSize})`);

    const child = spawn(this.binPath(), ['run', '-c', CONFIG_FILE], {
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: { ...process.env, XRAY_LOCATION_ASSET: path.join(ROOT_DIR, 'bin') },
    });
    this.proc = child;
    this.state.running = true;
    this.state.since = Date.now();
    this.state.error = null;
    this._emitStatus();

    child.on('error', (err) => {
      this._log(`Xray spawn error: ${err.message}`);
      if (this.proc === child) this.proc = null;
      this.state.running = false;
      this.state.error = err.message;
      this._emitStatus();
    });

    const onOut = (chunk) => {
      for (const line of chunk.toString('utf8').split(/\r?\n/)) {
        const t = line.trim();
        if (!t) continue;
        const m = ACCESS_LINE_RE.exec(t);
        if (m) {
          const ip = m[1] || m[2];
          const email = m[3];
          this.recordUserIp(email, ip);
          continue;
        }
        this._log(t);
      }
    };
    child.stdout.on('data', onOut);
    child.stderr.on('data', onOut);

    child.on('exit', (code) => {
      if (this.proc === child) this.proc = null;
      this._stopStatsLoop();
      this.state.running = false;
      this._log(`Xray process exited (code=${code})`);
      this._emitStatus();

      if (this.wantedRunning) {
        this.restartTimer = setTimeout(() => {
          if (this.wantedRunning && !this.proc) {
            this._log('Auto-restarting Xray Core...');
            this.start().catch(() => {});
          }
        }, 4000);
        if (this.restartTimer.unref) this.restartTimer.unref();
      }
    });

    this._startStatsLoop();
    // Re-apply any still-active IP blocks after restart
    setTimeout(() => this._syncXrayIpBlockRule(true).catch(() => {}), 800);
    return { ok: true, status: this.getStatus() };
  }

  stop() {
    this.wantedRunning = false;
    clearTimeout(this.restartTimer);
    this._stopStatsLoop();
    const p = this.proc;
    this.proc = null;
    if (p) {
      try { p.kill(); } catch { /* ignore */ }
      if (process.platform === 'win32' && p.pid) {
        try { execFile('taskkill', ['/F', '/PID', String(p.pid)], { windowsHide: true }, () => {}); } catch { /* ignore */ }
      }
    }
    this.state.running = false;
    this.state.liveUpBps = 0;
    this.state.liveDownBps = 0;
    this._log('Xray Core stopped.');
    this._emitStatus();
    return { ok: true };
  }

  async reload() {
    const wasWanted = this.wantedRunning || !!this.proc;
    this.writeConfigFile();
    if (!this.isInstalled()) {
      return { ok: false, error: 'فایل xray.exe موجود نیست (کانفیگ ذخیره شد).' };
    }
    if (!wasWanted) {
      return { ok: true, reloaded: false };
    }
    this.stop();
    await new Promise((r) => setTimeout(r, 350));
    return this.start();
  }

  _startStatsLoop() {
    this._stopStatsLoop();
    this.statsTimer = setInterval(() => {
      this._pollStats().catch(() => {});
      this._pollOnlineIps().catch(() => {});
    }, 4000);
    if (this.statsTimer.unref) this.statsTimer.unref();
  }

  _stopStatsLoop() {
    if (this.statsTimer) {
      clearInterval(this.statsTimer);
      this.statsTimer = null;
    }
  }

  /** Native Xray 26 online IP list polling (`statsonlineiplist -all`) for real-time IP limit enforcement. */
  _pollOnlineIps() {
    return new Promise((resolve) => {
      if (!this.proc || !this.isInstalled()) return resolve();
      const apiPort = Number(this.db.getSetting('xray_api_port', '10085')) || 10085;
      execFile(
        this.binPath(),
        ['api', 'statsonlineiplist', `--server=127.0.0.1:${apiPort}`, '-all'],
        { windowsHide: true, timeout: 3000 },
        (err, stdout) => {
          this.pruneIpState();
          if (err || !stdout) return resolve();
          try {
            const parsed = JSON.parse(stdout);
            const users = parsed.users || parsed.onlineUsers || parsed;
            const now = Date.now();
            if (Array.isArray(users)) {
              for (const u of users) {
                const email = u.email || u.name || '';
                const ipsObj = u.ips || u.ip || {};
                if (!email) continue;
                const ipKeys = Array.isArray(ipsObj) ? ipsObj : Object.keys(ipsObj);
                for (const ip of ipKeys) this.recordUserIp(email, ip, now);
              }
            } else if (users && typeof users === 'object') {
              for (const [email, ipsObj] of Object.entries(users)) {
                if (!ipsObj || typeof ipsObj !== 'object') continue;
                const ipKeys = Array.isArray(ipsObj) ? ipsObj : Object.keys(ipsObj);
                for (const ip of ipKeys) this.recordUserIp(email, ip, now);
              }
            }
          } catch { /* ignore non-JSON output */ }
          resolve();
        }
      );
    });
  }

  _pollStats() {
    return new Promise((resolve) => {
      if (!this.proc || !this.isInstalled()) return resolve();
      const apiPort = Number(this.db.getSetting('xray_api_port', '10085')) || 10085;
      execFile(
        this.binPath(),
        ['api', 'statsquery', `--server=127.0.0.1:${apiPort}`, '--reset=true'],
        { windowsHide: true, timeout: 3500 },
        (err, stdout) => {
          if (err || !stdout) return resolve();
          try {
            const parsed = JSON.parse(stdout);
            const statList = parsed.stat || [];
            const userMap = new Map();
            const ibMap = new Map();
            let tickUp = 0;
            let tickDown = 0;

            for (const item of statList) {
              const name = String(item.name || '');
              const val = Number(item.value || 0);
              if (!val) continue;
              const um = /^user>>>(.+?)>>>traffic>>>(uplink|downlink)$/.exec(name);
              if (um) {
                const base = baseEmailOf(um[1]);
                const entry = userMap.get(base) || { up: 0, down: 0 };
                if (um[2] === 'uplink') { entry.up += val; tickUp += val; }
                else { entry.down += val; tickDown += val; }
                userMap.set(base, entry);
                continue;
              }
              const im = /^inbound>>>(.+?)>>>traffic>>>(uplink|downlink)$/.exec(name);
              if (im) {
                const entry = ibMap.get(im[1]) || { up: 0, down: 0 };
                if (im[2] === 'uplink') entry.up += val;
                else entry.down += val;
                ibMap.set(im[1], entry);
              }
            }

            this.state.liveUpBps = Math.round(tickUp / 4);
            this.state.liveDownBps = Math.round(tickDown / 4);
            this.throughputHistory.push(this.state.liveUpBps + this.state.liveDownBps);
            if (this.throughputHistory.length > 24) this.throughputHistory.shift();
            this._emitStatus();

            for (const [email, d] of userMap) this.db.addClientTraffic(email, d.up, d.down);
            for (const [tag, d] of ibMap) this.db.addInboundTraffic(tag, d.up, d.down);

            const disabledCount = this.db.enforceQuotasAndExpiry();
            if (disabledCount > 0) {
              this._log(`${disabledCount} expired/depleted client(s) auto-disabled — reloading Xray.`);
              this.reload().catch(() => {});
            }
          } catch { /* ignore */ }
          resolve();
        }
      );
    });
  }
}

module.exports = { XrayEngine, CONFIG_FILE };
