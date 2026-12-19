'use strict';

/**
 * Generates standard share URIs (vless://, trojan://, vmess://, ss://),
 * deterministic per-location sub-identities (so 1 customer gets dedicated
 * per-location configs inside their Subscription without extra firewall ports),
 * and Base64 Subscription payloads compatible with v2rayNG, Hiddify, v2rayN, Streisand.
 */

const net = require('node:net');
const crypto = require('node:crypto');

const COUNTRY_FLAGS = {
  DE: '🇩🇪', NL: '🇳🇱', US: '🇺🇸', FR: '🇫🇷', GB: '🇬🇧', UK: '🇬🇧',
  CA: '🇨🇦', SE: '🇸🇪', FI: '🇫🇮', SG: '🇸🇬', JP: '🇯🇵', IE: '🇮🇪',
  PL: '🇵🇱', CH: '🇨🇭', AT: '🇦🇹', ES: '🇪🇸', IT: '🇮🇹', BE: '🇧🇪',
  NO: '🇳🇴', DK: '🇩🇰', IN: '🇮🇳', AU: '🇦🇺', BR: '🇧🇷', RO: '🇷🇴',
  TR: '🇹🇷', AE: '🇦🇪', HK: '🇭🇰', KR: '🇰🇷',
};

function formatHost(host) {
  const h = String(host || '127.0.0.1').trim();
  return net.isIP(h) === 6 ? `[${h}]` : h;
}

function resolveClientAlpn(inbound) {
  const st = inbound.stream || {};
  if (inbound.network === 'ws') return ['http/1.1'];
  if (inbound.network === 'grpc') return ['h2'];
  if (inbound.network === 'xhttp') return Array.isArray(st.alpn) && st.alpn.length ? st.alpn : ['h2', 'http/1.1'];
  return ['http/1.1'];
}

/**
 * Derives a deterministic sub-identity for (client, nodeIndex) so each exit node
 * has its own dedicated config routed strictly to `exit-<nodeIndex>` on the SAME inbound port,
 * while all traffic & IP limits aggregate back to the parent client's email.
 */
function deriveNodeClient(client, nodeIndex, protocol = 'vless') {
  const hash = crypto
    .createHash('sha256')
    .update(`vx-node:${client.uuid}:${client.password}:${nodeIndex}`)
    .digest();

  // Deterministic RFC 4122 UUIDv4 from first 16 bytes
  const uBytes = Buffer.from(hash.subarray(0, 16));
  uBytes[6] = (uBytes[6] & 0x0f) | 0x40;
  uBytes[8] = (uBytes[8] & 0x3f) | 0x80;
  const hex = uBytes.toString('hex');
  const uuid = `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;

  // Deterministic password (16-byte standard base64 for Shadowsocks 2022; url-safe for Trojan)
  const password = protocol === 'shadowsocks'
    ? hash.subarray(16, 32).toString('base64')
    : hash.subarray(16, 28).toString('base64url');

  return {
    ...client,
    email: `${client.email}@node-${nodeIndex}`,
    uuid,
    password,
    nodeIndex,
  };
}

function baseEmailOf(email) {
  return String(email || '').replace(/@node-(?:\d+|turbo)$/, '');
}

function formatTurboLocation(turboNode) {
  const code = String(turboNode?.exitCode || '').trim().toUpperCase();
  const flag = COUNTRY_FLAGS[code] || '⚡';
  const baseLabel = String(turboNode?.label || 'CrimsonX توربو').trim() || 'CrimsonX توربو';
  const exitLabel = String(turboNode?.exitLabel || '').trim();
  const title = exitLabel ? `⚡ ${baseLabel} · ${flag} ${exitLabel}` : `⚡ ${baseLabel} (Ultra Speed)`;
  return {
    flag,
    title,
    shortTitle: `⚡ ${baseLabel}`,
  };
}

function formatNodeLocation(node, index) {
  const code = String(node?.exitCode || '').trim().toUpperCase();
  const flag = COUNTRY_FLAGS[code] || '🌐';
  const label = String(node?.exitLabel || '').trim();
  if (label) {
    return {
      flag,
      title: `${flag} ${label} (#${index})`,
      shortTitle: `${flag} ${label}`,
    };
  }
  return {
    flag: '🌐',
    title: `🌐 سرور پرسرعت #${index}`,
    shortTitle: `🌐 سرور #${index}`,
  };
}

function buildClientLink(client, inbound, host, opts = {}) {
  const addr = formatHost(host);
  const port = inbound.port;
  const st = inbound.stream || {};
  const remarkText = opts.customRemark || `${client.name} (${inbound.remark})`;
  const label = encodeURIComponent(remarkText);
  const allowInsecure = Boolean(opts.allowInsecure);

  if (inbound.protocol === 'vless') {
    const params = new URLSearchParams();
    params.set('encryption', 'none');
    params.set('type', inbound.network || 'tcp');
    params.set('security', inbound.security || 'none');

    if (client.flow && inbound.network === 'tcp' && (inbound.security === 'reality' || inbound.security === 'tls')) {
      params.set('flow', client.flow);
    }

    if (inbound.network === 'ws') {
      params.set('path', st.wsPath || '/ws');
      if (st.wsHost) params.set('host', st.wsHost);
    } else if (inbound.network === 'grpc') {
      params.set('serviceName', st.grpcServiceName || 'grpc');
    } else if (inbound.network === 'xhttp') {
      params.set('path', st.xhttpPath || '/xhttp');
      if (st.xhttpMode) params.set('mode', st.xhttpMode);
    }

    if (inbound.security === 'tls') {
      const sni = st.sni && !net.isIP(st.sni) ? st.sni : (!net.isIP(host) ? host : '');
      if (sni) params.set('sni', sni);
      params.set('fp', st.fingerprint || 'chrome');
      params.set('alpn', resolveClientAlpn(inbound).join(','));
      if (opts.certSha256) params.set('pcs', opts.certSha256);
      if (allowInsecure) params.set('allowInsecure', '1');
    } else if (inbound.security === 'reality') {
      const sni = (Array.isArray(st.realityServerNames) && st.realityServerNames[0]) || 'www.microsoft.com';
      params.set('sni', sni);
      params.set('fp', st.fingerprint || 'chrome');
      params.set('pbk', st.realityPublicKey || '');
      if (st.realityShortId) params.set('sid', st.realityShortId);
    }

    return `vless://${encodeURIComponent(client.uuid)}@${addr}:${port}?${params.toString()}#${label}`;
  }

  if (inbound.protocol === 'trojan') {
    const params = new URLSearchParams();
    params.set('type', inbound.network || 'tcp');
    params.set('security', inbound.security || 'tls');

    if (inbound.network === 'ws') {
      params.set('path', st.wsPath || '/ws');
      if (st.wsHost) params.set('host', st.wsHost);
    } else if (inbound.network === 'grpc') {
      params.set('serviceName', st.grpcServiceName || 'grpc');
    } else if (inbound.network === 'xhttp') {
      params.set('path', st.xhttpPath || '/xhttp');
    }

    if (inbound.security === 'tls') {
      const sni = st.sni && !net.isIP(st.sni) ? st.sni : (!net.isIP(host) ? host : '');
      if (sni) params.set('sni', sni);
      params.set('fp', st.fingerprint || 'chrome');
      params.set('alpn', resolveClientAlpn(inbound).join(','));
      if (opts.certSha256) params.set('pcs', opts.certSha256);
      if (allowInsecure) params.set('allowInsecure', '1');
    } else if (inbound.security === 'reality') {
      const sni = (Array.isArray(st.realityServerNames) && st.realityServerNames[0]) || 'www.microsoft.com';
      params.set('sni', sni);
      params.set('fp', st.fingerprint || 'chrome');
      params.set('pbk', st.realityPublicKey || '');
      if (st.realityShortId) params.set('sid', st.realityShortId);
    }

    const pass = encodeURIComponent(client.password || client.uuid);
    return `trojan://${pass}@${addr}:${port}?${params.toString()}#${label}`;
  }

  if (inbound.protocol === 'vmess') {
    const payload = {
      v: '2',
      ps: remarkText,
      add: host,
      port: String(port),
      id: client.uuid,
      aid: '0',
      scy: 'auto',
      net: inbound.network || 'tcp',
      type: 'none',
      host: inbound.network === 'ws' ? (st.wsHost || '') : '',
      path: inbound.network === 'ws' ? (st.wsPath || '/ws')
        : inbound.network === 'grpc' ? (st.grpcServiceName || 'grpc')
        : inbound.network === 'xhttp' ? (st.xhttpPath || '/xhttp') : '',
      tls: inbound.security === 'tls' ? 'tls' : '',
      sni: st.sni && !net.isIP(st.sni) ? st.sni : (!net.isIP(host) ? host : ''),
      alpn: inbound.security === 'tls' ? resolveClientAlpn(inbound).join(',') : '',
      fp: st.fingerprint || 'chrome',
    };
    return 'vmess://' + Buffer.from(JSON.stringify(payload), 'utf8').toString('base64');
  }

  if (inbound.protocol === 'shadowsocks') {
    const method = inbound.settings?.method || '2022-blake3-aes-128-gcm';
    const userPass = client.password || client.uuid;
    const cred = method.startsWith('2022-') && inbound.settings?.password
      ? `${method}:${inbound.settings.password}:${userPass}`
      : `${method}:${userPass}`;
    const b64 = Buffer.from(cred, 'utf8').toString('base64');
    return `ss://${b64}@${addr}:${port}#${label}`;
  }

  return '';
}

/**
 * Builds one dedicated config per exit location/node so the user picks their exact
 * location inside v2rayNG / Hiddify / v2rayN (never mixing locations in one config).
 * When CrimsonX Turbo exit is enabled (`opts.turboNode.enabled`), places the ultra-fast
 * `⚡ توربو فوق‌سریع` config FIRST at the top of the subscription!
 */
function buildMultiLocationConfigs(client, inbound, host, nodes = [], opts = {}) {
  const results = [];
  const turbo = opts.turboNode && opts.turboNode.enabled ? opts.turboNode : null;

  if (turbo) {
    const derivedTurbo = deriveNodeClient(client, 'turbo', inbound.protocol);
    const tLoc = formatTurboLocation(turbo);
    const customRemark = `${tLoc.title} | ${client.name}`;
    const link = buildClientLink(derivedTurbo, inbound, host, { ...opts, customRemark });
    results.push({
      nodeIndex: 'turbo',
      isTurbo: true,
      remark: customRemark,
      location: tLoc.title,
      shortLocation: tLoc.shortTitle,
      flag: tLoc.flag,
      protocol: inbound.protocol.toUpperCase(),
      network: inbound.network.toUpperCase(),
      security: inbound.security.toUpperCase(),
      port: inbound.port,
      latencyMs: turbo.latencyMs || 0,
      speedMbps: turbo.speedMbps || 0,
      connected: Boolean(turbo.connected),
      link,
    });
  }

  const usePool = opts.outboundMode !== 'direct' && Array.isArray(nodes) && nodes.length > 0;
  if (!usePool) {
    const link = buildClientLink(client, inbound, host, opts);
    results.push({
      nodeIndex: 0,
      remark: `${client.name} (${inbound.remark})`,
      location: '🌐 اتصال مستقیم',
      protocol: inbound.protocol.toUpperCase(),
      network: inbound.network.toUpperCase(),
      security: inbound.security.toUpperCase(),
      port: inbound.port,
      latencyMs: 0,
      connected: true,
      link,
    });
    return results;
  }

  for (let idx = 0; idx < nodes.length; idx++) {
    const node = nodes[idx];
    const nodeIndex = Number(node.index || idx + 1);
    const derived = deriveNodeClient(client, nodeIndex, inbound.protocol);
    const loc = formatNodeLocation(node, nodeIndex);
    const customRemark = `${loc.title} | ${client.name}`;
    const link = buildClientLink(derived, inbound, host, { ...opts, customRemark });
    results.push({
      nodeIndex,
      remark: customRemark,
      location: loc.title,
      shortLocation: loc.shortTitle,
      flag: loc.flag,
      protocol: inbound.protocol.toUpperCase(),
      network: inbound.network.toUpperCase(),
      security: inbound.security.toUpperCase(),
      port: inbound.port,
      latencyMs: node.latencyMs || 0,
      connected: Boolean(node.connected),
      link,
    });
  }
  return results;
}

function buildSubscriptionPayload(clientsWithInbounds, host, opts = {}) {
  const lines = [];
  const configs = [];
  let up = 0;
  let down = 0;
  let total = 0;
  let expireSec = 0;

  const nodes = Array.isArray(opts.nodes) ? opts.nodes : [];

  for (const { client, inbound } of clientsWithInbounds) {
    if (!client.enabled || !inbound.enabled) continue;
    const perLoc = buildMultiLocationConfigs(client, inbound, host, nodes, opts);
    for (const item of perLoc) {
      if (item.link) {
        lines.push(item.link);
        configs.push(item);
      }
    }
    up += client.up_bytes || 0;
    down += client.down_bytes || 0;
    if (client.total_bytes > 0) total += client.total_bytes;
    if (client.expiry_time > 0) {
      const sec = Math.floor(client.expiry_time / 1000);
      if (expireSec === 0 || sec < expireSec) expireSec = sec;
    }
  }

  return {
    bodyBase64: Buffer.from(lines.join('\n'), 'utf8').toString('base64'),
    links: lines,
    configs,
    userinfoHeader: `upload=${up}; download=${down}; total=${total}; expire=${expireSec}`,
  };
}

module.exports = {
  buildClientLink,
  buildMultiLocationConfigs,
  buildSubscriptionPayload,
  deriveNodeClient,
  baseEmailOf,
  formatNodeLocation,
  formatTurboLocation,
  COUNTRY_FLAGS,
};
