'use strict';

(function () {
  const IS_REMOTE = document.querySelector('meta[name="lx-remote-mode"]')?.content === '1';
  const BASE = IS_REMOTE
    ? (localStorage.getItem('lx_remote_base') || '').replace(/\/+$/, '')
    : (document.querySelector('meta[name="lx-base"]')?.content || '');
  const CSRF = IS_REMOTE
    ? (sessionStorage.getItem('lx_csrf_token') || '')
    : (document.querySelector('meta[name="lx-csrf"]')?.content || '');
  const SESSION_TOKEN = IS_REMOTE ? (sessionStorage.getItem('lx_session_token') || '') : '';

  if (IS_REMOTE && (!BASE || !SESSION_TOKEN)) {
    window.location.href = './index.html';
    return;
  }

  if (localStorage.getItem('lx_theme') === 'light') {
    document.documentElement.setAttribute('data-theme', 'light');
  }

  const state = {
    view: 'dashboard',
    overview: null,
    inbounds: [],
    clients: [],
    groups: [],
    activeGroupId: 'all',
    clientFilter: 'all',
    clientSearch: '',
    shareClient: null,
    lastBulkText: '',
    accFilter: 'all',
    accData: null,
    tgData: null,
    features: { telegramBot: false },
    settingsCat: 'turbo',
  };

  // ── Utilities ────────────────────────────────────────────────────────────

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function formatBytes(bytes) {
    const b = Number(bytes || 0);
    if (b <= 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB', 'TB'];
    const i = Math.min(units.length - 1, Math.floor(Math.log(b) / Math.log(1024)));
    return `${(b / Math.pow(1024, i)).toFixed(i >= 2 ? 2 : 0)} ${units[i]}`;
  }

  function formatSpeed(bps) {
    return `${formatBytes(bps)}/s`;
  }

  function formatRial(val) {
    const r = Math.round(Number(val || 0));
    return `${r.toLocaleString('en-US')} ریال`;
  }

  function formatToman(rial) {
    const t = Math.round(Number(rial || 0) / 10);
    return `${t.toLocaleString('en-US')} تومان`;
  }

  function formatDuration(sec) {
    const s = Math.max(0, Math.floor(Number(sec || 0)));
    const d = Math.floor(s / 86400);
    const h = Math.floor((s % 86400) / 3600);
    const m = Math.floor((s % 3600) / 60);
    if (d > 0) return `${d} روز و ${h} ساعت`;
    if (h > 0) return `${h} ساعت و ${m} دقیقه`;
    return `${m} دقیقه`;
  }

  function formatExpiry(ts) {
    if (!ts || ts <= 0) return { text: 'نامحدود', cls: 'badge-muted' };
    const diffMs = ts - Date.now();
    const dateStr = new Date(ts).toLocaleDateString('fa-IR');
    if (diffMs <= 0) return { text: `منقضی (${dateStr})`, cls: 'badge-danger' };
    const days = Math.ceil(diffMs / (24 * 60 * 60 * 1000));
    const cls = days <= 3 ? 'badge-warn' : 'badge-ok';
    return { text: `${days} روز مانده (${dateStr})`, cls };
  }

  function toast(msg, isError = false) {
    const stack = document.getElementById('toast-stack');
    const el = document.createElement('div');
    el.className = `toast${isError ? ' error' : ''}`;
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => el.remove(), 3800);
  }

  async function copyText(text, label = 'متن') {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const ta = document.createElement('textarea');
      ta.value = text;
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      ta.remove();
    }
    toast(`${label} کپی شد.`);
  }

  async function api(path, opts = {}) {
    const headers = { ...(opts.headers || {}) };
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
    if (IS_REMOTE && SESSION_TOKEN) headers.Authorization = `Bearer ${SESSION_TOKEN}`;
    if (opts.method && opts.method !== 'GET') headers['X-CSRF-Token'] = CSRF;

    const res = await fetch(`${BASE}${path}`, {
      method: opts.method || 'GET',
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
    });
    if (res.status === 401) {
      if (IS_REMOTE) {
        sessionStorage.removeItem('lx_session_token');
        sessionStorage.removeItem('lx_csrf_token');
        window.location.href = './index.html';
      } else {
        window.location.href = `${BASE}/`;
      }
      throw new Error('نیاز به ورود مجدد');
    }
    const data = await res.json().catch(() => ({ ok: false, error: 'پاسخ نامعتبر از سرور' }));
    if (!res.ok || data.ok === false) {
      throw new Error(data.error || `خطای سرور (${res.status})`);
    }
    return data;
  }

  // ── Navigation & Modals ──────────────────────────────────────────────────

  function switchView(name) {
    state.view = name;
    document.querySelectorAll('.nav-item').forEach((b) => {
      b.classList.toggle('active', b.dataset.nav === name);
    });
    document.querySelectorAll('.view').forEach((v) => {
      v.classList.toggle('hidden', v.id !== `view-${name}`);
    });
    document.getElementById('sidebar').classList.remove('open');

    if (name === 'dashboard') loadOverview();
    else if (name === 'clients') Promise.all([loadInbounds(), loadGroups(), loadClients()]);
    else if (name === 'inbounds') loadInbounds();
    else if (name === 'accounting') loadAccounting();
    else if (name === 'settings') {
      const tasks = [loadSettings(), loadInbounds(), loadGroups(), loadTurboSettings()];
      if (state.features.telegramBot) tasks.push(loadTelegramSettings());
      Promise.all(tasks);
      switchSettingsCat(state.features.telegramBot ? state.settingsCat : (state.settingsCat === 'telegram' ? 'turbo' : state.settingsCat));
    }
  }

  function openModal(id) { document.getElementById(id).classList.remove('hidden'); }
  function closeModal(id) { document.getElementById(id).classList.add('hidden'); }

  // ── Live Sparkline & Top Bar ─────────────────────────────────────────────

  function renderSparkline(history = [], liveUp = 0, liveDown = 0) {
    document.getElementById('live-speed-text').textContent = formatSpeed(liveUp + liveDown);
    const pts = history.length >= 2 ? history : [0, 0];
    const maxVal = Math.max(1024, ...pts);
    const w = 260;
    const h = 64;
    const step = w / Math.max(1, pts.length - 1);
    const coords = pts.map((v, i) => {
      const x = Number((i * step).toFixed(1));
      const y = Number((h - 4 - (v / maxVal) * (h - 10)).toFixed(1));
      return `${x},${y}`;
    });
    document.getElementById('spark-line').setAttribute('points', coords.join(' '));
    document.getElementById('spark-area').setAttribute('d', `M0 ${h} L${coords.join(' L')} L${w} ${h} Z`);
  }

  function renderTopBar(pool, core) {
    const sDot = document.getElementById('pipe-service-dot');
    const sText = document.getElementById('pipe-service-text');
    const onText = document.getElementById('pipe-online-text');

    if (core) {
      const up = core.running && (!pool || pool.connected || core.outboundMode === 'direct');
      sDot.className = `dot ${up ? 'up' : (core.running ? 'warn' : 'down')}`;
      sText.textContent = up ? 'سرویس شبکه پرسرعت فعال' : (core.running ? 'در حال برقراری شبکه...' : 'سرویس متوقف');
      onText.textContent = `${core.onlineUsersCount || 0} کاربر آنلاین (${core.onlineIpsCount || 0} دستگاه)`;
      renderSparkline(core.throughputHistory || [], core.liveUpBps || 0, core.liveDownBps || 0);
    }
  }

  async function loadOverview() {
    try {
      const data = await api('/api/overview');
      state.overview = data;
      const pool = data.pool;
      const core = data.core;
      const online = data.online || { totalOnlineUsers: 0, totalOnlineIps: 0, clients: [], blockedList: [] };

      if (data.brandName) {
        document.getElementById('sidebar-brand-title').textContent = data.brandName;
        document.getElementById('hero-brand-heading').textContent = `مرکز کنترل ${data.brandName}`;
      }
      if (data.features) applyFeatureFlags(data.features);

      renderTopBar(pool, core);
      if (data.turbo) renderTurboStatus(data.turbo);

      const miss = [];
      if (!pool.installed) miss.push('هسته شبکه');
      if (!core.installed) miss.push('هسته Xray');
      const alertEl = document.getElementById('missing-binaries-alert');
      if (miss.length) {
        alertEl.textContent = `توجه: فایل اجرایی ${miss.join(' و ')} در پوشه bin یافت نشد.`;
        alertEl.classList.remove('hidden');
      } else {
        alertEl.classList.add('hidden');
      }

      document.getElementById('hero-status-pill').textContent = (core.running && (pool.connected || core.outboundMode === 'direct'))
        ? 'وضعیت شبکه: آماده و پرسرعت'
        : 'وضعیت شبکه: در حال اتصال...';
      document.getElementById('hero-online-pill').textContent = `آنلاین الان: ${online.totalOnlineUsers} نفر (${online.totalOnlineIps} دستگاه)`;
      document.getElementById('hero-blocked-pill').textContent = `مسدودی نقض تعداد کاربر: ${online.blockedList.length}`;

      document.getElementById('kpi-clients').textContent = `${data.summary.activeClients} / ${data.summary.totalClients}`;
      document.getElementById('kpi-clients-sub').textContent = `منقضی: ${data.summary.expiredClients} · اتمام حجم: ${data.summary.depletedClients}`;

      const totTraffic = data.summary.totalUp + data.summary.totalDown;
      document.getElementById('kpi-traffic').textContent = formatBytes(totTraffic);
      document.getElementById('kpi-traffic-sub').textContent = `دانلود ${formatBytes(data.summary.totalDown)} · آپلود ${formatBytes(data.summary.totalUp)}`;

      if (data.sslEnabled && data.sslInfo) {
        document.getElementById('kpi-ssl').textContent = data.sslInfo.expired ? 'منقضی' : `${data.sslInfo.daysLeft} روز`;
        document.getElementById('kpi-ssl-sub').textContent = `حالت: ${data.sslMode}`;
      } else {
        document.getElementById('kpi-ssl').textContent = 'غیرفعال';
        document.getElementById('kpi-ssl-sub').textContent = 'از بخش تنظیمات SSL بگیرید';
      }

      document.getElementById('kpi-mem').textContent = `${data.system.memPct}%`;
      document.getElementById('kpi-uptime').textContent = `آپتایم: ${formatDuration(data.system.uptimeSec)}`;

      // Live Online Users Card
      document.getElementById('online-count-badge').textContent = `${online.totalOnlineUsers} آنلاین`;
      const onlineEl = document.getElementById('dash-online-list');
      if (!online.clients.length) {
        onlineEl.innerHTML = '<div class="mini-empty">در حال حاضر هیچ کاربری متصل نیست.</div>';
      } else {
        onlineEl.innerHTML = online.clients.map((u) => `
          <div class="mini-row">
            <div class="user-cell">
              <span class="dot up"></span>
              <div>
                <div style="font-weight:600;">${esc(u.name)}</div>
                <div class="card-sub mono">${esc((u.onlineIps || []).join(', '))}</div>
              </div>
            </div>
            <span class="badge ${u.limitIp > 0 ? 'badge-info' : 'badge-muted'}">
              ${u.onlineCount} / ${u.limitIp > 0 ? `${u.limitIp} کاربر` : '∞'}
            </span>
          </div>
        `).join('');
      }

      // Blocked Excess IPs Card
      const blockedWrap = document.getElementById('dash-blocked-wrap');
      const blockedEl = document.getElementById('dash-blocked-list');
      if (online.blockedList.length) {
        blockedWrap.classList.remove('hidden');
        blockedEl.innerHTML = online.blockedList.map((b) => `
          <div class="mini-row">
            <div>
              <div style="font-weight:600;">${esc(b.clientName)} <span class="mono card-sub">(${esc(b.ip)})</span></div>
              <div class="card-sub">مسدود بابت اتصال بیش از سقف مجاز · ${b.remainingSec} ثانیه مانده</div>
            </div>
            <button class="btn btn-xs btn-danger" data-unblock-ip="${esc(b.ip)}">آزادسازی</button>
          </div>
        `).join('');
      } else {
        blockedWrap.classList.add('hidden');
      }

      // Expiring Soon Card
      const expEl = document.getElementById('dash-expiring-list');
      const expList = data.expiringSoon || [];
      if (!expList.length) {
        expEl.innerHTML = '<div class="mini-empty">هیچ اشتراکی تا ۳ روز آینده منقضی نمی‌شود.</div>';
      } else {
        expEl.innerHTML = expList.map((c) => {
          const exp = formatExpiry(c.expiryTime);
          return `
            <div class="mini-row">
              <div>
                <div style="font-weight:600;">${esc(c.name)}</div>
                <span class="badge ${exp.cls}" style="margin-top:3px;">${esc(exp.text)}</span>
              </div>
              <button class="btn btn-xs btn-primary" data-quick-renew="${c.id}">تمدید +۳۰ روز</button>
            </div>
          `;
        }).join('');
      }

      // Top Consumers Card
      const topEl = document.getElementById('dash-top-list');
      const topList = data.topClients || [];
      if (!topList.length) {
        topEl.innerHTML = '<div class="mini-empty">هنوز مصرفی ثبت نشده است.</div>';
      } else {
        topEl.innerHTML = topList.map((c, i) => `
          <div class="mini-row">
            <div class="user-cell">
              <div class="avatar">${i + 1}</div>
              <div style="font-weight:600;">${esc(c.name)}</div>
            </div>
            <span class="mono badge badge-info">${esc(formatBytes(c.usedBytes))}${c.totalBytes > 0 ? ' / ' + esc(formatBytes(c.totalBytes)) : ''}</span>
          </div>
        `).join('');
      }

      document.getElementById('dash-panel-url').textContent = data.panelUrl;
      updatePendingBadge(data.accounting?.ordersPending || 0);
    } catch (err) {
      toast(err.message, true);
    }
  }

  function updatePendingBadge(count) {
    const el = document.getElementById('nav-pending-badge');
    if (!el) return;
    if (count > 0) {
      el.textContent = String(count);
      el.classList.remove('hidden');
    } else {
      el.classList.add('hidden');
    }
  }

  // ── Client Groups (Sub-branches) ─────────────────────────────────────────

  async function loadGroups() {
    try {
      const data = await api('/api/groups');
      state.groups = data.groups || [];
      renderGroupsStrip();
    } catch (err) {
      toast(err.message, true);
    }
  }

  function renderGroupsStrip() {
    const wrap = document.getElementById('groups-strip');
    if (!wrap) return;
    const totalCount = state.clients.length;
    const pills = [
      `<div class="group-pill ${state.activeGroupId === 'all' ? 'active' : ''}" data-select-grp="all">
        <span>همه کاربران</span>
        <span class="badge badge-muted mono">${totalCount}</span>
      </div>`,
      ...state.groups.map((g) => `
        <div class="group-pill ${String(state.activeGroupId) === String(g.id) ? 'active' : ''}" data-select-grp="${g.id}">
          <span>📂 ${esc(g.name)}</span>
          <span class="badge badge-info mono">${g.client_count || 0}</span>
          ${g.show_in_bot ? '<span class="badge badge-ok" style="font-size:10px; padding:1px 6px;">ربات</span>' : ''}
          <button type="button" class="gp-del" data-del-grp="${g.id}" title="حذف گروه">×</button>
        </div>
      `),
    ];
    wrap.innerHTML = pills.join('');

    const addInGrpBtn = document.getElementById('btn-add-in-active-group');
    if (addInGrpBtn) {
      addInGrpBtn.classList.toggle('hidden', state.activeGroupId === 'all');
    }
  }

  function populateGroupSelect(selectId, selectedId = null, emptyLabel = 'بدون گروه (عمومی)') {
    const sel = document.getElementById(selectId);
    if (!sel) return;
    sel.innerHTML = `<option value="">${esc(emptyLabel)}</option>` +
      state.groups.map((g) => `<option value="${g.id}">📂 ${esc(g.name)}</option>`).join('');
    sel.value = selectedId ? String(selectedId) : '';
  }

  // ── Clients ──────────────────────────────────────────────────────────────

  async function loadClients() {
    try {
      const data = await api('/api/clients');
      state.clients = data.clients || [];
      renderClients();
    } catch (err) {
      toast(err.message, true);
    }
  }

  function renderClients() {
    renderGroupsStrip();
    const tbody = document.getElementById('clients-tbody');
    const q = state.clientSearch.trim().toLowerCase();
    const list = state.clients.filter((c) => {
      if (state.activeGroupId !== 'all' && String(c.group_id || '') !== String(state.activeGroupId)) return false;
      if (state.clientFilter !== 'all' && c.status !== state.clientFilter) return false;
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        (c.group_name || '').toLowerCase().includes(q) ||
        (c.tg_username || '').toLowerCase().includes(q) ||
        (c.inbound_remark || '').toLowerCase().includes(q) ||
        (c.inbound_protocol || '').toLowerCase().includes(q) ||
        (c.note || '').toLowerCase().includes(q)
      );
    });

    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">هیچ مشتری ثبت نشده است. روی «+ افزودن مشتری جدید» کلیک کنید.</td></tr>';
      return;
    }

    tbody.innerHTML = list.map((c) => {
      const pct = c.total_bytes > 0 ? Math.min(100, Math.round((c.used_bytes / c.total_bytes) * 100)) : 0;
      const fillCls = pct >= 95 ? 'danger' : (pct >= 75 ? 'warn' : '');
      const exp = formatExpiry(c.expiry_time);
      const stMap = {
        active: ['فعال', 'badge-ok'],
        disabled: ['غیرفعال', 'badge-muted'],
        expired: ['منقضی', 'badge-danger'],
        depleted: ['اتمام حجم', 'badge-warn'],
      };
      const [stText, stCls] = stMap[c.status] || ['نامشخص', 'badge-muted'];
      const initial = (c.name || '?').trim().charAt(0).toUpperCase();
      const onlineNow = c.onlineCount || 0;
      const limitLabel = c.limit_ip > 0 ? `${c.limit_ip} کاربر` : 'نامحدود';

      return `
        <tr>
          <td>
            <div class="user-cell">
              <div class="avatar">${esc(initial)}</div>
              <div>
                <div style="font-weight:700;">${esc(c.name)} ${c.group_name ? `<span class="badge badge-violet" style="margin-right:4px;">📂 ${esc(c.group_name)}</span>` : ''}</div>
                ${c.note ? `<div class="card-sub">${esc(c.note)}</div>` : ''}
              </div>
            </div>
          </td>
          <td>
            <span class="badge badge-info mono">${esc((c.inbound_protocol || '').toUpperCase())}</span>
            <span class="card-sub mono" style="margin-right:4px;">:${esc(c.inbound_port)}</span>
          </td>
          <td>
            <span class="badge ${onlineNow > 0 ? 'badge-ok' : 'badge-muted'}">
              ${onlineNow > 0 ? `<span class="dot up" style="width:6px;height:6px;"></span> ${onlineNow} آنلاین · ` : ''}${esc(limitLabel)}
            </span>
          </td>
          <td>
            <div class="mono" style="font-size:12px;">${esc(formatBytes(c.used_bytes))} / ${c.total_bytes > 0 ? esc(formatBytes(c.total_bytes)) : '∞'}</div>
            ${c.total_bytes > 0 ? `<div class="progress-bar"><div class="progress-fill ${fillCls}" style="width:${pct}%"></div></div>` : ''}
          </td>
          <td><span class="badge ${exp.cls}">${esc(exp.text)}</span></td>
          <td><span class="badge ${stCls}">${esc(stText)}</span></td>
          <td>
            <div class="actions-cell">
              <button class="btn btn-xs btn-primary" data-cl-act="share" data-id="${c.id}">ساب و QR</button>
              <button class="btn btn-xs btn-sapphire" data-cl-act="renew" data-id="${c.id}" title="تمدید ۳۰ روزه و صفر کردن حجم">+۳۰ روز</button>
              <button class="btn btn-xs" data-cl-act="edit" data-id="${c.id}">ویرایش</button>
              <button class="btn btn-xs" data-cl-act="toggle" data-id="${c.id}">${c.enabled ? 'خاموش' : 'روشن'}</button>
              <button class="btn btn-xs btn-danger" data-cl-act="delete" data-id="${c.id}">حذف</button>
            </div>
          </td>
        </tr>
      `;
    }).join('');
  }

  function populateInboundSelect(selectId, selectedId = null) {
    const sel = document.getElementById(selectId);
    sel.innerHTML = state.inbounds.map((ib) =>
      `<option value="${ib.id}">${esc(ib.remark)} (${esc(ib.protocol.toUpperCase())} / ${esc(ib.network.toUpperCase())} :${ib.port})</option>`
    ).join('');
    if (selectedId) sel.value = selectedId;
  }

  function openClientModal(client = null, presetGroupId = null) {
    if (!state.inbounds.length) {
      toast('ابتدا حداقل یک ورودی (Inbound) بسازید.', true);
      return;
    }
    const targetGroupId = client ? client.group_id : (presetGroupId || (state.activeGroupId !== 'all' ? Number(state.activeGroupId) : null));
    const grpObj = targetGroupId ? state.groups.find((g) => g.id === Number(targetGroupId)) : null;
    const defIbId = client ? client.inbound_id : (grpObj?.default_inbound_id || state.inbounds[0].id);

    populateInboundSelect('cl-inbound', defIbId);
    populateGroupSelect('cl-group', targetGroupId);

    document.getElementById('modal-client-title').textContent = client ? `ویرایش مشتری: ${client.name}` : 'افزودن مشتری جدید';
    document.getElementById('cl-id').value = client ? client.id : '';
    document.getElementById('cl-name').value = client ? client.name : '';
    document.getElementById('cl-gb').value = client ? Number((client.total_bytes / (1024 ** 3)).toFixed(2)) : 30;
    const remDays = client && client.expiry_time > 0
      ? Math.max(0, Math.ceil((client.expiry_time - Date.now()) / (24 * 60 * 60 * 1000)))
      : (client ? 0 : 30);
    document.getElementById('cl-days').value = remDays;
    document.getElementById('cl-limit-ip').value = client ? (client.limit_ip || 0) : 1;
    document.getElementById('cl-note').value = client ? (client.note || '') : '';
    openModal('modal-client');
  }

  async function openBulkModal() {
    await Promise.all([loadInbounds(), loadGroups()]);
    if (!state.inbounds.length) {
      toast('ابتدا حداقل یک ورودی (Inbound) بسازید.', true);
      return;
    }
    populateInboundSelect('bk-inbound', state.inbounds[0].id);
    populateGroupSelect('bk-group', state.activeGroupId !== 'all' ? Number(state.activeGroupId) : null);
    document.getElementById('bulk-result-wrap').classList.add('hidden');
    document.getElementById('btn-copy-bulk').classList.add('hidden');
    state.lastBulkText = '';
    openModal('modal-bulk');
  }

  function openShareModal(client) {
    state.shareClient = client;
    document.getElementById('share-title').textContent = `اشتراک مشتری: ${client.name}`;
    const exp = formatExpiry(client.expiry_time);
    const quota = client.total_bytes > 0 ? formatBytes(client.total_bytes) : 'نامحدود';
    const lim = client.limit_ip > 0 ? `${client.limit_ip} کاربر هم‌زمان` : 'نامحدود';
    document.getElementById('share-meta').textContent = `حجم: ${quota}  |  انقضا: ${exp.text}  |  تعداد کاربر: ${lim}`;
    document.getElementById('share-sub').textContent = client.subUrl || '';
    document.getElementById('btn-open-sub-page').href = client.subUrl || '#';

    const locWrap = document.getElementById('share-locations');
    const locs = Array.isArray(client.locationConfigs) && client.locationConfigs.length
      ? client.locationConfigs
      : (client.link ? [{ location: client.inbound_remark || 'کانفیگ اصلی', link: client.link, connected: true }] : []);

    locWrap.innerHTML = locs.map((item, i) => `
      <div class="mini-row" style="padding:8px 11px;${item.isTurbo ? ' border-color:rgba(245,158,11,0.55); background:rgba(245,158,11,0.08);' : ''}">
        <div style="display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
          <span class="dot ${item.connected ? 'up' : 'warn'}"></span>
          <span style="font-weight:700; font-size:12.5px;">${esc(item.location || item.remark)}</span>
          ${item.isTurbo ? '<span class="badge badge-warn">⚡ پرسرعت‌ترین</span>' : ''}
          ${item.latencyMs ? `<span class="badge badge-muted mono">${item.latencyMs} ms</span>` : ''}
        </div>
        <button type="button" class="btn btn-xs ${item.isTurbo ? 'btn-glow' : 'btn-primary'}" data-copy-loc="${i}">کپی</button>
      </div>
    `).join('');

    const qrWrap = document.getElementById('share-qr');
    qrWrap.innerHTML = '';
    if (window.QRCode && (client.subUrl || client.link)) {
      new window.QRCode(qrWrap, {
        text: client.subUrl || client.link,
        width: 204,
        height: 204,
        colorDark: '#0f172a',
        colorLight: '#ffffff',
        correctLevel: window.QRCode.CorrectLevel.M,
      });
    }
    openModal('modal-share');
  }

  function buildCustomerMessage(client) {
    const brand = state.overview?.brandName || 'VortexX Pro';
    const quota = client.total_bytes > 0 ? formatBytes(client.total_bytes) : 'نامحدود';
    const exp = formatExpiry(client.expiry_time).text;
    const lim = client.limit_ip > 0 ? `${client.limit_ip} کاربر هم‌زمان` : 'نامحدود';
    return [
      `🚀 اشتراک پرسرعت ${brand}`,
      `👤 نام مشترک: ${client.name}`,
      `📦 حجم اشتراک: ${quota}`,
      `👥 تعداد کاربر مجاز: ${lim}`,
      `⏳ اعتبار: ${exp}`,
      '',
      '🔗 لینک اشتراک (شامل تمام لوکیشن‌های مجزا + صفحه نمایش حجم و انقضا):',
      client.subUrl,
    ].join('\n');
  }

  // ── Inbounds ─────────────────────────────────────────────────────────────

  async function loadInbounds() {
    try {
      const data = await api('/api/inbounds');
      state.inbounds = data.inbounds || [];
      renderInbounds();
    } catch (err) {
      toast(err.message, true);
    }
  }

  function renderInbounds() {
    const tbody = document.getElementById('inbounds-tbody');
    if (!state.inbounds.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">هیچ ورودی ثبت نشده است.</td></tr>';
      return;
    }
    tbody.innerHTML = state.inbounds.map((ib) => `
      <tr>
        <td style="font-weight:700;">${esc(ib.remark)}</td>
        <td><span class="badge badge-info mono">${esc(ib.protocol.toUpperCase())}</span></td>
        <td class="mono">${esc(ib.port)}</td>
        <td>
          <span class="badge badge-muted mono">${esc(ib.network.toUpperCase())}</span>
          <span class="badge ${ib.security === 'none' ? 'badge-warn' : 'badge-ok'} mono">${esc(ib.security.toUpperCase())}</span>
        </td>
        <td>${(ib.clients || []).length} مشتری</td>
        <td><span class="badge ${ib.enabled ? 'badge-ok' : 'badge-muted'}">${ib.enabled ? 'فعال' : 'غیرفعال'}</span></td>
        <td>
          <div class="actions-cell">
            <button class="btn btn-xs" data-ib-act="edit" data-id="${ib.id}">ویرایش</button>
            <button class="btn btn-xs" data-ib-act="toggle" data-id="${ib.id}">${ib.enabled ? 'خاموش' : 'روشن'}</button>
            <button class="btn btn-xs" data-ib-act="fw" data-port="${ib.port}">فایروال</button>
            <button class="btn btn-xs btn-danger" data-ib-act="delete" data-id="${ib.id}">حذف</button>
          </div>
        </td>
      </tr>
    `).join('');
  }

  function syncInboundFormVisibility() {
    const net = document.getElementById('ib-network').value;
    const sec = document.getElementById('ib-security').value;
    document.getElementById('ib-path-wrap').classList.toggle('hidden', net === 'tcp');
    document.getElementById('ib-tls-fields').classList.toggle('hidden', sec !== 'tls');
    document.getElementById('ib-reality-fields').classList.toggle('hidden', sec !== 'reality');
  }

  async function openInboundModal(ib = null) {
    document.getElementById('modal-inbound-title').textContent = ib ? `ویرایش ورودی: ${ib.remark}` : 'افزودن ورودی جدید';
    document.getElementById('ib-id').value = ib ? ib.id : '';
    document.getElementById('ib-remark').value = ib ? ib.remark : '';
    document.getElementById('ib-port').value = ib ? ib.port : (443 + state.inbounds.length);
    document.getElementById('ib-protocol').value = ib ? ib.protocol : 'vless';
    document.getElementById('ib-network').value = ib ? ib.network : 'tcp';
    document.getElementById('ib-security').value = ib ? ib.security : 'reality';

    const st = ib?.stream || {};
    document.getElementById('ib-path').value = st.wsPath || st.xhttpPath || st.grpcServiceName || '/ws';
    document.getElementById('ib-sni').value = st.sni || '';
    document.getElementById('ib-r-dest').value = st.realityDest || 'www.microsoft.com:443';
    document.getElementById('ib-r-sni').value = (st.realityServerNames && st.realityServerNames[0]) || 'www.microsoft.com';
    document.getElementById('ib-r-pub').value = st.realityPublicKey || '';
    document.getElementById('ib-r-priv').value = st.realityPrivateKey || '';
    document.getElementById('ib-r-sid').value = st.realityShortId || '';

    syncInboundFormVisibility();
    if (!document.getElementById('ib-r-pub').value) {
      try {
        const k = await api('/api/inbounds/gen-reality', { method: 'POST', body: {} });
        document.getElementById('ib-r-pub').value = k.publicKey;
        document.getElementById('ib-r-priv').value = k.privateKey;
        document.getElementById('ib-r-sid').value = k.shortId;
      } catch { /* ignore */ }
    }
    openModal('modal-inbound');
  }

  // ── SSE Live Updates ─────────────────────────────────────────────────────

  function connectSse() {
    if (IS_REMOTE) {
      setInterval(() => {
        if (state.view === 'dashboard') loadOverview();
      }, 10000);
      return;
    }
    const es = new EventSource(`${BASE}/api/events`);
    es.addEventListener('pool', (ev) => {
      try {
        const pool = JSON.parse(ev.data);
        if (state.overview) state.overview.pool = pool;
        renderTopBar(pool, state.overview?.core);
      } catch { /* ignore */ }
    });
    es.addEventListener('core', (ev) => {
      try {
        const core = JSON.parse(ev.data);
        if (state.overview) state.overview.core = core;
        renderTopBar(state.overview?.pool, core);
      } catch { /* ignore */ }
    });
    es.addEventListener('telegram', (ev) => {
      try {
        const st = JSON.parse(ev.data);
        updatePendingBadge(st.pendingOrders || 0);
        if (state.tgData) {
          state.tgData.status = st;
          renderTelegramStatus(st);
        }
        if (state.view === 'accounting') loadAccounting();
      } catch { /* ignore */ }
    });
    es.addEventListener('turbo', (ev) => {
      try {
        const st = JSON.parse(ev.data);
        renderTurboStatus(st);
      } catch { /* ignore */ }
    });
  }

  // ── Settings (Telegram Bot + CrimsonX Turbo + Password) ──────────────────

  function applyFeatureFlags(features) {
    const tgOn = Boolean(features && features.telegramBot);
    state.features = { telegramBot: tgOn };

    const tgTab = document.getElementById('scat-tab-telegram');
    const tgPane = document.getElementById('scat-telegram');
    const navLbl = document.getElementById('nav-settings-label');
    const titleEl = document.getElementById('settings-page-title');
    const subEl = document.getElementById('settings-page-sub');

    if (tgTab) tgTab.classList.toggle('hidden', !tgOn);
    if (!tgOn && tgPane) tgPane.classList.add('hidden');
    if (navLbl) navLbl.textContent = tgOn ? 'تنظیمات و ربات تلگرام' : 'تنظیمات پنل';
    if (titleEl) titleEl.textContent = tgOn ? 'تنظیمات پنل و ربات تلگرام' : 'تنظیمات پنل';
    if (subEl) {
      subEl.textContent = tgOn
        ? 'اتصال به BotFather، تنظیم شماره کارت، تعرفه ریالی هر گیگ، پلن‌های فروش، ادمین‌های ربات، موتور توربو و رمز عبور مدیریت'
        : 'مدیریت موتور توربو فوق‌سریع (CrimsonX) و رمز عبور مدیریت';
    }
    if (!tgOn && state.settingsCat === 'telegram') {
      switchSettingsCat('turbo');
    } else if (tgOn && state.view === 'settings') {
      switchSettingsCat(state.settingsCat);
    }
  }

  function switchSettingsCat(cat) {
    if (cat === 'telegram' && !state.features.telegramBot) cat = 'turbo';
    state.settingsCat = cat;
    document.querySelectorAll('#settings-cat-tabs .seg-tab').forEach((b) => {
      b.classList.toggle('active', b.dataset.scat === cat);
    });
    document.getElementById('scat-telegram').classList.toggle('hidden', cat !== 'telegram' || !state.features.telegramBot);
    document.getElementById('scat-turbo').classList.toggle('hidden', cat !== 'turbo');
    document.getElementById('scat-password').classList.toggle('hidden', cat !== 'password');
    if (cat === 'turbo') loadTurboSettings();
  }

  function renderTurboStatus(st) {
    if (!st) return;
    const badge = document.getElementById('turbo-status-badge');
    const alertBox = document.getElementById('turbo-alert');
    const exitMeta = document.getElementById('turbo-exit-meta');
    const speedMeta = document.getElementById('turbo-speed-meta');
    const hint = document.getElementById('turbo-detected-hint');
    if (!badge) return;

    const heroTurbo = document.getElementById('hero-turbo-pill');
    if (heroTurbo) {
      if (st.enabled && st.connected) {
        heroTurbo.className = 'badge badge-ok';
        heroTurbo.textContent = `⚡ CrimsonX متصل${st.speedMbps ? ` · ${st.speedMbps} Mbps` : (st.latencyMs ? ` · ${st.latencyMs}ms` : '')}`;
      } else if (st.enabled) {
        heroTurbo.className = 'badge badge-warn';
        heroTurbo.textContent = `⚡ CrimsonX در ساب فعال (در انتظار پورت ${st.port || 10919})`;
      } else {
        heroTurbo.className = 'badge badge-muted';
        heroTurbo.textContent = '⚡ CrimsonX غیرفعال';
      }
    }

    if (st.enabled && st.connected) {
      badge.className = 'badge badge-ok';
      badge.textContent = st.speedMbps ? `متصل و فعال · ${st.speedMbps} Mbps` : 'متصل و فعال در ساب ✓';
    } else if (st.enabled) {
      badge.className = 'badge badge-warn';
      badge.textContent = 'فعال (در انتظار CrimsonX)';
    } else if (st.connected) {
      badge.className = 'badge badge-info';
      badge.textContent = 'CrimsonX آماده (غیرفعال در ساب)';
    } else {
      badge.className = 'badge badge-muted';
      badge.textContent = 'غیرفعال';
    }

    if (st.error && st.enabled && !st.connected) {
      alertBox.className = 'alert alert-warn';
      alertBox.textContent = `${st.error} (تا زمانی که CrimsonX متصل نشود، کانفیگ توربو به‌صورت خودکار روی مسیر پشتیبان کار می‌کند تا قطعی ایجاد نشود.)`;
      alertBox.classList.remove('hidden');
    } else if (st.connected) {
      alertBox.className = 'alert alert-ok';
      alertBox.textContent = `پروکسی CrimsonX روی ${st.host}:${st.port} با موفقیت متصل است و آماده ارائه بالاترین سرعت در لینک ساب مشتریان است.`;
      alertBox.classList.remove('hidden');
    } else {
      alertBox.classList.add('hidden');
    }

    exitMeta.textContent = st.exitIp
      ? `${st.exitLabel || st.exitCode || 'خارج'} (${st.exitIp})`
      : (st.portOpen ? 'در حال دریافت IP خروجی...' : 'متصل نیست');
    speedMeta.textContent = st.connected
      ? `${st.latencyMs || 0} ms${st.speedMbps ? `  ·  ${st.speedMbps} Mbps` : ''}`
      : '—';
    hint.textContent = st.detectedExe
      ? `فایل CrimsonX.exe شناسایی شد: ${st.detectedExe}`
      : 'فایل CrimsonX.exe به‌صورت خودکار یافت نشد (می‌توانید برنامه CrimsonX را جداگانه روی سرور باز کنید تا روی پورت 10919 متصل شود).';
  }

  async function loadTurboSettings() {
    try {
      const r = await api('/api/turbo/status');
      const st = r.status;
      if (!st) return;
      document.getElementById('turbo-enabled').checked = Boolean(st.enabled);
      document.getElementById('turbo-host').value = st.host || '127.0.0.1';
      document.getElementById('turbo-port').value = st.port || 10919;
      document.getElementById('turbo-label').value = st.label || 'توربو فوق‌سریع';
      document.getElementById('turbo-exe').value = st.exePath || '';
      document.getElementById('turbo-autostart').checked = Boolean(st.autoStart);
      renderTurboStatus(st);
    } catch { /* ignore */ }
  }

  async function loadSettings() {
    try {
      const me = await api('/api/auth/me');
      document.getElementById('pw-user').value = me.username || 'admin';
      document.getElementById('pw-current').value = '';
      document.getElementById('pw-new').value = '';
      document.getElementById('pw-confirm').value = '';
      document.getElementById('pass-result-box').classList.add('hidden');
    } catch (err) {
      toast(err.message, true);
    }
  }

  function updateRialPreviews() {
    const ppg = Number(document.getElementById('tg-price-gb')?.value || 0);
    const ppgEl = document.getElementById('tg-price-gb-toman');
    if (ppgEl) ppgEl.textContent = formatToman(ppg);

    const plPrice = Number(document.getElementById('pl-price')?.value || 0);
    const plEl = document.getElementById('pl-price-toman');
    if (plEl) plEl.textContent = formatToman(plPrice);
  }

  function renderTelegramStatus(st) {
    const badge = document.getElementById('tg-status-badge');
    const alertBox = document.getElementById('tg-status-alert');
    const meta = document.getElementById('tg-runtime-meta');
    if (!badge || !st) return;

    if (st.connected) {
      badge.className = 'badge badge-ok';
      badge.textContent = `متصل (@${st.botUsername || 'bot'})`;
      alertBox.className = 'alert alert-ok';
      alertBox.textContent = `ربات تلگرام @${st.botUsername} فعال و متصل است (مسیر: ${st.lastRoute || 'شبکه خروجی پنل'}).`;
      alertBox.classList.remove('hidden');
    } else if (st.running) {
      badge.className = 'badge badge-warn';
      badge.textContent = 'در حال اتصال...';
      alertBox.className = 'alert alert-warn';
      alertBox.textContent = st.lastError
        ? `تلاش برای اتصال خودکار به تلگرام... (${st.lastError})`
        : 'در حال برقراری اتصال به سرورهای تلگرام...';
      alertBox.classList.remove('hidden');
    } else {
      badge.className = 'badge badge-muted';
      badge.textContent = 'متوقف';
      if (st.lastError && st.hasToken) {
        alertBox.className = 'alert alert-danger';
        alertBox.textContent = st.lastError;
        alertBox.classList.remove('hidden');
      } else {
        alertBox.classList.add('hidden');
      }
    }

    if (meta) {
      meta.textContent = `آیدی ربات: ${st.botUsername ? '@' + st.botUsername : '—'}  |  مسیر: ${st.lastRoute || '—'}  |  کاربران: ${st.botUsersCount || 0}  |  فیش در انتظار: ${st.pendingOrders || 0}`;
    }
    const linkWrap = document.getElementById('tg-bot-link-wrap');
    const openLink = document.getElementById('tg-bot-open-link');
    if (linkWrap && openLink) {
      if (st.botUsername) {
        openLink.href = `https://t.me/${st.botUsername}`;
        openLink.textContent = `باز کردن @${st.botUsername} در تلگرام`;
        linkWrap.classList.remove('hidden');
      } else {
        linkWrap.classList.add('hidden');
      }
    }
    const diag = document.getElementById('tg-diag-box');
    if (diag) {
      const lines = Array.isArray(st.logs) ? st.logs.slice(-6) : [];
      if (lines.length) {
        diag.textContent = lines.join('\n');
        diag.classList.remove('hidden');
      } else {
        diag.classList.add('hidden');
      }
    }
    updatePendingBadge(st.pendingOrders || 0);
  }

  function renderTgAdmins(admins = []) {
    const wrap = document.getElementById('tg-admins-list');
    if (!wrap) return;
    if (!admins.length) {
      wrap.innerHTML = '<div class="mini-empty">هنوز ادمین تلگرامی ثبت نشده است. یوزرنیم تلگرام خود را بالا اضافه کنید تا فیش‌ها برایتان ارسال شود.</div>';
      return;
    }
    wrap.innerHTML = admins.map((a) => `
      <div class="mini-row">
        <div>
          <div style="font-weight:700;" class="mono">@${esc(a.username)} ${a.label ? `<span style="font-family:inherit; font-weight:400;" class="card-sub">(${esc(a.label)})</span>` : ''}</div>
          <div class="card-sub">${a.chat_id ? '✅ متصل و آماده دریافت فیش (چت‌آیدی ثبت شد)' : '⏳ پس از زدن /start در ربات، خودکار متصل می‌شود'}</div>
        </div>
        <button type="button" class="btn btn-xs btn-danger" data-del-tg-adm="${a.id}">حذف</button>
      </div>
    `).join('');
  }

  function renderTgPlans(plans = []) {
    const tbody = document.getElementById('tg-plans-tbody');
    if (!tbody) return;
    if (!plans.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="empty-state">هنوز پلن فروشی اضافه نشده است. از فرم بالا پلن‌های حجمی خود را اضافه کنید.</td></tr>';
      return;
    }
    tbody.innerHTML = plans.map((p) => {
      const vol = p.gb > 0 ? `${p.gb} GB` : 'نامحدود';
      const dur = p.days > 0 ? `${p.days} روز` : 'نامحدود';
      const lim = p.limit_ip > 0 ? `${p.limit_ip} کاربر` : '∞';
      return `
        <tr>
          <td>
            <div style="font-weight:700;">${esc(p.name)}</div>
            <div class="card-sub">${esc(p.inbound_remark || '')}${p.description ? ' · ' + esc(p.description) : ''}</div>
          </td>
          <td>${p.group_name ? `<span class="badge badge-violet">📂 ${esc(p.group_name)}</span>` : '<span class="badge badge-muted">عمومی</span>'}</td>
          <td class="mono" style="font-size:12px;">${esc(vol)} / ${esc(dur)} / ${esc(lim)}</td>
          <td>
            <div class="mono" style="font-weight:700; color:var(--accent);">${esc(formatRial(p.price_rial))}</div>
            <div class="card-sub">${esc(formatToman(p.price_rial))}</div>
          </td>
          <td><span class="badge ${p.enabled ? 'badge-ok' : 'badge-muted'}">${p.enabled ? 'فعال' : 'غیرفعال'}</span></td>
          <td>
            <div class="actions-cell">
              <button type="button" class="btn btn-xs" data-plan-toggle="${p.id}">${p.enabled ? 'خاموش' : 'روشن'}</button>
              <button type="button" class="btn btn-xs btn-danger" data-plan-del="${p.id}">حذف</button>
            </div>
          </td>
        </tr>
      `;
    }).join('');
  }

  async function loadTelegramSettings() {
    try {
      const data = await api('/api/telegram/config');
      state.tgData = data;
      const cfg = data.config || {};
      document.getElementById('tg-token').value = cfg.tg_bot_token || '';
      document.getElementById('tg-use-proxy').checked = cfg.tg_use_proxy !== false;
      document.getElementById('tg-enabled').checked = Boolean(cfg.tg_enabled);
      document.getElementById('tg-card-num').value = cfg.tg_card_number || '';
      document.getElementById('tg-card-holder').value = cfg.tg_card_holder || '';
      document.getElementById('tg-price-gb').value = cfg.tg_price_per_gb_rial ?? 50000;
      document.getElementById('tg-support').value = cfg.tg_support_username || '';
      document.getElementById('tg-channel').value = cfg.tg_channel_url || '';
      document.getElementById('tg-welcome').value = cfg.tg_welcome_text || '';
      document.getElementById('tg-guide').value = cfg.tg_guide_text || '';

      populateInboundSelect('pl-inbound', state.inbounds[0]?.id || null);
      populateGroupSelect('pl-group', null, 'بدون زیرشاخه (سایر پلن‌ها)');
      renderTelegramStatus(data.status);
      renderTgAdmins(data.admins || []);
      renderTgPlans(data.plans || []);
      updateRialPreviews();
    } catch (err) {
      toast(err.message, true);
    }
  }

  // ── Accounting & Receipts ────────────────────────────────────────────────

  async function loadAccounting() {
    try {
      const data = await api(`/api/accounting?type=${encodeURIComponent(state.accFilter)}`);
      state.accData = data;
      renderAccounting(data);
    } catch (err) {
      toast(err.message, true);
    }
  }

  function renderAccounting(data) {
    const s = data.summary || {};
    document.getElementById('btn-export-csv').href = `${BASE}/api/accounting/export.csv`;
    document.getElementById('acc-kpi-income').textContent = formatRial(s.totalIncomeRial);
    document.getElementById('acc-kpi-income-sub').textContent = `${formatToman(s.totalIncomeRial)} · فروش ربات: ${formatRial(s.botSalesRial)}`;
    document.getElementById('acc-kpi-today').textContent = formatRial(s.todayIncomeRial);
    document.getElementById('acc-kpi-month').textContent = `این ماه: ${formatRial(s.monthIncomeRial)}`;
    document.getElementById('acc-kpi-expense').textContent = formatRial(s.totalExpenseRial);
    document.getElementById('acc-kpi-orders').textContent = `سفارش‌ها: ✅ ${s.ordersApproved || 0} | ⏳ ${s.ordersPending || 0} | ❌ ${s.ordersRejected || 0}`;
    document.getElementById('acc-kpi-profit').textContent = formatRial(s.netProfitRial);
    document.getElementById('acc-kpi-profit-sub').textContent = formatToman(s.netProfitRial);
    updatePendingBadge(s.ordersPending || 0);

    // Pending receipts queue
    const pendingEl = document.getElementById('pending-orders-list');
    const pending = data.pendingOrders || [];
    if (!pending.length) {
      pendingEl.innerHTML = '<div class="mini-empty">هیچ فیش در انتظار تاییدی وجود ندارد.</div>';
    } else {
      pendingEl.innerHTML = pending.map((o) => {
        const who = o.tg_username ? `@${o.tg_username}` : (o.tg_name || o.chat_id);
        const dt = new Date(o.created_at).toLocaleString('fa-IR');
        return `
          <div class="receipt-card">
            <div class="receipt-info">
              <div style="font-weight:700;">
                <span class="badge badge-warn mono">${esc(o.order_code)}</span>
                ${esc(o.plan_name)} — <span style="color:var(--accent);">${esc(formatRial(o.amount_rial))}</span>
                ${o.group_name ? `<span class="badge badge-violet">📂 ${esc(o.group_name)}</span>` : ''}
              </div>
              <div class="card-sub">
                مشتری: <strong class="mono">${esc(who)}</strong> | حجم: ${o.gb > 0 ? o.gb + ' GB' : 'نامحدود'} / ${o.days} روز / ${o.limit_ip || '∞'} کاربر | زمان: ${esc(dt)}
              </div>
              ${o.receipt_text ? `<div class="card-sub">متن/کد پیگیری: <strong>${esc(o.receipt_text)}</strong></div>` : ''}
            </div>
            <div class="actions-cell">
              <button class="btn btn-sm btn-glow" data-ord-approve="${o.id}">تایید و ساخت خودکار</button>
              <button class="btn btn-sm btn-danger" data-ord-reject="${o.id}">رد سفارش</button>
            </div>
          </div>
        `;
      }).join('');
    }

    // Ledger table
    const tbody = document.getElementById('acc-tbody');
    const entries = data.entries || [];
    if (!entries.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="empty-state">هنوز هیچ تراکنش مالی ثبت نشده است.</td></tr>';
      return;
    }
    const catMap = {
      bot_sale: 'فروش ربات',
      renew: 'تمدید ربات',
      manual_sale: 'فروش دستی',
      server_cost: 'هزینه سرور',
      refund: 'بازگشت وجه',
      other: 'سایر',
    };
    tbody.innerHTML = entries.map((e) => `
      <tr>
        <td style="font-size:12px;">${esc(new Date(e.created_at).toLocaleString('fa-IR'))}</td>
        <td>
          <span class="badge ${e.type === 'income' ? 'badge-ok' : 'badge-danger'}">
            ${e.type === 'income' ? 'درآمد' : 'هزینه'} · ${esc(catMap[e.category] || e.category)}
          </span>
        </td>
        <td>
          <div style="font-weight:600;">${esc(e.title)}</div>
          ${e.note ? `<div class="card-sub">${esc(e.note)}</div>` : ''}
        </td>
        <td class="mono">${e.tg_username ? '@' + esc(e.tg_username) : '—'}</td>
        <td>
          <div class="mono" style="font-weight:700; color:${e.type === 'income' ? 'var(--accent)' : 'var(--danger)'};">
            ${e.type === 'income' ? '+' : '-'}${esc(formatRial(e.amount_rial))}
          </div>
          <div class="card-sub">${esc(formatToman(e.amount_rial))}</div>
        </td>
        <td>${esc(e.created_by || 'سیستم')}</td>
        <td><button class="btn btn-xs btn-danger" data-acc-del="${e.id}">حذف</button></td>
      </tr>
    `).join('');
  }

  // ── Event Wiring ─────────────────────────────────────────────────────────

  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.nav));
  });

  document.getElementById('mobile-menu-btn').addEventListener('click', () => {
    document.getElementById('sidebar').classList.toggle('open');
  });

  document.getElementById('theme-toggle').addEventListener('click', () => {
    const isLight = document.documentElement.getAttribute('data-theme') === 'light';
    if (isLight) {
      document.documentElement.removeAttribute('data-theme');
      localStorage.setItem('lx_theme', 'dark');
    } else {
      document.documentElement.setAttribute('data-theme', 'light');
      localStorage.setItem('lx_theme', 'light');
    }
  });

  document.getElementById('logout-btn').addEventListener('click', async () => {
    try { await api('/api/auth/logout', { method: 'POST', body: {} }); } catch { /* ignore */ }
    if (IS_REMOTE) {
      sessionStorage.removeItem('lx_session_token');
      sessionStorage.removeItem('lx_csrf_token');
      window.location.href = './index.html';
    } else {
      window.location.href = `${BASE}/`;
    }
  });

  document.getElementById('refresh-dashboard').addEventListener('click', loadOverview);
  document.getElementById('copy-panel-url').addEventListener('click', () => {
    const u = document.getElementById('dash-panel-url').textContent;
    if (u && u !== '—') copyText(u, 'آدرس پنل');
  });

  document.getElementById('quick-add-client').addEventListener('click', async () => {
    await Promise.all([loadInbounds(), loadGroups()]);
    openClientModal(null);
  });
  document.getElementById('quick-bulk-clients').addEventListener('click', openBulkModal);

  document.getElementById('dash-blocked-list').addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-unblock-ip]');
    if (!btn) return;
    try {
      await api('/api/online/unblock', { method: 'POST', body: { ip: btn.dataset.unblockIp } });
      toast(`آی‌پی ${btn.dataset.unblockIp} آزاد شد.`);
      loadOverview();
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById('btn-unblock-all').addEventListener('click', async () => {
    try {
      await api('/api/online/unblock', { method: 'POST', body: { ip: '' } });
      toast('تمام IPهای مسدودشده آزاد شدند.');
      loadOverview();
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById('dash-expiring-list').addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-quick-renew]');
    if (!btn) return;
    try {
      await api(`/api/clients/${btn.dataset.quickRenew}/renew`, { method: 'POST', body: { days: 30, resetTraffic: true } });
      toast('اشتراک ۳۰ روز تمدید و حجم آن شارژ شد.');
      loadOverview();
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.querySelectorAll('[data-engine-act]').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const map = { 'pool-rotate': '/api/pool/rotate', 'core-reload': '/api/core/reload' };
      btn.disabled = true;
      try {
        await api(map[btn.dataset.engineAct], { method: 'POST', body: {} });
        toast('عملیات با موفقیت انجام شد.');
        loadOverview();
      } catch (err) {
        toast(err.message, true);
      } finally {
        btn.disabled = false;
      }
    });
  });

  document.querySelectorAll('[data-close-modal]').forEach((b) => {
    b.addEventListener('click', () => closeModal(b.dataset.closeModal));
  });
  document.querySelectorAll('.modal-backdrop').forEach((bg) => {
    bg.addEventListener('click', (e) => { if (e.target === bg) closeModal(bg.id); });
  });

  document.querySelectorAll('[data-preset-target]').forEach((row) => {
    row.addEventListener('click', (e) => {
      const btn = e.target.closest('.chip');
      if (!btn) return;
      document.getElementById(row.dataset.presetTarget).value = btn.dataset.val;
    });
  });

  // Clients & Groups
  document.getElementById('btn-new-client').addEventListener('click', async () => {
    await Promise.all([loadInbounds(), loadGroups()]);
    openClientModal(null);
  });
  document.getElementById('btn-add-in-active-group').addEventListener('click', async () => {
    await Promise.all([loadInbounds(), loadGroups()]);
    openClientModal(null, state.activeGroupId !== 'all' ? Number(state.activeGroupId) : null);
  });
  document.getElementById('btn-new-group').addEventListener('click', async () => {
    await loadInbounds();
    const sel = document.getElementById('grp-inbound');
    sel.innerHTML = '<option value="">بدون ورودی پیش‌فرض</option>' +
      state.inbounds.map((ib) => `<option value="${ib.id}">${esc(ib.remark)} (:${ib.port})</option>`).join('');
    document.getElementById('grp-name').value = '';
    document.getElementById('grp-desc').value = '';
    document.getElementById('grp-show-bot').checked = true;
    openModal('modal-group');
  });

  document.getElementById('group-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/groups', {
        method: 'POST',
        body: {
          name: document.getElementById('grp-name').value.trim(),
          description: document.getElementById('grp-desc').value.trim(),
          default_inbound_id: document.getElementById('grp-inbound').value || null,
          show_in_bot: document.getElementById('grp-show-bot').checked,
        },
      });
      closeModal('modal-group');
      toast('گروه / زیرشاخه جدید ساخته شد.');
      await loadGroups();
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById('groups-strip').addEventListener('click', async (e) => {
    const delBtn = e.target.closest('[data-del-grp]');
    if (delBtn) {
      e.stopPropagation();
      const gid = Number(delBtn.dataset.delGrp);
      if (!confirm('این گروه حذف شود؟ (کاربران آن حذف نمی‌شوند و به حالت عمومی منتقل می‌شوند)')) return;
      try {
        await api(`/api/groups/${gid}`, { method: 'DELETE' });
        if (String(state.activeGroupId) === String(gid)) state.activeGroupId = 'all';
        toast('گروه حذف شد.');
        await Promise.all([loadGroups(), loadClients()]);
      } catch (err) {
        toast(err.message, true);
      }
      return;
    }
    const pill = e.target.closest('[data-select-grp]');
    if (!pill) return;
    state.activeGroupId = pill.dataset.selectGrp;
    renderClients();
  });

  document.getElementById('btn-bulk-clients').addEventListener('click', openBulkModal);

  document.getElementById('client-search').addEventListener('input', (e) => {
    state.clientSearch = e.target.value;
    renderClients();
  });

  document.getElementById('client-filters').addEventListener('click', (e) => {
    const chip = e.target.closest('.chip');
    if (!chip) return;
    state.clientFilter = chip.dataset.filter;
    document.querySelectorAll('#client-filters .chip').forEach((c) => c.classList.toggle('active', c === chip));
    renderClients();
  });

  document.getElementById('clients-tbody').addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-cl-act]');
    if (!btn) return;
    const id = Number(btn.dataset.id);
    const act = btn.dataset.clAct;
    const client = state.clients.find((c) => c.id === id);
    if (!client) return;

    try {
      if (act === 'share') {
        openShareModal(client);
      } else if (act === 'renew') {
        await api(`/api/clients/${id}/renew`, { method: 'POST', body: { days: 30, resetTraffic: true } });
        toast(`اشتراک «${client.name}» ۳۰ روز تمدید و حجمش ریست شد.`);
        loadClients();
      } else if (act === 'edit') {
        await Promise.all([loadInbounds(), loadGroups()]);
        openClientModal(client);
      } else if (act === 'toggle') {
        await api(`/api/clients/${id}`, { method: 'PUT', body: { enabled: !client.enabled } });
        toast(client.enabled ? 'مشتری غیرفعال شد.' : 'مشتری فعال شد.');
        loadClients();
      } else if (act === 'delete') {
        if (!confirm(`آیا از حذف مشتری «${client.name}» مطمئن هستید؟`)) return;
        await api(`/api/clients/${id}`, { method: 'DELETE' });
        toast('مشتری حذف شد.');
        loadClients();
      }
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById('client-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const id = document.getElementById('cl-id').value;
    const gb = Math.max(0, Number(document.getElementById('cl-gb').value || 0));
    const days = Math.max(0, Number(document.getElementById('cl-days').value || 0));
    const limitIp = Math.max(0, Math.round(Number(document.getElementById('cl-limit-ip').value || 0)));
    const payload = {
      name: document.getElementById('cl-name').value.trim(),
      inbound_id: Number(document.getElementById('cl-inbound').value),
      group_id: document.getElementById('cl-group').value ? Number(document.getElementById('cl-group').value) : null,
      total_bytes: gb > 0 ? Math.round(gb * (1024 ** 3)) : 0,
      expiry_time: days > 0 ? Date.now() + Math.round(days * 24 * 60 * 60 * 1000) : 0,
      limit_ip: limitIp,
      note: document.getElementById('cl-note').value.trim(),
      enabled: true,
    };
    try {
      const res = id
        ? await api(`/api/clients/${id}`, { method: 'PUT', body: payload })
        : await api('/api/clients', { method: 'POST', body: payload });
      closeModal('modal-client');
      toast(id ? 'تغییرات ذخیره شد.' : 'مشتری ساخته شد.');
      await Promise.all([loadGroups(), loadClients()]);
      if (!id && res.client) openShareModal(res.client);
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById('bulk-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const gb = Math.max(0, Number(document.getElementById('bk-gb').value || 0));
    const days = Math.max(0, Number(document.getElementById('bk-days').value || 0));
    const payload = {
      prefix: document.getElementById('bk-prefix').value.trim() || 'VIP',
      count: Number(document.getElementById('bk-count').value || 5),
      inbound_id: Number(document.getElementById('bk-inbound').value),
      group_id: document.getElementById('bk-group').value ? Number(document.getElementById('bk-group').value) : null,
      total_bytes: gb > 0 ? Math.round(gb * (1024 ** 3)) : 0,
      expiry_time: days > 0 ? Date.now() + Math.round(days * 24 * 60 * 60 * 1000) : 0,
      limit_ip: Math.max(0, Math.round(Number(document.getElementById('bk-limit-ip').value || 0))),
    };
    try {
      const res = await api('/api/clients/bulk', { method: 'POST', body: payload });
      const lines = (res.clients || []).map((c) => `${c.name}: ${c.subUrl}`).join('\n');
      state.lastBulkText = lines;
      document.getElementById('bulk-result-box').textContent = lines;
      document.getElementById('bulk-result-wrap').classList.remove('hidden');
      document.getElementById('btn-copy-bulk').classList.remove('hidden');
      toast(`${res.clients.length} اشتراک به‌صورت گروهی ساخته شد.`);
      if (state.view === 'clients') loadClients();
      else loadOverview();
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById('btn-copy-bulk').addEventListener('click', () => {
    if (state.lastBulkText) copyText(state.lastBulkText, 'لیست لینک‌های اشتراک');
  });

  document.getElementById('share-locations').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-copy-loc]');
    if (!btn || !state.shareClient) return;
    const locs = state.shareClient.locationConfigs || [];
    const item = locs[Number(btn.dataset.copyLoc)];
    if (item?.link) copyText(item.link, item.location || 'کانفیگ');
  });
  document.getElementById('btn-copy-sub').addEventListener('click', () => {
    if (state.shareClient?.subUrl) copyText(state.shareClient.subUrl, 'لینک اشتراک');
  });
  document.getElementById('btn-copy-msg').addEventListener('click', () => {
    if (state.shareClient) copyText(buildCustomerMessage(state.shareClient), 'پیام آماده برای مشتری');
  });

  // Inbounds
  document.getElementById('btn-new-inbound').addEventListener('click', () => openInboundModal(null));
  document.getElementById('ib-network').addEventListener('change', syncInboundFormVisibility);
  document.getElementById('ib-security').addEventListener('change', syncInboundFormVisibility);

  document.getElementById('btn-gen-reality').addEventListener('click', async () => {
    try {
      const k = await api('/api/inbounds/gen-reality', { method: 'POST', body: {} });
      document.getElementById('ib-r-pub').value = k.publicKey;
      document.getElementById('ib-r-priv').value = k.privateKey;
      document.getElementById('ib-r-sid').value = k.shortId;
      toast('کلید جدید X25519 تولید شد.');
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById('inbounds-tbody').addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-ib-act]');
    if (!btn) return;
    const act = btn.dataset.ibAct;
    const id = Number(btn.dataset.id);
    const ib = state.inbounds.find((x) => x.id === id);

    try {
      if (act === 'fw') {
        await api('/api/firewall/open', { method: 'POST', body: { port: Number(btn.dataset.port) } });
        toast(`پورت ${btn.dataset.port} در فایروال ویندوز باز شد.`);
      } else if (act === 'edit' && ib) {
        openInboundModal(ib);
      } else if (act === 'toggle' && ib) {
        await api(`/api/inbounds/${id}`, { method: 'PUT', body: { enabled: !ib.enabled } });
        toast(ib.enabled ? 'ورودی غیرفعال شد.' : 'ورودی فعال شد.');
        loadInbounds();
      } else if (act === 'delete' && ib) {
        if (!confirm(`با حذف ورودی «${ib.remark}»، تمام مشتریان متصل به آن نیز حذف می‌شوند. مطمئن هستید؟`)) return;
        await api(`/api/inbounds/${id}`, { method: 'DELETE' });
        toast('ورودی حذف شد.');
        loadInbounds();
      }
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById('inbound-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const id = document.getElementById('ib-id').value;
    const net = document.getElementById('ib-network').value;
    const sec = document.getElementById('ib-security').value;
    const pVal = document.getElementById('ib-path').value.trim();
    const stream = {};
    if (net === 'ws') stream.wsPath = pVal || '/ws';
    if (net === 'grpc') stream.grpcServiceName = pVal || 'grpc';
    if (net === 'xhttp') stream.xhttpPath = pVal || '/xhttp';
    if (sec === 'tls') stream.sni = document.getElementById('ib-sni').value.trim();
    if (sec === 'reality') {
      stream.realityDest = document.getElementById('ib-r-dest').value.trim() || 'www.microsoft.com:443';
      stream.realityServerNames = [document.getElementById('ib-r-sni').value.trim() || 'www.microsoft.com'];
      stream.realityPublicKey = document.getElementById('ib-r-pub').value.trim();
      stream.realityPrivateKey = document.getElementById('ib-r-priv').value.trim();
      stream.realityShortId = document.getElementById('ib-r-sid').value.trim();
    }

    const payload = {
      remark: document.getElementById('ib-remark').value.trim(),
      port: Number(document.getElementById('ib-port').value),
      protocol: document.getElementById('ib-protocol').value,
      network: net,
      security: sec,
      stream,
    };
    try {
      if (id) await api(`/api/inbounds/${id}`, { method: 'PUT', body: payload });
      else await api('/api/inbounds', { method: 'POST', body: payload });
      closeModal('modal-inbound');
      toast('ورودی ذخیره و در هسته اعمال شد.');
      loadInbounds();
    } catch (err) {
      toast(err.message, true);
    }
  });

  // Settings Category Tabs
  document.getElementById('settings-cat-tabs').addEventListener('click', (e) => {
    const tab = e.target.closest('[data-scat]');
    if (tab) switchSettingsCat(tab.dataset.scat);
  });

  // Telegram Bot Settings Events
  document.getElementById('tg-price-gb').addEventListener('input', updateRialPreviews);
  document.getElementById('pl-price').addEventListener('input', updateRialPreviews);
  document.getElementById('btn-calc-plan-price').addEventListener('click', () => {
    const gb = Number(document.getElementById('pl-gb').value || 0);
    const ppg = Number(document.getElementById('tg-price-gb').value || 0);
    document.getElementById('pl-price').value = Math.max(0, Math.round(gb * ppg));
    updateRialPreviews();
    toast('قیمت پلن بر اساس نرخ ریالی هر گیگ محاسبه شد.');
  });

  document.getElementById('tg-token-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = document.getElementById('tg-save-connect-btn');
    const token = document.getElementById('tg-token').value.trim();
    if (!token) {
      toast('ابتدا توکن BotFather را وارد کنید.', true);
      return;
    }
    btn.disabled = true;
    const prevTxt = btn.textContent;
    btn.textContent = 'در حال اتصال به تلگرام...';
    try {
      document.getElementById('tg-enabled').checked = true;
      const r = await api('/api/telegram/start', {
        method: 'POST',
        body: {
          tg_bot_token: token,
          tg_use_proxy: document.getElementById('tg-use-proxy').checked,
        },
      });
      if (r.status) renderTelegramStatus(r.status);
      if (r.connected && r.status?.botUsername) {
        toast(`ربات @${r.status.botUsername} با موفقیت متصل شد! (${r.route || ''})`);
      } else {
        toast(r.connectError || 'توکن ذخیره شد — تلاش خودکار برای اتصال به تلگرام ادامه دارد.', true);
      }
    } catch (err) {
      toast(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = prevTxt;
    }
  });

  document.getElementById('tg-test-btn').addEventListener('click', async () => {
    const btn = document.getElementById('tg-test-btn');
    const token = document.getElementById('tg-token').value.trim();
    if (!token) {
      toast('ابتدا توکن BotFather را وارد کنید.', true);
      return;
    }
    btn.disabled = true;
    const prevTxt = btn.textContent;
    btn.textContent = 'در حال تست...';
    try {
      const r = await api('/api/telegram/test', {
        method: 'POST',
        body: {
          tg_bot_token: token,
          tg_use_proxy: document.getElementById('tg-use-proxy').checked,
        },
      });
      if (r.status) renderTelegramStatus(r.status);
      toast(`اتصال موفق! ربات @${r.bot?.username} پاسخ داد (${r.ms}ms از مسیر ${r.route})`);
    } catch (err) {
      toast(`تست ناموفق: ${err.message}`, true);
    } finally {
      btn.disabled = false;
      btn.textContent = prevTxt;
    }
  });

  document.getElementById('tg-stop-btn').addEventListener('click', async () => {
    try {
      const r = await api('/api/telegram/stop', { method: 'POST', body: {} });
      document.getElementById('tg-enabled').checked = false;
      if (r.status) renderTelegramStatus(r.status);
      toast('ربات تلگرام متوقف شد.');
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById('tg-broadcast-btn').addEventListener('click', async () => {
    const msg = prompt('متن پیام همگانی که برای تمام کاربران ربات ارسال شود را بنویسید:');
    if (!msg || !msg.trim()) return;
    try {
      toast('در حال ارسال پیام همگانی...');
      const r = await api('/api/telegram/broadcast', { method: 'POST', body: { message: msg.trim() } });
      toast(`پیام همگانی ارسال شد: ${r.sent} موفق از ${r.total} کاربر.`);
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById('tg-shop-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      await api('/api/telegram/config', {
        method: 'PUT',
        body: {
          tg_card_number: document.getElementById('tg-card-num').value.trim(),
          tg_card_holder: document.getElementById('tg-card-holder').value.trim(),
          tg_price_per_gb_rial: Number(document.getElementById('tg-price-gb').value || 0),
          tg_support_username: document.getElementById('tg-support').value.trim(),
          tg_channel_url: document.getElementById('tg-channel').value.trim(),
          tg_welcome_text: document.getElementById('tg-welcome').value,
          tg_guide_text: document.getElementById('tg-guide').value,
        },
      });
      toast('تنظیمات کارت‌به‌کارت، نرخ ریالی و متن‌های ربات ذخیره شد.');
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById('tg-admin-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const r = await api('/api/telegram/admins', {
        method: 'POST',
        body: {
          username: document.getElementById('tg-adm-user').value.trim(),
          label: document.getElementById('tg-adm-label').value.trim(),
        },
      });
      document.getElementById('tg-adm-user').value = '';
      document.getElementById('tg-adm-label').value = '';
      renderTgAdmins(r.admins || []);
      toast('ادمین تلگرام اضافه شد! کافیست این یوزرنیم در ربات /start بزند.');
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById('tg-admins-list').addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-del-tg-adm]');
    if (!btn) return;
    try {
      const r = await api(`/api/telegram/admins/${btn.dataset.delTgAdm}`, { method: 'DELETE' });
      renderTgAdmins(r.admins || []);
      toast('ادمین حذف شد.');
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById('tg-plan-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const r = await api('/api/telegram/plans', {
        method: 'POST',
        body: {
          name: document.getElementById('pl-name').value.trim(),
          group_id: document.getElementById('pl-group').value ? Number(document.getElementById('pl-group').value) : null,
          inbound_id: Number(document.getElementById('pl-inbound').value),
          description: document.getElementById('pl-desc').value.trim(),
          gb: Number(document.getElementById('pl-gb').value || 0),
          days: Number(document.getElementById('pl-days').value || 30),
          limit_ip: Number(document.getElementById('pl-limit-ip').value || 1),
          price_rial: Number(document.getElementById('pl-price').value || 0),
          enabled: true,
        },
      });
      document.getElementById('pl-name').value = '';
      document.getElementById('pl-desc').value = '';
      renderTgPlans(r.plans || []);
      toast('پلن فروش جدید به ربات تلگرام اضافه شد.');
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById('tg-plans-tbody').addEventListener('click', async (e) => {
    const tog = e.target.closest('[data-plan-toggle]');
    if (tog) {
      const id = Number(tog.dataset.planToggle);
      const cur = (state.tgData?.plans || []).find((x) => x.id === id);
      try {
        const r = await api(`/api/telegram/plans/${id}`, { method: 'PUT', body: { enabled: cur ? !cur.enabled : true } });
        if (state.tgData) state.tgData.plans = r.plans || [];
        renderTgPlans(r.plans || []);
      } catch (err) {
        toast(err.message, true);
      }
      return;
    }
    const del = e.target.closest('[data-plan-del]');
    if (del) {
      if (!confirm('این پلن از لیست فروش ربات حذف شود؟')) return;
      try {
        const r = await api(`/api/telegram/plans/${del.dataset.planDel}`, { method: 'DELETE' });
        if (state.tgData) state.tgData.plans = r.plans || [];
        renderTgPlans(r.plans || []);
        toast('پلن حذف شد.');
      } catch (err) {
        toast(err.message, true);
      }
    }
  });

  // Accounting & Receipts Events
  document.getElementById('btn-refresh-acc').addEventListener('click', loadAccounting);
  document.getElementById('btn-new-acc-entry').addEventListener('click', () => {
    document.getElementById('acc-type').value = 'income';
    document.getElementById('acc-amount').value = '';
    document.getElementById('acc-title').value = '';
    document.getElementById('acc-note').value = '';
    openModal('modal-acc');
  });

  document.getElementById('acc-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const t = document.getElementById('acc-type').value;
    try {
      await api('/api/accounting/entries', {
        method: 'POST',
        body: {
          type: t,
          category: t === 'expense' ? 'server_cost' : 'manual_sale',
          amount_rial: Number(document.getElementById('acc-amount').value || 0),
          title: document.getElementById('acc-title').value.trim(),
          note: document.getElementById('acc-note').value.trim(),
        },
      });
      closeModal('modal-acc');
      toast('تراکنش در دفتر کل حسابداری ثبت شد.');
      loadAccounting();
    } catch (err) {
      toast(err.message, true);
    }
  });

  document.getElementById('acc-type-filters').addEventListener('click', (e) => {
    const chip = e.target.closest('[data-acc-filter]');
    if (!chip) return;
    state.accFilter = chip.dataset.accFilter;
    document.querySelectorAll('#acc-type-filters .chip').forEach((c) => c.classList.toggle('active', c === chip));
    loadAccounting();
  });

  document.getElementById('pending-orders-list').addEventListener('click', async (e) => {
    const appBtn = e.target.closest('[data-ord-approve]');
    if (appBtn) {
      appBtn.disabled = true;
      try {
        const r = await api(`/api/telegram/orders/${appBtn.dataset.ordApprove}/approve`, { method: 'POST', body: {} });
        toast(`تایید شد! اشتراک «${r.client?.name}» ساخته و در حسابداری ثبت شد.`);
        loadAccounting();
      } catch (err) {
        toast(err.message, true);
        appBtn.disabled = false;
      }
      return;
    }
    const rejBtn = e.target.closest('[data-ord-reject]');
    if (rejBtn) {
      const reason = prompt('دلیل رد سفارش (اختیاری):', '') ?? '';
      try {
        await api(`/api/telegram/orders/${rejBtn.dataset.ordReject}/reject`, { method: 'POST', body: { reason } });
        toast('سفارش رد شد و به مشتری اطلاع داده شد.');
        loadAccounting();
      } catch (err) {
        toast(err.message, true);
      }
    }
  });

  document.getElementById('acc-tbody').addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-acc-del]');
    if (!btn) return;
    if (!confirm('این تراکنش از دفتر کل حذف شود؟')) return;
    try {
      await api(`/api/accounting/entries/${btn.dataset.accDel}`, { method: 'DELETE' });
      toast('تراکنش حذف شد.');
      loadAccounting();
    } catch (err) {
      toast(err.message, true);
    }
  });

  // CrimsonX Turbo Engine Events
  document.getElementById('turbo-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const btn = document.getElementById('btn-turbo-save');
    btn.disabled = true;
    const prev = btn.textContent;
    btn.textContent = 'در حال اعمال در هسته...';
    try {
      const r = await api('/api/turbo/settings', {
        method: 'PUT',
        body: {
          enabled: document.getElementById('turbo-enabled').checked,
          host: document.getElementById('turbo-host').value.trim(),
          port: Number(document.getElementById('turbo-port').value || 10919),
          label: document.getElementById('turbo-label').value.trim(),
          exePath: document.getElementById('turbo-exe').value.trim(),
          autoStart: document.getElementById('turbo-autostart').checked,
        },
      });
      renderTurboStatus(r.status);
      toast(r.status?.enabled ? 'موتور توربو CrimsonX فعال شد و به لینک ساب تمام مشتریان اضافه گردید!' : 'تنظیمات توربو ذخیره شد.');
    } catch (err) {
      toast(err.message, true);
    } finally {
      btn.disabled = false;
      btn.textContent = prev;
    }
  });

  document.getElementById('btn-turbo-test').addEventListener('click', async () => {
    const btn = document.getElementById('btn-turbo-test');
    btn.disabled = true;
    const prev = btn.textContent;
    btn.textContent = 'در حال تست سرعت 2MB...';
    try {
      const r = await api('/api/turbo/test', {
        method: 'POST',
        body: {
          host: document.getElementById('turbo-host').value.trim(),
          port: Number(document.getElementById('turbo-port').value || 10919),
        },
      });
      if (r.status) renderTurboStatus(r.status);
      toast(`تست موفق! سرعت دانلود: ${r.mbps} Mbps · پینگ: ${r.latencyMs} ms`);
    } catch (err) {
      toast(`تست ناموفق: ${err.message}`, true);
    } finally {
      btn.disabled = false;
      btn.textContent = prev;
    }
  });

  document.getElementById('btn-turbo-launch').addEventListener('click', async () => {
    try {
      const r = await api('/api/turbo/launch', { method: 'POST', body: {} });
      if (r.status) renderTurboStatus(r.status);
      toast('برنامه CrimsonX اجرا شد. چند ثانیه بعد وضعیت اتصال خودکار به‌روز می‌شود.');
      setTimeout(() => loadTurboSettings(), 4000);
    } catch (err) {
      toast(err.message, true);
    }
  });

  // Settings (Password Change)
  document.getElementById('password-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const box = document.getElementById('pass-result-box');
    const newUser = document.getElementById('pw-user').value.trim();
    const currentPassword = document.getElementById('pw-current').value;
    const newPassword = document.getElementById('pw-new').value;
    const confirmPassword = document.getElementById('pw-confirm').value;

    box.classList.add('hidden');
    if (newPassword !== confirmPassword) {
      box.className = 'alert alert-danger';
      box.textContent = 'رمز عبور جدید و تکرار آن یکسان نیستند.';
      box.classList.remove('hidden');
      return;
    }

    const btn = document.getElementById('pw-submit-btn');
    btn.disabled = true;
    try {
      await api('/api/auth/change-password', {
        method: 'POST',
        body: { newUsername: newUser, currentPassword, newPassword },
      });
      box.className = 'alert alert-ok';
      box.textContent = 'رمز عبور با موفقیت تغییر یافت! در حال انتقال به صفحه ورود...';
      box.classList.remove('hidden');
      setTimeout(() => {
        if (IS_REMOTE) {
          sessionStorage.removeItem('lx_session_token');
          sessionStorage.removeItem('lx_csrf_token');
          window.location.href = './index.html';
        } else {
          window.location.href = `${BASE}/`;
        }
      }, 1300);
    } catch (err) {
      box.className = 'alert alert-danger';
      box.textContent = err.message;
      box.classList.remove('hidden');
    } finally {
      btn.disabled = false;
    }
  });

  // Boot
  (async function init() {
    try {
      const me = await api('/api/auth/me');
      document.getElementById('sidebar-username').textContent = me.username;
      if (me.features) applyFeatureFlags(me.features);
    } catch { /* redirects on 401 */ }
    connectSse();
    loadOverview();
  })();
})();
