'use strict';

(function () {
  const subId = document.querySelector('meta[name="vx-sub-id"]')?.content || '';
  const subPrefix = document.querySelector('meta[name="vx-sub-prefix"]')?.content || 'sub';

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

  function toast(msg) {
    const stack = document.getElementById('toast-stack');
    const el = document.createElement('div');
    el.className = 'toast';
    el.textContent = msg;
    stack.appendChild(el);
    setTimeout(() => el.remove(), 3200);
  }

  async function copy(text, label) {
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

  async function load() {
    const res = await fetch(`/${subPrefix}/${encodeURIComponent(subId)}/info`);
    const data = await res.json();
    if (!res.ok || !data.ok) {
      document.getElementById('sub-customer-name').textContent = 'اشتراک پیدا نشد';
      return;
    }

    document.getElementById('sub-brand-name').textContent = data.brandName || 'VortexX Pro';
    document.getElementById('sub-customer-name').textContent = data.customerName || 'کاربر';

    const statusMap = {
      active: ['اشتراک فعال', 'badge-ok'],
      expired: ['منقضی شده', 'badge-danger'],
      depleted: ['اتمام حجم', 'badge-warn'],
      disabled: ['غیرفعال', 'badge-muted'],
    };
    const [stTxt, stCls] = statusMap[data.status] || ['فعال', 'badge-ok'];
    const badge = document.getElementById('sub-status-badge');
    badge.className = `badge ${stCls}`;
    badge.textContent = stTxt;

    // Traffic gauge
    const used = data.usedBytes || 0;
    const total = data.totalBytes || 0;
    const pct = total > 0 ? Math.min(100, Math.round((used / total) * 100)) : 0;
    const circumference = 2 * Math.PI * 50;
    const ring = document.getElementById('gauge-ring');
    ring.style.strokeDasharray = `${circumference}`;
    ring.style.strokeDashoffset = `${circumference * (1 - (total > 0 ? pct / 100 : 0.08))}`;

    document.getElementById('sub-pct').textContent = total > 0 ? `${pct}%` : '∞';
    document.getElementById('sub-used').textContent = formatBytes(used);
    document.getElementById('sub-total').textContent = total > 0 ? formatBytes(total) : 'نامحدود';
    document.getElementById('sub-remaining').textContent = total > 0 ? formatBytes(Math.max(0, total - used)) : 'نامحدود';
    const limEl = document.getElementById('sub-limit-badge');
    if (limEl) {
      limEl.textContent = data.limitIp > 0 ? `تعداد کاربر هم‌زمان: ${data.limitIp} کاربر` : 'تعداد کاربر هم‌زمان: نامحدود';
    }

    // Expiry
    if (!data.expiryTime || data.expiryTime <= 0) {
      document.getElementById('sub-days-big').textContent = 'نامحدود';
      document.getElementById('sub-exp-date').textContent = 'بدون محدودیت زمانی';
    } else {
      const diff = data.expiryTime - Date.now();
      const dateFa = new Date(data.expiryTime).toLocaleDateString('fa-IR', { year: 'numeric', month: 'long', day: 'numeric' });
      if (diff <= 0) {
        document.getElementById('sub-days-big').textContent = 'منقضی شده';
        document.getElementById('sub-exp-date').textContent = `تاریخ انقضا: ${dateFa}`;
      } else {
        const days = Math.ceil(diff / (24 * 60 * 60 * 1000));
        document.getElementById('sub-days-big').textContent = `${days} روز باقی‌مانده`;
        document.getElementById('sub-exp-date').textContent = `تاریخ انقضا: ${dateFa}`;
      }
    }

    // Deep links & QR
    const subUrl = data.subUrl || window.location.href;
    const encSub = encodeURIComponent(subUrl);
    const encTitle = encodeURIComponent(`${data.brandName} - ${data.customerName}`);
    document.getElementById('btn-app-v2rayng').href = `v2rayng://install-sub?url=${encSub}&name=${encTitle}`;
    document.getElementById('btn-app-hiddify').href = `hiddify://import/${subUrl}#${encTitle}`;
    document.getElementById('btn-app-streisand').href = `streisand://import/${subUrl}`;

    document.getElementById('sub-copy-url').addEventListener('click', () => copy(subUrl, 'لینک اشتراک'));

    const qrWrap = document.getElementById('sub-qr');
    qrWrap.innerHTML = '';
    if (window.QRCode) {
      new window.QRCode(qrWrap, {
        text: subUrl,
        width: 144,
        height: 144,
        colorDark: '#0f172a',
        colorLight: '#ffffff',
        correctLevel: window.QRCode.CorrectLevel.M,
      });
    }

    // Individual configs
    const listEl = document.getElementById('sub-configs-list');
    if (!data.configs || !data.configs.length) {
      listEl.innerHTML = '<div class="empty-state">هیچ کانفیگ فعالی برای این اشتراک موجود نیست.</div>';
      return;
    }

    listEl.innerHTML = data.configs.map((cfg, idx) => `
      <div class="sub-cfg-item"${cfg.isTurbo ? ' style="border-color:rgba(245,158,11,0.55); background:linear-gradient(135deg, rgba(245,158,11,0.09), rgba(16,185,129,0.07));"' : ''}>
        <div>
          <div style="font-weight:700; display:flex; align-items:center; gap:8px; flex-wrap:wrap;">
            <span class="dot ${cfg.connected ? 'up' : 'warn'}"></span>
            <span>${esc(cfg.location || cfg.remark)}</span>
            ${cfg.isTurbo ? '<span class="badge badge-warn">⚡ بالاترین سرعت</span>' : ''}
          </div>
          <div class="chip-row" style="margin-top:5px;">
            <span class="badge badge-info mono">${esc(cfg.protocol)}</span>
            <span class="badge badge-muted mono">${esc(cfg.network)}</span>
            <span class="badge badge-ok mono">${esc(cfg.security)}</span>
            ${cfg.latencyMs ? `<span class="badge badge-violet mono">${cfg.latencyMs} ms</span>` : ''}
            ${cfg.speedMbps ? `<span class="badge badge-ok mono">${cfg.speedMbps} Mbps</span>` : ''}
          </div>
        </div>
        <button class="btn btn-sm ${cfg.isTurbo ? 'btn-glow' : 'btn-primary'}" data-copy-idx="${idx}">کپی کانفیگ</button>
      </div>
    `).join('');

    listEl.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-copy-idx]');
      if (!btn) return;
      const cfg = data.configs[Number(btn.dataset.copyIdx)];
      if (cfg?.link) copy(cfg.link, `کانفیگ ${cfg.remark}`);
    });
  }

  load().catch(() => {});
})();
