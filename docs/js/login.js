'use strict';

(function () {
  const savedTheme = localStorage.getItem('lx_theme');
  if (savedTheme === 'light') document.documentElement.setAttribute('data-theme', 'light');

  const isRemoteMode = document.querySelector('meta[name="lx-remote-mode"]')?.content === '1';
  const defaultApi = (document.querySelector('meta[name="lx-default-api"]')?.content || '').replace(/\/+$/, '');
  const localBase = (document.querySelector('meta[name="lx-base"]')?.content || '').replace(/\/+$/, '');

  const form = document.getElementById('login-form');
  const errBox = document.getElementById('login-error');
  const btn = document.getElementById('login-btn');
  const remoteField = document.getElementById('remote-url-field');
  const remoteInput = document.getElementById('remote-url');

  if (isRemoteMode && remoteField && remoteInput) {
    remoteField.classList.remove('hidden');
    remoteInput.required = true;
    remoteInput.value = localStorage.getItem('lx_remote_base') || defaultApi || '';
  }

  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    errBox.classList.add('hidden');
    btn.disabled = true;
    btn.textContent = 'در حال بررسی...';

    try {
      let apiBase = localBase;
      if (isRemoteMode) {
        apiBase = String(remoteInput?.value || '').trim().replace(/\/+$/, '');
        if (!/^https?:\/\/.+/.test(apiBase)) {
          errBox.textContent = 'آدرس سرور پنل (VPS) را کامل وارد کنید (مثلاً https://5.57.35.211:8000/SECRET_PATH).';
          errBox.classList.remove('hidden');
          btn.disabled = false;
          btn.textContent = 'ورود به پنل مدیریت';
          return;
        }
      }

      const username = document.getElementById('username').value.trim();
      const password = document.getElementById('password').value;
      const res = await fetch(`${apiBase}/api/auth/login`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        errBox.textContent = data.error || 'ورود ناموفق بود.';
        errBox.classList.remove('hidden');
        btn.disabled = false;
        btn.textContent = 'ورود به پنل مدیریت';
        return;
      }

      if (isRemoteMode) {
        if (!data.sessionToken) {
          errBox.textContent = 'دامنه این سایت در لیست مجاز CORS سرور VPS ثبت نشده است (allowed_origins را در سرور بررسی کنید).';
          errBox.classList.remove('hidden');
          btn.disabled = false;
          btn.textContent = 'ورود به پنل مدیریت';
          return;
        }
        localStorage.setItem('lx_remote_base', apiBase);
        sessionStorage.setItem('lx_session_token', data.sessionToken);
        sessionStorage.setItem('lx_csrf_token', data.csrfToken || '');
        window.location.href = './app.html';
      } else {
        window.location.href = `${localBase}/`;
      }
    } catch {
      errBox.textContent = isRemoteMode
        ? 'ارتباط با سرور VPS برقرار نشد. مطمئن شوید پنل روی VPS با HTTPS روشن است و دامنه شما در allowed_origins ثبت شده است.'
        : 'ارتباط با سرور پنل برقرار نشد.';
      errBox.classList.remove('hidden');
      btn.disabled = false;
      btn.textContent = 'ورود به پنل مدیریت';
    }
  });
})();
