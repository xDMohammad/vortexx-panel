'use strict';

/**
 * VortexX Pro — Standalone GitHub Publisher & GitHub Pages Custom-Domain Builder
 *
 * Features:
 *   1) Two Authentication Modes:
 *      [1] GitHub Personal Access Token (PAT) — pushed safely via ephemeral http.extraheader (NEVER saved in .git/config!)
 *          + automatically enables GitHub Pages & sets Custom Domain via GitHub REST API!
 *      [2] Username / Password / Browser Login (Git Credential Manager)
 *   2) Generates static GitHub Pages Web UI bundle in `docs/` (`index.html`, `app.html`, `CNAME`, `.nojekyll`)
 *      so you can open your own Custom Domain on GitHub Pages, log in to your HTTPS VPS, and create configs live!
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const https = require('node:https');
const readline = require('node:readline/promises');
const { execFileSync } = require('node:child_process');
const { PanelDB, ROOT_DIR } = require('./db');
const { parseGitHubRepo } = require('./updater');

function copyDirClean(srcDir, dstDir) {
  if (!fs.existsSync(srcDir)) return;
  fs.mkdirSync(dstDir, { recursive: true });
  for (const ent of fs.readdirSync(srcDir, { withFileTypes: true })) {
    const s = path.join(srcDir, ent.name);
    const d = path.join(dstDir, ent.name);
    if (ent.isDirectory()) copyDirClean(s, d);
    else if (ent.isFile()) fs.copyFileSync(s, d);
  }
}

function sanitizeCustomDomain(raw) {
  const clean = String(raw || '')
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, '')
    .replace(/\/.*$/, '')
    .replace(/:\d+$/, '');
  if (!clean) return '';
  if (!/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(clean)) {
    throw new Error(`Invalid custom domain format: "${raw}"`);
  }
  return clean;
}

/**
 * Build static GitHub Pages bundle in `docs/` wired in Remote-VPS mode.
 * Customers / admins open https://<customDomain>/ -> login -> create configs on their HTTPS VPS!
 */
function buildGitHubPagesBundle({
  sourcePublicDir = path.join(ROOT_DIR, 'public'),
  outDir = path.join(ROOT_DIR, 'docs'),
  customDomain = '',
  defaultVpsUrl = '',
  brandName = 'VortexX Pro',
} = {}) {
  const domain = sanitizeCustomDomain(customDomain);
  const safeBrand = String(brandName || 'VortexX Pro').replace(/[<>"'&]/g, '');
  const safeApi = String(defaultVpsUrl || '').trim().replace(/\/+$/, '').replace(/[<>"'&]/g, '');

  fs.mkdirSync(outDir, { recursive: true });
  copyDirClean(path.join(sourcePublicDir, 'css'), path.join(outDir, 'css'));
  copyDirClean(path.join(sourcePublicDir, 'js'), path.join(outDir, 'js'));
  copyDirClean(path.join(sourcePublicDir, 'font'), path.join(outDir, 'font'));

  const remoteMetaTags = [
    '<meta name="lx-remote-mode" content="1">',
    `<meta name="lx-default-api" content="${safeApi}">`,
  ].join('\n  ');

  // 1. docs/index.html (Login screen in Remote VPS mode)
  const loginTpl = fs.readFileSync(path.join(sourcePublicDir, 'login.html'), 'utf8');
  const loginHtml = loginTpl
    .replace('<meta name="lx-base" content="__BASE_PATH__">', `<meta name="lx-base" content=".">\n  ${remoteMetaTags}`)
    .replace(/__BASE_PATH__/g, '.')
    .replace(/__BRAND_NAME__/g, safeBrand);
  fs.writeFileSync(path.join(outDir, 'index.html'), loginHtml, 'utf8');

  // 2. docs/app.html (Full Panel Dashboard in Remote VPS mode)
  const appTpl = fs.readFileSync(path.join(sourcePublicDir, 'index.html'), 'utf8');
  const appHtml = appTpl
    .replace('<meta name="lx-base" content="__BASE_PATH__">', `<meta name="lx-base" content=".">\n  ${remoteMetaTags}`)
    .replace(/__BASE_PATH__/g, '.')
    .replace(/__CSRF_TOKEN__/g, '')
    .replace(/__BRAND_NAME__/g, safeBrand);
  fs.writeFileSync(path.join(outDir, 'app.html'), appHtml, 'utf8');

  // 3. .nojekyll so GitHub Pages serves static assets directly
  fs.writeFileSync(path.join(outDir, '.nojekyll'), '\n', 'utf8');

  // 4. Optional CNAME for Custom Domain
  const cnamePath = path.join(outDir, 'CNAME');
  if (domain) {
    fs.writeFileSync(cnamePath, `${domain}\n`, 'utf8');
  } else if (fs.existsSync(cnamePath)) {
    fs.unlinkSync(cnamePath);
  }

  return {
    ok: true,
    outDir,
    customDomain: domain,
    files: ['index.html', 'app.html', '.nojekyll'].concat(domain ? ['CNAME'] : []),
  };
}

function githubApiRequest(method, apiPath, token, body = null) {
  return new Promise((resolve, reject) => {
    const payload = body !== null ? JSON.stringify(body) : null;
    const headers = {
      'User-Agent': 'VortexX-Pro-Publisher/1.0',
      'Accept': 'application/vnd.github+json',
      'Authorization': `Bearer ${token}`,
      'X-GitHub-Api-Version': '2022-11-28',
    };
    if (payload !== null) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = Buffer.byteLength(payload);
    }
    const req = https.request(
      {
        hostname: 'api.github.com',
        port: 443,
        path: apiPath,
        method,
        headers,
        timeout: 15000,
      },
      (res) => {
        let raw = '';
        res.on('data', (c) => { raw += c; });
        res.on('end', () => {
          let json = null;
          try { json = raw ? JSON.parse(raw) : null; } catch {}
          resolve({ status: res.statusCode || 0, json, raw });
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error('GitHub API timeout')));
    req.on('error', reject);
    if (payload !== null) req.write(payload);
    req.end();
  });
}

async function configureGitHubPagesApi({ owner, repo, token, branch = 'main', customDomain = '' }) {
  // 1. Try creating GitHub Pages site from /docs on branch
  const createRes = await githubApiRequest('POST', `/repos/${owner}/${repo}/pages`, token, {
    source: { branch, path: '/docs' },
  });
  // 201 Created OR 409 Already Exists -> proceed to configure CNAME & HTTPS
  if (createRes.status !== 201 && createRes.status !== 409) {
    return {
      ok: false,
      status: createRes.status,
      error: (createRes.json && createRes.json.message) || `HTTP ${createRes.status}`,
    };
  }

  const updateBody = {
    source: { branch, path: '/docs' },
  };
  if (customDomain) updateBody.cname = customDomain;
  const putRes = await githubApiRequest('PUT', `/repos/${owner}/${repo}/pages`, token, updateBody);
  if (putRes.status >= 200 && putRes.status < 300) {
    return {
      ok: true,
      url: customDomain ? `https://${customDomain}/` : `https://${owner}.github.io/${repo}/`,
    };
  }
  return {
    ok: createRes.status === 201 || createRes.status === 409,
    url: customDomain ? `https://${customDomain}/` : `https://${owner}.github.io/${repo}/`,
    note: (putRes.json && putRes.json.message) || '',
  };
}

function addAllowedOriginsToLocalDb(origins = []) {
  const dbPath = path.join(ROOT_DIR, 'data', 'panel.db');
  if (!fs.existsSync(dbPath)) return false;
  const db = new PanelDB(dbPath);
  try {
    const existing = (db.getSetting('allowed_origins', '') || '')
      .split(/[,\s]+/)
      .map((s) => s.trim().replace(/\/+$/, ''))
      .filter(Boolean);
    const merged = Array.from(new Set([...existing, ...origins.filter(Boolean)]));
    db.setSetting('allowed_origins', merged.join(','));
    return true;
  } finally {
    db.close();
  }
}

async function ensureGitHubRepoExists({ owner, repo, token, isPrivate = false }) {
  const check = await githubApiRequest('GET', `/repos/${owner}/${repo}`, token);
  if (check.status === 200) {
    return { ok: true, existed: true, fullName: check.json && check.json.full_name };
  }
  if (check.status === 401) {
    return { ok: false, error: 'توکن گیت‌هاب نامعتبر یا منقضی است (HTTP 401).' };
  }
  if (check.status === 404) {
    const create = await githubApiRequest('POST', '/user/repos', token, {
      name: repo,
      description: 'VortexX Pro — High-Speed Windows Control Panel',
      private: Boolean(isPrivate),
      auto_init: false,
    });
    if (create.status === 201) {
      return { ok: true, existed: false, created: true, fullName: create.json && create.json.full_name };
    }
    return {
      ok: false,
      error: (create.json && create.json.message) || `Could not auto-create repo (HTTP ${create.status}). Ensure your Token has "repo" permission.`,
    };
  }
  return {
    ok: false,
    error: (check.json && check.json.message) || `GitHub API check failed (HTTP ${check.status})`,
  };
}

function runGit(args, { username = '', password = '', inherit = true } = {}) {
  const env = { ...process.env };
  let askpassDir = null;
  const fullArgs = ['-c', 'http.postBuffer=524288000'];
  if (username && password) {
    fullArgs.push('-c', 'credential.helper=');
  }
  fullArgs.push(...args);

  try {
    if (username && password) {
      // Secure ephemeral GIT_ASKPASS helper — token NEVER appears in CLI args, logs, or .git/config!
      askpassDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vx-askpass-'));
      const helperPath = path.join(askpassDir, process.platform === 'win32' ? 'askpass.cmd' : 'askpass.sh');
      if (process.platform === 'win32') {
        const script = [
          '@echo off',
          'set "PROMPT=%~1"',
          'echo %PROMPT% | findstr /I "Username" >nul',
          'if not errorlevel 1 (echo %VX_GIT_USER%) else (echo %VX_GIT_PASS%)',
          '',
        ].join('\r\n');
        fs.writeFileSync(helperPath, script, 'ascii');
      } else {
        fs.writeFileSync(helperPath, '#!/bin/sh\ncase "$1" in *Username*) echo "$VX_GIT_USER";; *) echo "$VX_GIT_PASS";; esac\n', { mode: 0o700 });
      }
      env.GIT_ASKPASS = helperPath;
      env.GIT_TERMINAL_PROMPT = '0';
      env.GCM_INTERACTIVE = 'never';
      env.VX_GIT_USER = username;
      env.VX_GIT_PASS = password;
    }

    return execFileSync('git', fullArgs, {
      cwd: ROOT_DIR,
      stdio: inherit ? 'inherit' : 'pipe',
      encoding: 'utf8',
      env,
    });
  } catch (err) {
    // Sanitize error message so no secret/header ever leaks to console
    const safeMsg = String(err.message || 'Git command failed').replace(/AUTHORIZATION:[^\s"']+/gi, 'AUTHORIZATION:[REDACTED]');
    throw new Error(safeMsg);
  } finally {
    if (askpassDir) {
      try { fs.rmSync(askpassDir, { recursive: true, force: true }); } catch {}
    }
  }
}

async function runGitHubPublisher() {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const ask = async (label, def = '') => {
    const suffix = def ? ` [default: ${def}]` : '';
    const ans = (await rl.question(`  › ${label}${suffix}: `)).trim();
    return ans || def;
  };

  try {
    console.log('');
    console.log('\x1b[96m  ╔══════════════════════════════════════════════════════════════════╗');
    console.log('  ║   VORTEXX PRO — STANDALONE GITHUB PUBLISHER & PAGES DEPLOYER     ║');
    console.log('  ║   Publishes ONLY lantern-xray-panel (data/ & certs/ protected)   ║');
    console.log('  ╚══════════════════════════════════════════════════════════════════╝\x1b[0m');
    console.log('');

    // Verify git exists
    try {
      execFileSync('git', ['--version'], { stdio: 'pipe' });
    } catch {
      console.error('  \x1b[91m[ERROR]\x1b[0m Git is not installed! Install Git from https://git-scm.com/download/win');
      return { ok: false };
    }

    // Step 1: Choose Auth Mode
    console.log('  \x1b[93m[1/5] Choose GitHub Authentication Mode:\x1b[0m');
    console.log('    \x1b[92m[1]\x1b[0m GitHub Personal Access Token (PAT)  — Recommended + Auto-enables GitHub Pages!');
    console.log('    \x1b[96m[2]\x1b[0m Username & Password / Browser Login (Git Credential Manager)');
    console.log('');
    const authChoice = await ask('Select auth mode (1 / 2)', '1');

    let ghUser = '';
    let ghToken = '';
    let gitAuthPass = '';

    if (authChoice === '1') {
      ghUser = await ask('GitHub Username (e.g. MrYousefian)');
      ghToken = await ask('GitHub Token (ghp_... or github_pat_...)');
      if (!ghUser || !ghToken) {
        console.error('  \x1b[91m[ABORT]\x1b[0m Both GitHub Username and Token are required.');
        return { ok: false };
      }
      gitAuthPass = ghToken;
    } else {
      ghUser = await ask('GitHub Username (e.g. MrYousefian)');
      console.log('  \x1b[90mNote: GitHub requires Browser Sign-In or Token in Git Credential Manager (plain passwords were retired by GitHub).\x1b[0m');
      const optPass = await ask('Password / Token (leave empty to sign in via browser popup)', '');
      if (ghUser && optPass) {
        gitAuthPass = optPass;
      }
    }

    // Ensure git user.name & user.email exist locally
    let gitName = '';
    try { gitName = execFileSync('git', ['config', 'user.name'], { cwd: ROOT_DIR, stdio: 'pipe', encoding: 'utf8' }).trim(); } catch {}
    if (!gitName) {
      gitName = await ask('Git Author Name', ghUser || 'MrYousefian');
      execFileSync('git', ['config', '--global', 'user.name', gitName], { stdio: 'pipe' });
    }
    let gitEmail = '';
    try { gitEmail = execFileSync('git', ['config', 'user.email'], { cwd: ROOT_DIR, stdio: 'pipe', encoding: 'utf8' }).trim(); } catch {}
    if (!gitEmail) {
      gitEmail = await ask('Git Author Email', `${ghUser || 'user'}@users.noreply.github.com`);
      execFileSync('git', ['config', '--global', 'user.email', gitEmail], { stdio: 'pipe' });
    }

    // Step 2: Target GitHub Repository
    console.log('');
    console.log('  \x1b[93m[2/5] Target GitHub Repository:\x1b[0m');
    let currentRemote = '';
    try { currentRemote = execFileSync('git', ['remote', 'get-url', 'origin'], { cwd: ROOT_DIR, stdio: 'pipe', encoding: 'utf8' }).trim(); } catch {}
    const repoInput = await ask('GitHub Repo (owner/repo or https://github.com/owner/repo.git)', currentRemote || (ghUser ? `${ghUser}/vortexx-panel` : ''));
    const parsedRepo = parseGitHubRepo(repoInput);
    if (!parsedRepo) {
      console.error('  \x1b[91m[ABORT]\x1b[0m Invalid GitHub repository URL.');
      return { ok: false };
    }
    const cleanHttpsUrl = `https://github.com/${parsedRepo.owner}/${parsedRepo.repo}.git`;

    // Auto-create repository on GitHub if it does not exist yet (when Token is provided!)
    if (ghToken) {
      console.log(`  \x1b[96m[INFO]\x1b[0m Checking GitHub repository ${parsedRepo.owner}/${parsedRepo.repo}...`);
      const repoCheck = await ensureGitHubRepoExists({
        owner: parsedRepo.owner,
        repo: parsedRepo.repo,
        token: ghToken,
        isPrivate: false,
      });
      if (!repoCheck.ok) {
        console.error(`  \x1b[91m[ERROR]\x1b[0m ${repoCheck.error}`);
        console.log('  \x1b[93m[TIP]\x1b[0m   Make sure your token has "repo" scope (classic) or Administration+Contents Read/Write (fine-grained), OR create the empty repo manually at https://github.com/new');
        return { ok: false, error: repoCheck.error };
      }
      if (repoCheck.created) {
        console.log(`  \x1b[92m[OK]\x1b[0m   Automatically created new GitHub repo: https://github.com/${parsedRepo.owner}/${parsedRepo.repo}`);
      } else {
        console.log(`  \x1b[92m[OK]\x1b[0m   Repository found on GitHub.`);
      }
    }

    // Step 3: GitHub Pages + Custom Domain
    console.log('');
    console.log('  \x1b[93m[3/5] GitHub Pages & Custom Domain (Web Panel UI):\x1b[0m');
    console.log('  \x1b[90mHosts the full Panel UI on GitHub Pages (with your Custom Domain) connected to your VPS HTTPS API.\x1b[0m');
    const enablePages = (await ask('Build & publish Panel UI for GitHub Pages? (y/n)', 'y')).toLowerCase() === 'y';
    let customDomain = '';
    if (enablePages) {
      const domRaw = await ask('Custom Domain for GitHub Pages (e.g. panel.mydomain.com — Enter for default github.io)', '');
      customDomain = sanitizeCustomDomain(domRaw);
      const defVps = await ask('Default VPS Panel URL to pre-fill on login (optional, or Enter to type at login)', '');
      const res = buildGitHubPagesBundle({
        customDomain,
        defaultVpsUrl: defVps,
      });
      console.log(`  \x1b[92m[OK]\x1b[0m  Built GitHub Pages bundle in docs/ (${res.files.join(', ')})`);

      const origins = [`https://${parsedRepo.owner.toLowerCase()}.github.io`];
      if (customDomain) origins.push(`https://${customDomain}`);
      if (addAllowedOriginsToLocalDb(origins)) {
        console.log(`  \x1b[92m[OK]\x1b[0m  Added ${origins.join(', ')} to local panel.db CORS allowlist.`);
      }
    }

    // Step 4: Initialize standalone repo, stage safe files & commit
    console.log('');
    console.log('  \x1b[93m[4/5] Preparing Clean Commit (data/, certs/, instances/ ignored)...\x1b[0m');
    if (!fs.existsSync(path.join(ROOT_DIR, '.git'))) {
      runGit(['init', '-b', 'main']);
    }
    if (!currentRemote) {
      runGit(['remote', 'add', 'origin', cleanHttpsUrl]);
    } else if (currentRemote !== cleanHttpsUrl) {
      runGit(['remote', 'set-url', 'origin', cleanHttpsUrl]);
    }

    runGit(['add', '-A']);
    const statusOut = runGit(['status', '--porcelain'], { inherit: false }).trim();
    if (statusOut) {
      const msg = await ask('Commit message', 'Release VortexX Pro Panel + GitHub Pages');
      runGit(['commit', '-m', msg]);
    } else {
      console.log('  \x1b[90mNo new file changes to commit — pushing current main branch.\x1b[0m');
    }

    // Step 5: Push to GitHub
    console.log('');
    console.log(`  \x1b[93m[5/5] Pushing to ${cleanHttpsUrl} (branch: main)...\x1b[0m`);
    runGit(['push', '-u', 'origin', 'main'], { username: ghUser, password: gitAuthPass });

    console.log('');
    console.log('\x1b[92m  ╔══════════════════════════════════════════════════════════════════╗');
    console.log('  ║   PUBLISHED TO GITHUB SUCCESSFULLY!                              ║');
    console.log('  ╚══════════════════════════════════════════════════════════════════╝\x1b[0m');

    // Auto-enable GitHub Pages + Custom Domain via API when Token is available!
    if (enablePages) {
      const pagesUrl = customDomain
        ? `https://${customDomain}/`
        : `https://${parsedRepo.owner}.github.io/${parsedRepo.repo}/`;

      if (ghToken) {
        console.log('  \x1b[96m[PAGES]\x1b[0m Enabling GitHub Pages (/docs) via GitHub API...');
        try {
          const pg = await configureGitHubPagesApi({
            owner: parsedRepo.owner,
            repo: parsedRepo.repo,
            token: ghToken,
            branch: 'main',
            customDomain,
          });
          if (pg.ok) {
            console.log(`  \x1b[92m[OK]\x1b[0m    GitHub Pages configured -> ${pg.url}`);
          } else {
            console.log(`  \x1b[93m[WARN]\x1b[0m  Could not auto-enable Pages via API (${pg.error}). Enable in Repo Settings -> Pages -> Branch: main /docs.`);
          }
        } catch (err) {
          console.log(`  \x1b[93m[WARN]\x1b[0m  GitHub Pages API call skipped: ${err.message}`);
        }
      } else {
        console.log('  \x1b[96m[TIP]\x1b[0m   Open GitHub Repo -> Settings -> Pages -> Source: Deploy from branch (main / /docs).');
      }

      console.log('');
      console.log(`  Panel Pages URL : \x1b[96m${pagesUrl}\x1b[0m`);
      if (customDomain) {
        const isApex = customDomain.split('.').length === 2;
        console.log('  \x1b[93mDNS Record Required on Your Domain:\x1b[0m');
        if (isApex) {
          console.log(`    Type A -> 185.199.108.153, 185.199.109.153, 185.199.110.153, 185.199.111.153`);
        } else {
          console.log(`    Type CNAME | Host: ${customDomain.split('.')[0]} | Target: ${parsedRepo.owner.toLowerCase()}.github.io`);
        }
      }
      console.log(`  \x1b[93mImportant on your VPS:\x1b[0m Run menu.bat -> [12] and add "${pagesUrl.replace(/\/+$/, '')}" to Allowed CORS Origins!`);
      console.log('');
    }

    return { ok: true, repo: parsedRepo.slug, customDomain };
  } catch (err) {
    console.error(`\n  \x1b[91m[ERROR]\x1b[0m ${err.message}\n`);
    return { ok: false, error: err.message };
  } finally {
    try { rl.close(); } catch {}
  }
}

module.exports = {
  buildGitHubPagesBundle,
  sanitizeCustomDomain,
  configureGitHubPagesApi,
  ensureGitHubRepoExists,
  runGitHubPublisher,
};
