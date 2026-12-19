'use strict';

/**
 * Safe Zero-Data-Loss Panel Updater (VortexX Pro / LanternX Panel)
 *
 * Supports BOTH:
 *   1) Online 1-Click Auto-Update directly from GitHub (NO `git` required on VPS!)
 *   2) Offline Local-Folder Safe Update
 *
 * Updates ONLY code files (src/, public/, index.js, package.json, core *.bat scripts)
 * while 100% preserving:
 *   - data/ (panel.db, certs/, xray-config.json, exit pool state)
 *   - instances/ (all multi-instance databases & certs)
 *   - start-*.bat & menu-*.bat (custom multi-instance launchers)
 *   - Every customer's sub_id, UUID, password, quota, expiry, inbound, SSL cert, and secret URL!
 *
 * Before modifying anything, creates a full timestamped backup in `<target>/backups/`.
 * After migrating every instance's SQLite DB, verifies BEFORE vs AFTER customer & sub_id counts
 * and sets Telegram Bot category (`tg_feature_enabled`) to OFF ('0') by default on updates.
 */

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const https = require('node:https');
const { URL } = require('node:url');
const { execFileSync } = require('node:child_process');
const readline = require('node:readline/promises');
const { DatabaseSync } = require('node:sqlite');
const { PanelDB, ROOT_DIR } = require('./db');

const CODE_ROOT_FILES = [
  'index.js',
  'package.json',
  'start.bat',
  'menu.bat',
  'new-panel.bat',
  'update.bat',
  'install.ps1',
  'update-github.ps1',
  'README.md',
];

const CODE_DIRS = ['src', 'public'];

function formatTimestamp(d = new Date()) {
  const pad = (n) => String(n).padStart(2, '0');
  return (
    d.getFullYear() +
    pad(d.getMonth() + 1) +
    pad(d.getDate()) +
    '-' +
    pad(d.getHours()) +
    pad(d.getMinutes()) +
    pad(d.getSeconds())
  );
}

/**
 * Parse GitHub repository input ("owner/repo", "https://github.com/owner/repo[.git]", "git@github.com:owner/repo.git").
 */
function parseGitHubRepo(input) {
  const raw = String(input || '').trim();
  if (!raw) return null;
  let m = raw.match(/github\.com[:/]([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?(?:\/.*)?$/i);
  if (!m) {
    m = raw.match(/^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?$/);
  }
  if (!m) return null;
  const owner = m[1];
  const repo = m[2];
  return {
    owner,
    repo,
    slug: `${owner}/${repo}`,
    zipUrl: (branch = 'main') => `https://codeload.github.com/${owner}/${repo}/zip/refs/heads/${encodeURIComponent(branch)}`,
  };
}

/**
 * Detect saved GitHub repo from SQLite setting, git remote, or package.json repository field.
 */
function detectSavedGitHubRepo(targetDir = ROOT_DIR) {
  try {
    const dbPath = path.join(targetDir, 'data', 'panel.db');
    if (fs.existsSync(dbPath)) {
      const snap = snapshotDatabase(dbPath);
      if (snap.githubRepo) return { repo: snap.githubRepo, branch: snap.githubBranch || 'main' };
    }
  } catch {}
  try {
    const pkgPath = path.join(targetDir, 'package.json');
    if (fs.existsSync(pkgPath)) {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
      const url = typeof pkg.repository === 'string' ? pkg.repository : (pkg.repository && pkg.repository.url);
      const parsed = parseGitHubRepo(url);
      if (parsed) return { repo: parsed.slug, branch: 'main' };
    }
  } catch {}
  try {
    const out = execFileSync('git', ['remote', 'get-url', 'origin'], { cwd: targetDir, stdio: ['ignore', 'pipe', 'ignore'] }).toString('utf8').trim();
    const parsed = parseGitHubRepo(out);
    if (parsed) return { repo: parsed.slug, branch: 'main' };
  } catch {}
  return { repo: '', branch: 'main' };
}

function downloadFile(urlStr, destPath, { maxRedirects = 5, timeoutMs = 45000 } = {}) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlStr);
    const transport = parsed.protocol === 'http:' ? http : https;
    const req = transport.get(
      {
        hostname: parsed.hostname,
        port: parsed.port || (parsed.protocol === 'http:' ? 80 : 443),
        path: parsed.pathname + parsed.search,
        headers: { 'User-Agent': 'VortexX-Pro-Updater/1.0' },
        timeout: timeoutMs,
      },
      (res) => {
        if ([301, 302, 303, 307, 308].includes(res.statusCode) && res.headers.location && maxRedirects > 0) {
          res.resume();
          const nextUrl = new URL(res.headers.location, urlStr).toString();
          return resolve(downloadFile(nextUrl, destPath, { maxRedirects: maxRedirects - 1, timeoutMs }));
        }
        if (res.statusCode !== 200) {
          res.resume();
          return reject(new Error(`GitHub download failed (HTTP ${res.statusCode}) from ${urlStr}`));
        }
        const out = fs.createWriteStream(destPath);
        let bytes = 0;
        res.on('data', (c) => { bytes += c.length; });
        res.pipe(out);
        out.on('finish', () => out.close(() => resolve({ destPath, bytes })));
        out.on('error', (err) => {
          try { fs.unlinkSync(destPath); } catch {}
          reject(err);
        });
      }
    );
    req.on('timeout', () => req.destroy(new Error('GitHub download timed out.')));
    req.on('error', reject);
  });
}

function extractZipWindows(zipPath, destDir) {
  fs.mkdirSync(destDir, { recursive: true });
  if (process.platform === 'win32') {
    // Built-in Windows PowerShell 5.1 Expand-Archive (zero external deps!)
    execFileSync(
      'powershell.exe',
      [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        `Expand-Archive -LiteralPath '${zipPath.replace(/'/g, "''")}' -DestinationPath '${destDir.replace(/'/g, "''")}' -Force`,
      ],
      { stdio: 'pipe', windowsHide: true }
    );
  } else {
    execFileSync('unzip', ['-oq', zipPath, '-d', destDir], { stdio: 'pipe' });
  }
}

/**
 * Locate the panel root folder (containing index.js + src/db.js) inside an extracted GitHub archive.
 * Works whether the repo root IS lantern-xray-panel OR contains a lantern-xray-panel/ subfolder!
 */
function findPanelRootInDir(dir, depth = 0) {
  if (depth > 3 || !fs.existsSync(dir)) return null;
  if (fs.existsSync(path.join(dir, 'index.js')) && fs.existsSync(path.join(dir, 'src', 'db.js'))) {
    return dir;
  }
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const ent of entries) {
    if (!ent.isDirectory()) continue;
    const hit = findPanelRootInDir(path.join(dir, ent.name), depth + 1);
    if (hit) return hit;
  }
  return null;
}

function copyDirRecursive(srcDir, dstDir, { skipLockedBinaries = false, onWarn = null } = {}) {
  let copied = 0;
  let skipped = 0;
  if (!fs.existsSync(srcDir)) return { copied, skipped };
  fs.mkdirSync(dstDir, { recursive: true });

  const entries = fs.readdirSync(srcDir, { withFileTypes: true });
  for (const ent of entries) {
    const sPath = path.join(srcDir, ent.name);
    const dPath = path.join(dstDir, ent.name);
    if (ent.isDirectory()) {
      const sub = copyDirRecursive(sPath, dPath, { skipLockedBinaries, onWarn });
      copied += sub.copied;
      skipped += sub.skipped;
    } else if (ent.isFile()) {
      try {
        fs.copyFileSync(sPath, dPath);
        copied += 1;
      } catch (err) {
        if (skipLockedBinaries && (err.code === 'EBUSY' || err.code === 'EPERM')) {
          skipped += 1;
          if (onWarn) onWarn(`Skipped locked binary ${ent.name} (stop old panel window first if binary update is needed).`);
        } else {
          throw err;
        }
      }
    }
  }
  return { copied, skipped };
}

/**
 * Discover all panel.db files inside a panel installation (root default + all instances/*).
 */
function discoverPanelDatabases(targetDir) {
  const found = [];
  const rootDb = path.join(targetDir, 'data', 'panel.db');
  if (fs.existsSync(rootDb)) {
    found.push({ instance: 'default', dbPath: rootDb });
  }
  const instRoot = path.join(targetDir, 'instances');
  if (fs.existsSync(instRoot) && fs.statSync(instRoot).isDirectory()) {
    for (const ent of fs.readdirSync(instRoot, { withFileTypes: true })) {
      if (!ent.isDirectory()) continue;
      const candidate = path.join(instRoot, ent.name, 'data', 'panel.db');
      if (fs.existsSync(candidate)) {
        found.push({ instance: ent.name, dbPath: candidate });
      }
    }
  }
  return found;
}

/**
 * Read a read-only integrity snapshot of a SQLite panel.db (works on ANY older schema version!).
 */
function snapshotDatabase(dbPath) {
  const raw = new DatabaseSync(dbPath);
  try {
    const tables = new Set(
      raw.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map((r) => r.name)
    );
    const readSetting = (k) => {
      if (!tables.has('settings')) return '';
      const row = raw.prepare('SELECT value FROM settings WHERE key = ?').get(k);
      return row ? String(row.value) : '';
    };
    const clients = tables.has('clients')
      ? raw.prepare('SELECT id, name, email, sub_id, uuid FROM clients ORDER BY id ASC').all()
      : [];
    const inbounds = tables.has('inbounds')
      ? raw.prepare('SELECT id, port, protocol, tag FROM inbounds ORDER BY id ASC').all()
      : [];

    return {
      clientsCount: clients.length,
      subIds: clients.map((c) => c.sub_id),
      clientUuids: clients.map((c) => c.uuid),
      inboundsCount: inbounds.length,
      panelPath: readSetting('panel_path'),
      panelHost: readSetting('panel_host'),
      panelPort: readSetting('panel_port'),
      adminUsername: readSetting('admin_username'),
      tgFeatureEnabled: readSetting('tg_feature_enabled') || '(unset)',
      githubRepo: readSetting('github_repo'),
      githubBranch: readSetting('github_branch'),
    };
  } finally {
    try { raw.close(); } catch {}
  }
}

/**
 * Perform a zero-data-loss safe update of an existing panel directory.
 */
function safeUpdatePanel({
  sourceDir = ROOT_DIR,
  targetDir,
  telegramFeature = 'off',
  backup = true,
  updateBinaries = true,
  githubRepo = null,
  githubBranch = null,
  onLog = () => {},
} = {}) {
  if (!targetDir) throw new Error('Target panel directory is required.');
  const srcAbs = path.resolve(sourceDir);
  const dstAbs = path.resolve(targetDir);
  const sameDir = srcAbs.toLowerCase() === dstAbs.toLowerCase();

  if (!fs.existsSync(dstAbs) || !fs.statSync(dstAbs).isDirectory()) {
    throw new Error(`Target folder does not exist: ${dstAbs}`);
  }

  const dbList = discoverPanelDatabases(dstAbs);
  if (dbList.length === 0) {
    throw new Error(`No existing panel.db found in "${dstAbs}" (checked data/panel.db and instances/*/data/panel.db).`);
  }

  // 1. Capture BEFORE snapshots for every instance
  const beforeMap = new Map();
  for (const item of dbList) {
    beforeMap.set(item.instance, snapshotDatabase(item.dbPath));
  }
  onLog(`Detected ${dbList.length} existing panel instance(s): ${dbList.map((d) => d.instance).join(', ')}`);

  // 2. Full timestamped backup of data/ & instances/ BEFORE modifying anything
  let backupDir = null;
  if (backup) {
    backupDir = path.join(dstAbs, 'backups', `pre-update-${formatTimestamp()}`);
    fs.mkdirSync(backupDir, { recursive: true });
    const dataSrc = path.join(dstAbs, 'data');
    if (fs.existsSync(dataSrc)) {
      copyDirRecursive(dataSrc, path.join(backupDir, 'data'));
    }
    const instSrc = path.join(dstAbs, 'instances');
    if (fs.existsSync(instSrc)) {
      copyDirRecursive(instSrc, path.join(backupDir, 'instances'));
    }
    onLog(`Backup saved -> ${backupDir}`);
  }

  // 3. Copy ONLY code files (NEVER overwrite data/, instances/, backups/, certs/, or start-<inst>.bat)
  let filesUpdated = 0;
  let binariesSkipped = 0;

  if (!sameDir) {
    for (const file of CODE_ROOT_FILES) {
      const s = path.join(srcAbs, file);
      const d = path.join(dstAbs, file);
      if (fs.existsSync(s)) {
        fs.copyFileSync(s, d);
        filesUpdated += 1;
      }
    }

    for (const dir of CODE_DIRS) {
      const res = copyDirRecursive(path.join(srcAbs, dir), path.join(dstAbs, dir));
      filesUpdated += res.copied;
    }

    if (updateBinaries && fs.existsSync(path.join(srcAbs, 'bin'))) {
      const binRes = copyDirRecursive(path.join(srcAbs, 'bin'), path.join(dstAbs, 'bin'), {
        skipLockedBinaries: true,
        onWarn: (msg) => onLog(`[WARN] ${msg}`),
      });
      filesUpdated += binRes.copied;
      binariesSkipped = binRes.skipped;
    }
    onLog(`Updated ${filesUpdated} code/UI/binary file(s) while leaving data/ & instances/ untouched.`);
  } else {
    onLog('Running in-place DB migration & Telegram module configuration on current folder.');
  }

  // 4. Safely migrate EVERY instance's SQLite DB & enforce Telegram Bot category setting
  const instanceReports = [];
  for (const item of dbList) {
    const before = beforeMap.get(item.instance);
    const migratedDb = new PanelDB(item.dbPath);
    try {
      if (telegramFeature === 'off') {
        migratedDb.setSetting('tg_feature_enabled', '0');
        migratedDb.setSetting('tg_enabled', '0');
      } else if (telegramFeature === 'on') {
        migratedDb.setSetting('tg_feature_enabled', '1');
      }
      if (githubRepo) migratedDb.setSetting('github_repo', githubRepo);
      if (githubBranch) migratedDb.setSetting('github_branch', githubBranch);
      try { migratedDb.db.exec('PRAGMA wal_checkpoint(TRUNCATE);'); } catch {}
    } finally {
      migratedDb.close();
    }

    const after = snapshotDatabase(item.dbPath);
    const afterSubSet = new Set(after.subIds);
    const lostSubIds = before.subIds.filter((s) => !afterSubSet.has(s));

    if (lostSubIds.length > 0 || after.clientsCount !== before.clientsCount || after.inboundsCount !== before.inboundsCount || after.panelPath !== before.panelPath) {
      throw new Error(
        `Integrity verification failed on instance [${item.instance}]! ` +
        `Backup is preserved at: ${backupDir}`
      );
    }

    instanceReports.push({
      instance: item.instance,
      dbPath: item.dbPath,
      clientsPreserved: after.clientsCount,
      inboundsPreserved: after.inboundsCount,
      panelPath: after.panelPath,
      panelPort: after.panelPort,
      tgFeatureEnabled: after.tgFeatureEnabled === '1',
      lostSubIds: 0,
    });
    onLog(
      `[VERIFIED · ${item.instance}] ${after.clientsCount} clients/subs & ${after.inboundsCount} inbounds preserved (0 lost) | Telegram Bot: ${after.tgFeatureEnabled === '1' ? 'ON' : 'OFF'}`
    );
  }

  return {
    ok: true,
    sameDir,
    targetDir: dstAbs,
    backupDir,
    filesUpdated,
    binariesSkipped,
    instances: instanceReports,
  };
}

/**
 * Online 1-Click Auto-Update directly from GitHub (downloads ZIP, extracts, runs safeUpdatePanel).
 * Works on Windows VPSes even when `git` is NOT installed!
 */
async function updateFromGitHub({
  repo,
  branch = 'main',
  targetDir = ROOT_DIR,
  telegramFeature = 'off',
  backup = true,
  updateBinaries = true,
  zipUrlOverride = null,
  onLog = () => {},
} = {}) {
  const parsed = parseGitHubRepo(repo);
  if (!parsed && !zipUrlOverride) {
    throw new Error('Invalid GitHub repository format. Use "owner/repo" or "https://github.com/owner/repo".');
  }
  const zipUrl = zipUrlOverride || parsed.zipUrl(branch);
  const workDir = fs.mkdtempSync(path.join(os.tmpdir(), 'vortexx-gh-update-'));
  const zipPath = path.join(workDir, 'update.zip');
  const extractDir = path.join(workDir, 'extracted');

  try {
    onLog(`Downloading latest code from ${zipUrl}...`);
    const dl = await downloadFile(zipUrl, zipPath);
    onLog(`Downloaded ${(dl.bytes / 1024).toFixed(1)} KB — extracting archive...`);
    extractZipWindows(zipPath, extractDir);

    const panelRoot = findPanelRootInDir(extractDir);
    if (!panelRoot) {
      throw new Error('Downloaded GitHub archive does not contain index.js and src/db.js.');
    }

    const report = safeUpdatePanel({
      sourceDir: panelRoot,
      targetDir,
      telegramFeature,
      backup,
      updateBinaries,
      githubRepo: parsed ? parsed.slug : null,
      githubBranch: branch,
      onLog,
    });
    return { ...report, source: 'github', repo: parsed ? parsed.slug : 'custom', branch };
  } finally {
    try { fs.rmSync(workDir, { recursive: true, force: true }); } catch {}
  }
}

/**
 * Interactive CLI Safe Updater (invoked via update.bat or menu.bat [11]).
 */
async function runInteractiveUpdater(externalRl = null) {
  const ownsRl = !externalRl;
  const rl = externalRl || readline.createInterface({ input: process.stdin, output: process.stdout });
  const ask = async (label, def = '') => {
    const suffix = def ? ` [default: ${def}]` : '';
    const ans = (await rl.question(`  › ${label}${suffix}: `)).trim();
    return ans || def;
  };

  try {
    console.log('');
    console.log('\x1b[96m  ╔══════════════════════════════════════════════════════════════════╗');
    console.log('  ║   VORTEXX PRO — SAFE ZERO-DATA-LOSS UPDATER (GITHUB / LOCAL)     ║');
    console.log('  ║   Preserves ALL Customer Subscriptions, Users, SSL & Secret URLs ║');
    console.log('  ╚══════════════════════════════════════════════════════════════════╝\x1b[0m');
    console.log('');
    console.log('  \x1b[33mTip:\x1b[0m Close the old running panel window (start.bat) before updating.');
    console.log('');
    console.log('    \x1b[92m[1]\x1b[0m Auto-Update directly from GitHub (Online — no git needed!)');
    console.log('    \x1b[96m[2]\x1b[0m Safe Update from a Local Folder (Offline)');
    console.log('');

    const mode = await ask('Select update source (1 / 2)', '1');
    const targetRaw = await ask('Target existing panel folder path', ROOT_DIR);
    const targetDir = targetRaw.replace(/^["']|["']$/g, '').trim();

    const tgChoice = (await ask('Enable Telegram Bot category after update? (y/n)', 'n')).toLowerCase();
    const telegramFeature = (tgChoice === 'y' || tgChoice === 'yes') ? 'on' : 'off';

    let report;
    if (mode === '1') {
      const saved = detectSavedGitHubRepo(targetDir);
      const repoInput = await ask('GitHub Repo (e.g. username/vortexx-panel)', saved.repo);
      const branch = await ask('GitHub Branch', saved.branch || 'main');
      console.log('');
      console.log('  \x1b[96m[INFO]\x1b[0m Starting Safe GitHub Auto-Update...');
      report = await updateFromGitHub({
        repo: repoInput,
        branch,
        targetDir,
        telegramFeature,
        backup: true,
        updateBinaries: true,
        onLog: (msg) => console.log(`  \x1b[92m•\x1b[0m ${msg}`),
      });
    } else {
      console.log('');
      console.log('  \x1b[96m[INFO]\x1b[0m Starting Safe Local Update...');
      report = safeUpdatePanel({
        sourceDir: ROOT_DIR,
        targetDir,
        telegramFeature,
        backup: true,
        updateBinaries: true,
        onLog: (msg) => console.log(`  \x1b[92m•\x1b[0m ${msg}`),
      });
    }

    console.log('');
    console.log('\x1b[92m  ╔══════════════════════════════════════════════════════════════════╗');
    console.log('  ║   UPDATE COMPLETED SUCCESSFULLY — 0 SUBSCRIPTIONS LOST!          ║');
    console.log('  ╚══════════════════════════════════════════════════════════════════╝\x1b[0m');
    console.log(`  Target Folder : ${report.targetDir}`);
    if (report.backupDir) console.log(`  Safety Backup : ${report.backupDir}`);
    console.log(`  Telegram Bot  : ${telegramFeature === 'on' ? '\x1b[92mENABLED\x1b[0m' : '\x1b[93mOFF (Hidden in Panel UI)\x1b[0m'}`);
    console.log('  You can now start the updated panel normally with start.bat!');
    console.log('');
    return report;
  } catch (err) {
    console.error(`\n  \x1b[91m[ERROR]\x1b[0m ${err.message}\n`);
    return { ok: false, error: err.message };
  } finally {
    if (ownsRl) {
      try { rl.close(); } catch {}
    }
  }
}

module.exports = {
  safeUpdatePanel,
  updateFromGitHub,
  runInteractiveUpdater,
  discoverPanelDatabases,
  snapshotDatabase,
  parseGitHubRepo,
  detectSavedGitHubRepo,
};
