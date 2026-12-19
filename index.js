'use strict';

const { PanelDB, INSTANCE_NAME } = require('./src/db');
const { AuthManager } = require('./src/auth');
const { LanternEngine } = require('./src/lantern-engine');
const { CrimsonEngine, isTcpPortOpen } = require('./src/crimson-engine');
const { XrayEngine } = require('./src/xray-engine');
const { TelegramBotManager } = require('./src/telegram-bot');
const { PanelServer } = require('./src/server');
const {
  runSetupWizard,
  runCliMenu,
  createNewInstanceFlow,
  buildPanelUrl,
  printSummaryBox,
  printBanner,
  openWindowsFirewallPort,
  C,
  paint,
} = require('./src/setup-wizard');
const acme = require('./src/acme-ssl');
const { ensureFreeInternalPorts } = require('./src/instances');

async function main() {
  const args = new Set(process.argv.slice(2));

  // Direct "create a new panel instance" mode (new-panel.bat / node index.js --create-instance)
  if (args.has('--create-instance')) {
    await createNewInstanceFlow();
    return;
  }

  // Standalone GitHub Publisher & GitHub Pages Builder (publish-to-github.bat / node index.js --publish)
  if (args.has('--publish')) {
    const { runGitHubPublisher } = require('./src/publish-github');
    await runGitHubPublisher();
    return;
  }

  // Safe Zero-Data-Loss Panel Updater mode (update.bat / node index.js --update)
  if (args.has('--update')) {
    const { runInteractiveUpdater } = require('./src/updater');
    await runInteractiveUpdater();
    return;
  }

  // Non-interactive automatic GitHub update mode (used by update-github.ps1)
  const ghUpdateArg = process.argv.find((a) => a.startsWith('--update-github='));
  if (ghUpdateArg) {
    const { updateFromGitHub } = require('./src/updater');
    const repo = ghUpdateArg.slice('--update-github='.length).trim();
    const targetArg = process.argv.find((a) => a.startsWith('--target='));
    const branchArg = process.argv.find((a) => a.startsWith('--branch='));
    const tgArg = process.argv.find((a) => a.startsWith('--telegram='));
    const targetDir = targetArg ? targetArg.slice('--target='.length).replace(/^["']|["']$/g, '') : process.cwd();
    const branch = branchArg ? branchArg.slice('--branch='.length).trim() : 'main';
    const telegramFeature = tgArg ? tgArg.slice('--telegram='.length).trim().toLowerCase() : 'off';
    await updateFromGitHub({
      repo,
      branch,
      targetDir,
      telegramFeature,
      backup: true,
      updateBinaries: true,
      onLog: (m) => console.log(`  • ${m}`),
    });
    return;
  }

  const db = new PanelDB();
  const auth = new AuthManager(db);

  // CLI Management Menu mode (menu.bat / menu-<name>.bat / node index.js --menu)
  if (args.has('--menu')) {
    await runCliMenu(db, auth);
    db.close();
    return;
  }

  // First-run setup wizard (or forced via --setup)
  let wizardResult = null;
  if (args.has('--setup') || db.getSetting('setup_complete') !== '1' || !db.getSetting('admin_password_hash')) {
    wizardResult = await runSetupWizard(db, auth, { allowCreateNew: !args.has('--setup-only') });
    if (wizardResult && wizardResult.delegatedToNewInstance) {
      db.close();
      return;
    }
    if (args.has('--setup-only')) {
      db.close();
      return;
    }
  } else {
    printBanner(`Multi-Node High-Speed Control Panel  ·  Instance: [${INSTANCE_NAME}]`);
  }

  // Runtime conflict-free port auto-healing (protects against API, Pool, AND Xray inbound 443 conflicts!)
  const portFixes = await ensureFreeInternalPorts(db, INSTANCE_NAME);
  for (const change of portFixes) {
    console.log(`  ${paint(C.bYellow + C.bold, '[AUTO-PORT]')} Resolved conflict -> ${paint(C.bCyan, change)}`);
  }
  if (process.platform === 'win32' && Array.isArray(portFixes.movedInboundPorts)) {
    for (const p of portFixes.movedInboundPorts) {
      await openWindowsFirewallPort(p, `LanternX-${INSTANCE_NAME}-Inbound-${p}`);
    }
  }

  db.ensureDefaultInbound();

  const lantern = new LanternEngine(db);
  const crimson = new CrimsonEngine(db);
  const xray = new XrayEngine(db);
  let server = null;
  const telegram = new TelegramBotManager({
    db,
    lantern,
    xray,
    getServerMeta: () => ({
      isHttps: server ? server.isHttps : db.getSetting('ssl_enabled') === '1',
      port: server ? server.port : (Number(db.getSetting('panel_port', '8000')) || 8000),
    }),
  });
  server = new PanelServer({ db, auth, lantern, xray, telegram, crimson });

  lantern.on('log', (line) => console.log(`  ${paint(C.cyan, line)}`));
  crimson.on('log', (line) => console.log(`  ${paint(C.bYellow, line)}`));
  xray.on('log', (line) => console.log(`  ${paint(C.bBlue, line)}`));
  telegram.on('log', (line) => console.log(`  ${paint(C.magenta, line)}`));

  const started = await server.start();

  if (!wizardResult) {
    const firstIb = db.listInbounds()[0];
    printSummaryBox({
      url: buildPanelUrl(db),
      username: db.getSetting('admin_username', 'admin'),
      password: '',
      sslMode: db.getSetting('ssl_mode', 'none'),
      host: db.getSetting('panel_host', '127.0.0.1'),
      instanceName: INSTANCE_NAME,
      inboundPort: firstIb ? firstIb.port : null,
      launcherBat: INSTANCE_NAME === 'default' ? 'start.bat' : `start-${INSTANCE_NAME}.bat`,
      tgFeatureEnabled: db.getSetting('tg_feature_enabled', '0') === '1',
    });
  }

  console.log(
    `  ${paint(C.bGreen + C.bold, `[LIVE · ${INSTANCE_NAME}]`)} Panel listening on ` +
    paint(C.bCyan, `${started.https ? 'https' : 'http'}://0.0.0.0:${started.port}/${server.getSecretPath()}`)
  );

  // Enable CrimsonX Ultra-Speed Turbo route out-of-the-box unless admin explicitly disabled it in Settings!
  // Thanks to Xray's `turbo-balancer` (leastPing + exit-1 fallback), the dedicated `⚡ CrimsonX توربو`
  // config appears immediately as #1 in every customer's Subscription and auto-switches to 35+ Mbps
  // CrimsonX the instant port 10919 connects (zero downtime even if CrimsonX is started later!).
  if (db.getSetting('crimson_user_configured', '0') !== '1' && db.getSetting('crimson_enabled', '0') !== '1') {
    db.setSetting('crimson_enabled', '1');
  }
  if (db.getSetting('crimson_enabled', '0') === '1') {
    const cCfg = crimson.getConfig();
    const liveNow = await isTcpPortOpen(cCfg.host, cCfg.port, 500);
    if (liveNow) {
      console.log(`  ${paint(C.bYellow + C.bold, '[TURBO]')} Live CrimsonX proxy active on ${cCfg.host}:${cCfg.port} — #1 Ultra-Speed subscription config LIVE!`);
    } else {
      console.log(`  ${paint(C.bYellow + C.bold, '[TURBO]')} CrimsonX Turbo slot active in Subscriptions (waiting for CrimsonX on ${cCfg.host}:${cCfg.port}; auto-failover active).`);
    }
    await crimson.start();
  }

  // Auto-start ExitPool & Xray if binaries are present
  if (lantern.isInstalled()) {
    await lantern.start();
  } else {
    console.log(`  ${paint(C.bYellow + C.bold, '[WARN]')} bin/lantern.exe not found — place it in bin/ then click Start inside the panel.`);
  }

  if (xray.isInstalled()) {
    await xray.start();
  } else {
    xray.writeConfigFile();
    console.log(`  ${paint(C.bYellow + C.bold, '[WARN]')} bin/xray.exe not found — config generated; place it in bin/ then click Start inside the panel.`);
  }

  // Auto-start Telegram Bot ONLY if the Telegram module feature flag is enabled AND bot is turned on
  if (db.getSetting('tg_feature_enabled', '0') === '1' && db.getSetting('tg_enabled') === '1' && db.getSetting('tg_bot_token')) {
    telegram.start().catch(() => {});
  }

  console.log(`  ${paint(C.dim, 'Tip: Run new-panel.bat or menu.bat [8] anytime to create a 2nd/3rd panel on this VPS.')}\n`);

  // Automatic Let's Encrypt renewal loop (essential for 6-day shortlived IP certificates)
  acme.startAutoRenewLoop(db, {
    onLog: (m) => console.log(`  ${paint(C.bCyan, '[SSL]')} ${m}`),
    onRenewed: async () => {
      server.reloadTlsContext();
      await xray.reload();
    },
  });

  // Graceful shutdown
  const shutdown = async (sig) => {
    console.log(`\n  ${paint(C.bYellow, `[STOP · ${INSTANCE_NAME}] Signal ${sig} received — shutting down safely...`)}`);
    telegram.stop();
    crimson.stop();
    xray.stop();
    lantern.stop();
    await server.stop();
    db.close();
    process.exit(0);
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

main().catch((err) => {
  console.error(`\n  ${paint(C.bRed + C.bold, '[FATAL]')}`, err && err.stack ? err.stack : err);
  process.exit(1);
});
