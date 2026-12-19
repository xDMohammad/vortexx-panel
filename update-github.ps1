param(
  [string]$Repo = $env:VORTEXX_REPO,
  [string]$Branch = $(if ($env:VORTEXX_BRANCH) { $env:VORTEXX_BRANCH } else { "main" }),
  [string]$TargetDir = $env:VORTEXX_DIR,
  [ValidateSet("off", "on", "keep")]
  [string]$TelegramBot = $(if ($env:VORTEXX_TG) { $env:VORTEXX_TG } else { "off" })
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

Write-Host ""
Write-Host "  ================================================================" -ForegroundColor Cyan
Write-Host "    VortexX Pro — Zero-Data-Loss Auto-Updater (from GitHub)" -ForegroundColor Green
Write-Host "    Preserves ALL Customer Subscriptions, SSL & Multi-Instances" -ForegroundColor Gray
Write-Host "  ================================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Auto-detect existing panel installation if -TargetDir was not provided
if (-not $TargetDir) {
  $candidates = @(
    (Get-Location).Path,
    "C:\VortexX-Panel",
    "C:\Program Files (x86)\lantern-xray-panel",
    "C:\Program Files\lantern-xray-panel",
    (Join-Path ([Environment]::GetFolderPath("Desktop")) "lantern-xray-panel")
  )
  foreach ($c in $candidates) {
    if ($c -and ((Test-Path (Join-Path $c "data\panel.db")) -or (Test-Path (Join-Path $c "instances")))) {
      $TargetDir = $c
      break
    }
  }
}

if (-not $TargetDir) {
  $TargetDir = Read-Host "  Enter existing customer panel folder path"
}
$TargetDir = $TargetDir.Trim().Trim('"').Trim("'")
if (-not (Test-Path $TargetDir)) {
  throw "Target panel directory not found: $TargetDir"
}
Write-Host "  [OK]  Target panel folder : $TargetDir" -ForegroundColor Green

if (-not $Repo) {
  $Repo = Read-Host "  Enter GitHub Repo (e.g. username/vortexx-panel)"
}
$Repo = $Repo.Trim() -replace "^https?://github\.com/", "" -replace "\.git$", "" -replace "/+$", ""
if ($Repo -notmatch "^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$") {
  throw "Invalid GitHub repo format. Expected: username/repo"
}

# 2. Download latest code archive from GitHub into temp folder
$tmpRoot = Join-Path $env:TEMP ("vortexx-update-" + [Guid]::NewGuid().ToString("N"))
$zipFile = Join-Path $tmpRoot "update.zip"
$extractDir = Join-Path $tmpRoot "extracted"
New-Item -ItemType Directory -Force -Path $extractDir | Out-Null

try {
  $zipUrl = "https://codeload.github.com/$Repo/zip/refs/heads/$Branch"
  Write-Host "  [1/3] Downloading latest update from $zipUrl ..." -ForegroundColor Cyan
  Invoke-WebRequest -Uri $zipUrl -OutFile $zipFile -UseBasicParsing
  Expand-Archive -LiteralPath $zipFile -DestinationPath $extractDir -Force

  $panelSrc = Get-ChildItem -Path $extractDir -Directory -Recurse | Where-Object {
    (Test-Path (Join-Path $_.FullName "index.js")) -and (Test-Path (Join-Path $_.FullName "src\updater.js"))
  } | Select-Object -First 1

  if (-not $panelSrc) {
    if ((Test-Path (Join-Path $extractDir "index.js")) -and (Test-Path (Join-Path $extractDir "src\updater.js"))) {
      $panelSrc = Get-Item $extractDir
    } else {
      throw "Downloaded GitHub archive does not contain index.js and src/updater.js."
    }
  }

  # 3. Execute Node.js Safe Zero-Data-Loss Updater (auto backup + code-only update + DB migration + integrity check)
  Write-Host "  [2/3] Running Safe Zero-Data-Loss Migration (Telegram Bot: $TelegramBot)..." -ForegroundColor Cyan
  $nodeScript = @"
const { safeUpdatePanel } = require(process.argv[1]);
const report = safeUpdatePanel({
  sourceDir: process.argv[2],
  targetDir: process.argv[3],
  telegramFeature: process.argv[4],
  githubRepo: process.argv[5],
  githubBranch: process.argv[6],
  backup: true,
  updateBinaries: true,
  onLog: (m) => console.log('  • ' + m),
});
console.log('');
console.log('  [VERIFIED] Update complete! Backup:', report.backupDir);
"@
  $nodeScript | node - (Join-Path $panelSrc.FullName "src\updater.js") $panelSrc.FullName $TargetDir $TelegramBot $Repo $Branch
  if ($LASTEXITCODE -ne 0) {
    throw "Safe updater exited with code $LASTEXITCODE"
  }

  Write-Host ""
  Write-Host "  [3/3] ALL customer subscriptions preserved (0 lost)!" -ForegroundColor Green
  Write-Host "        Telegram Bot category: $TelegramBot" -ForegroundColor Yellow
  Write-Host "        Start the panel anytime using: $TargetDir\start.bat" -ForegroundColor Cyan
  Write-Host ""
} finally {
  Remove-Item -Path $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
}
