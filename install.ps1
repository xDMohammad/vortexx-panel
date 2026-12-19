param(
  [string]$Repo = $env:VORTEXX_REPO,
  [string]$Branch = $(if ($env:VORTEXX_BRANCH) { $env:VORTEXX_BRANCH } else { "main" }),
  [string]$InstallDir = $(if ($env:VORTEXX_DIR) { $env:VORTEXX_DIR } else { "C:\VortexX-Panel" })
)

$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

Write-Host ""
Write-Host "  ================================================================" -ForegroundColor Cyan
Write-Host "    VortexX Pro — 1-Click Automatic Windows VPS Installer" -ForegroundColor Green
Write-Host "  ================================================================" -ForegroundColor Cyan
Write-Host ""

if (-not $Repo) {
  $Repo = Read-Host "  Enter GitHub Repo (e.g. username/vortexx-panel)"
}
$Repo = $Repo.Trim() -replace "^https?://github\.com/", "" -replace "\.git$", "" -replace "/+$", ""
if ($Repo -notmatch "^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$") {
  throw "Invalid GitHub repo format. Expected: username/repo"
}

# 1. Ensure Node.js >= 22 is installed
$nodeCmd = Get-Command node -ErrorAction SilentlyContinue
if (-not $nodeCmd) {
  Write-Host "  [1/4] Node.js not found — installing Node.js LTS automatically..." -ForegroundColor Yellow
  $winget = Get-Command winget -ErrorAction SilentlyContinue
  if ($winget) {
    winget install -e --id OpenJS.NodeJS.LTS --accept-source-agreements --accept-package-agreements
  } else {
    $msiPath = Join-Path $env:TEMP "nodejs-lts-x64.msi"
    Write-Host "        Downloading Node.js 22 LTS installer..." -ForegroundColor Gray
    Invoke-WebRequest -Uri "https://nodejs.org/dist/v22.14.0/node-v22.14.0-x64.msi" -OutFile $msiPath -UseBasicParsing
    Start-Process msiexec.exe -ArgumentList "/i `"$msiPath`" /qn /norestart" -Wait
    Remove-Item $msiPath -Force -ErrorAction SilentlyContinue
  }
  $env:Path = "$env:ProgramFiles\nodejs;" + [System.Environment]::GetEnvironmentVariable("Path", "Machine") + ";" + [System.Environment]::GetEnvironmentVariable("Path", "User")
  $nodeCmd = Get-Command node -ErrorAction SilentlyContinue
  if (-not $nodeCmd) {
    throw "Node.js installation finished but 'node' is not in PATH yet. Close PowerShell, reopen it, and run install.ps1 again."
  }
}
Write-Host "  [OK]  Node.js detected: $(& node -v)" -ForegroundColor Green

# 2. Download latest release/branch archive from GitHub
$tmpRoot = Join-Path $env:TEMP ("vortexx-install-" + [Guid]::NewGuid().ToString("N"))
$zipFile = Join-Path $tmpRoot "repo.zip"
$extractDir = Join-Path $tmpRoot "extracted"
New-Item -ItemType Directory -Force -Path $extractDir | Out-Null

try {
  $zipUrl = "https://codeload.github.com/$Repo/zip/refs/heads/$Branch"
  Write-Host "  [2/4] Downloading VortexX Pro from $zipUrl ..." -ForegroundColor Cyan
  Invoke-WebRequest -Uri $zipUrl -OutFile $zipFile -UseBasicParsing
  Expand-Archive -LiteralPath $zipFile -DestinationPath $extractDir -Force

  # Locate folder containing index.js & src\db.js
  $panelSrc = Get-ChildItem -Path $extractDir -Directory -Recurse | Where-Object {
    (Test-Path (Join-Path $_.FullName "index.js")) -and (Test-Path (Join-Path $_.FullName "src\db.js"))
  } | Select-Object -First 1

  if (-not $panelSrc) {
    if ((Test-Path (Join-Path $extractDir "index.js")) -and (Test-Path (Join-Path $extractDir "src\db.js"))) {
      $panelSrc = Get-Item $extractDir
    } else {
      throw "Could not find index.js and src/db.js inside the downloaded GitHub archive."
    }
  }

  # 3. Copy files safely (if existing data/ is present in $InstallDir, NEVER overwrite it!)
  Write-Host "  [3/4] Installing into $InstallDir ..." -ForegroundColor Cyan
  New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null

  $items = Get-ChildItem -Path $panelSrc.FullName -Force
  foreach ($item in $items) {
    if ($item.Name -in @("data", "instances", "backups", ".git")) { continue }
    $dest = Join-Path $InstallDir $item.Name
    Copy-Item -Path $item.FullName -Destination $dest -Recurse -Force
  }
  New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir "data") | Out-Null

  # 4. Create Desktop shortcuts automatically
  Write-Host "  [4/4] Creating Desktop shortcuts..." -ForegroundColor Cyan
  try {
    $desktop = [Environment]::GetFolderPath("Desktop")
    $ws = New-Object -ComObject WScript.Shell
    $sc1 = $ws.CreateShortcut((Join-Path $desktop "VortexX Pro Panel.lnk"))
    $sc1.TargetPath = Join-Path $InstallDir "start.bat"
    $sc1.WorkingDirectory = $InstallDir
    $sc1.Save()

    $sc2 = $ws.CreateShortcut((Join-Path $desktop "VortexX Pro Menu.lnk"))
    $sc2.TargetPath = Join-Path $InstallDir "menu.bat"
    $sc2.WorkingDirectory = $InstallDir
    $sc2.Save()
  } catch {
    Write-Host "  [WARN] Could not create Desktop shortcut: $($_.Exception.Message)" -ForegroundColor Yellow
  }

  Write-Host ""
  Write-Host "  [READY] VortexX Pro installed at: $InstallDir" -ForegroundColor Green
  Write-Host "  Launching Setup Wizard & Panel now..." -ForegroundColor Cyan
  Write-Host ""

  Set-Location $InstallDir
  & cmd.exe /c "start.bat"
} finally {
  Remove-Item -Path $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
}
