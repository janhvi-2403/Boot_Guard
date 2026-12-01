<#
  BootGuard - one-click demo launcher (Windows host)

  Starts the BOSS Linux VM in the background (no window), starts the BootGuard
  web app inside it, and opens the console in your browser.
  If the VM cannot be reached, it opens REPLAY mode with the last data recorded on BOSS.

  Usage (PowerShell, from the project folder):
      powershell -ExecutionPolicy Bypass -File scripts\start_demo.ps1
      powershell -ExecutionPolicy Bypass -File scripts\start_demo.ps1 -Replay     # offline replay only
      powershell -ExecutionPolicy Bypass -File scripts\start_demo.ps1 -Stop       # stop web app + shut VM down
#>
param(
    [string]$VmName = "BOSS Linux 10.2",
    [string]$SshUser = "janhvi",
    [int]$SshPort = 2222,
    [int]$WebPort = 8085,
    [string]$SharedPath = "/media/sf_BOSS-BootGuard",
    [switch]$Replay,
    [switch]$NoBrowser,
    [switch]$Stop
)

$ErrorActionPreference = "Continue"
$VBox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"
$Project = Split-Path -Parent $PSScriptRoot
$Url = "http://127.0.0.1:$WebPort/#overview"

function Write-Step($m) { Write-Host "[*] $m" -ForegroundColor Cyan }
function Write-Ok($m) { Write-Host "[+] $m" -ForegroundColor Green }
function Write-Warn2($m) { Write-Host "[!] $m" -ForegroundColor Yellow }

function Test-Web([string]$u) {
    try { $null = Invoke-WebRequest -UseBasicParsing -TimeoutSec 3 $u; return $true } catch { return $false }
}
function Test-Ssh {
    $null = & ssh -p $SshPort -o BatchMode=yes -o ConnectTimeout=3 -o StrictHostKeyChecking=accept-new "$SshUser@127.0.0.1" true 2>$null
    return ($LASTEXITCODE -eq 0)
}
function Start-Replay {
    Write-Warn2 "Opening REPLAY mode (last session recorded on BOSS)."
    $py = (Get-Command python -ErrorAction SilentlyContinue).Source
    if (-not $py) { Write-Warn2 "Python not found on Windows - cannot serve replay."; return }
    Start-Process -WindowStyle Hidden -FilePath $py -ArgumentList "-m", "http.server", "8086", "--bind", "127.0.0.1", "--directory", "`"$Project\webapp`""
    Start-Sleep -Seconds 2
    if (-not $NoBrowser) { Start-Process "http://127.0.0.1:8086/#overview" }
}

if ($Stop) {
    Write-Step "Stopping web app and shutting down the VM..."
    & ssh -p $SshPort -o BatchMode=yes -o ConnectTimeout=3 "$SshUser@127.0.0.1" "bash $SharedPath/scripts/run_webapp.sh stop" 2>$null
    & $VBox controlvm $VmName acpipowerbutton 2>$null
    Write-Ok "Shutdown requested."
    exit 0
}

if ($Replay) { Start-Replay; exit 0 }

if (-not (Test-Path $VBox)) { Write-Warn2 "VirtualBox not found at $VBox"; Start-Replay; exit 1 }

# Already running?
if (Test-Web "http://127.0.0.1:$WebPort/api/status") {
    Write-Ok "BootGuard is already running."
    if (-not $NoBrowser) { Start-Process $Url }; exit 0
}

$running = (& $VBox list runningvms) -match [regex]::Escape("`"$VmName`"")
$info = & $VBox showvminfo $VmName --machinereadable
$hasRule = $info -match 'BootGuard-Web'

if (-not $running) {
    if (-not $hasRule) {
        Write-Step "Adding port forward 127.0.0.1:$WebPort -> VM:$WebPort"
        & $VBox modifyvm $VmName --natpf1 "BootGuard-Web,tcp,127.0.0.1,$WebPort,,$WebPort"
    }
    Write-Step "Starting '$VmName' in the background (headless)..."
    & $VBox startvm $VmName --type headless | Out-Null
} elseif (-not $hasRule) {
    & $VBox controlvm $VmName natpf1 "BootGuard-Web,tcp,127.0.0.1,$WebPort,,$WebPort"
}

Write-Step "Waiting for BOSS to boot (SSH on port $SshPort)..."
$ok = $false
for ($i = 0; $i -lt 60; $i++) { if (Test-Ssh) { $ok = $true; break }; Start-Sleep -Seconds 3 }
if (-not $ok) { Write-Warn2 "BOSS did not respond over SSH within 3 minutes."; Start-Replay; exit 1 }
Write-Ok "BOSS is up."

Write-Step "Starting BootGuard web app inside BOSS..."
& ssh -p $SshPort -o BatchMode=yes "$SshUser@127.0.0.1" "bash $SharedPath/scripts/run_webapp.sh"

for ($i = 0; $i -lt 20; $i++) { if (Test-Web "http://127.0.0.1:$WebPort/api/status") { break }; Start-Sleep -Seconds 1 }
if (Test-Web "http://127.0.0.1:$WebPort/api/status") {
    Write-Ok "BootGuard console: $Url"
    if (-not $NoBrowser) { Start-Process $Url }
} else {
    Write-Warn2 "Web app not reachable on port $WebPort."
    Start-Replay
}
