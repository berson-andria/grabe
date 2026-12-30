param(
    [ValidateSet('dry-run', 'suspend', 'terminate')]
    [string]$Contain = 'dry-run',
    [switch]$WithAttackDemo,
    [string]$Bundle
)
$ErrorActionPreference = 'Stop'
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'This PowerShell window is elevated. Next: close it, open PowerShell normally, and run .\scripts\run-demo.ps1 again so the UI stays at normal user level.'
}
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$dataDir = Join-Path $repo 'demo-data'
$daemon = Join-Path $repo 'target\release\grabe-daemon.exe'
$cli = Join-Path $repo 'target\release\grabe.exe'
$ui = Join-Path $repo 'target\release\grabe-ui.exe'
$config = Join-Path $repo 'config\config.toml'
$threats = Join-Path $repo 'threats'

foreach ($required in @($daemon, $cli, $ui)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) { throw "Required release file is missing: $required. Next: run .\scripts\build.ps1." }
}
if (-not (Test-Path -LiteralPath (Join-Path $dataDir 'audit.key') -PathType Leaf)) {
    Write-Host 'No demo audit key exists. Initializing the demo data directory now...'
    & $daemon init --data-dir $dataDir
    if ($LASTEXITCODE -ne 0) { throw 'Demo initialization failed. Next: check the message above and rerun this script.' }
} else {
    Write-Host 'Existing demo audit key found; keeping the current demo data.'
}

$daemonArgs = @('run', '--config', $config, '--threats', $threats, '--data-dir', $dataDir, '--contain', $Contain)
if ($Bundle) {
    $bundlePath = (Resolve-Path -LiteralPath $Bundle -ErrorAction Stop).Path
    $daemonArgs += @('--bundle-dir', $bundlePath)
}
if ($WithAttackDemo) { $daemonArgs += @('--bundle-dir', (Join-Path $dataDir 'fake-bundle\Browser')) }

Write-Host "Starting the daemon with $Contain containment. Windows will ask for administrator permission."
try {
    $daemonArgumentLine = (($daemonArgs | ForEach-Object { '"' + ([string]$_).Replace('"', '\"') + '"' }) -join ' ')
    $daemonProcess = Start-Process -FilePath $daemon -ArgumentList $daemonArgumentLine -WorkingDirectory $repo -Verb RunAs -PassThru
} catch {
    throw "The elevated daemon did not start (the permission prompt may have been declined). Next: run this script again and approve the prompt, or choose Cancel and use replay mode. Details: $($_.Exception.Message)"
}

$logDir = Join-Path $dataDir 'logs'
$deadline = (Get-Date).AddSeconds(15)
$recordFound = $false
while ((Get-Date) -lt $deadline) {
    if ($daemonProcess.HasExited) { throw "The daemon closed before writing a log record. Next: read the daemon window for its error and fix it before retrying." }
    if (Test-Path -LiteralPath $logDir) {
        $record = Get-ChildItem -LiteralPath $logDir -Filter '*.jsonl' -File -ErrorAction SilentlyContinue | Where-Object { $_.Length -gt 0 } | Select-Object -First 1
        if ($record) { $recordFound = $true; break }
    }
    Start-Sleep -Milliseconds 250
}
if (-not $recordFound) { throw 'The daemon did not write its first log record within 15 seconds. Next: check the elevated daemon window and ETW troubleshooting in docs\RUNBOOK.md.' }

$env:GRABE_CLI = $cli
Write-Host 'Starting the UI as the current normal user...'
$uiArgumentLine = '--data-dir "' + $dataDir.Replace('"', '\"') + '"'
Write-Host ('Exact command: "' + $ui + '" ' + $uiArgumentLine)
Start-Process -FilePath $ui -ArgumentList $uiArgumentLine -WorkingDirectory $repo
Write-Host "Demo is running. Data: $dataDir. Containment: $Contain."
Write-Host 'Next: present the quiet browsing act. For the attack act, run .\scripts\demo-attack.ps1 in another normal PowerShell window.'
Write-Host 'To verify the log, run: & $env:GRABE_CLI --data-dir "<repo>\demo-data" log verify'
Write-Host 'To stop: run .\scripts\stop-demo.ps1 and follow its instruction to press Ctrl+C in the daemon window.'
