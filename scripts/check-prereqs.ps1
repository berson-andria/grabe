param()

$ErrorActionPreference = 'Continue'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path

function Write-Check {
    param([string]$Name, [bool]$Passed, [string]$Detail, [switch]$Warning)
    if ($Warning) {
        Write-Host "WARN: $Name - $Detail" -ForegroundColor Yellow
    } elseif ($Passed) {
        Write-Host "PASS: $Name - $Detail" -ForegroundColor Green
    } else {
        Write-Host "FAIL: $Name - $Detail" -ForegroundColor Red
    }
}

$psOk = $PSVersionTable.PSVersion.Major -ge 5
Write-Check 'PowerShell version' $psOk "PowerShell $($PSVersionTable.PSVersion); use Windows PowerShell 5.1 or newer."

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
$elevated = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Check 'Current shell elevation' $true $(if ($elevated) { 'This shell is elevated; run the scripts as a normal user.' } else { 'Running as a normal user.' }) -Warning:$elevated

$git = Get-Command git -ErrorAction SilentlyContinue
Write-Check 'Git' ($null -ne $git) $(if ($git) { (& git --version 2>&1 | Select-Object -First 1) } else { 'Install Git, then open a new PowerShell window.' })

$rustc = Get-Command rustc -ErrorAction SilentlyContinue
$cargo = Get-Command cargo -ErrorAction SilentlyContinue
$rustOk = ($null -ne $rustc) -and ($null -ne $cargo)
$rustDetail = if ($rustOk) { "$(rustc --version); $(cargo --version)" } else { 'Install Rust with rustup, then open a new PowerShell window.' }
Write-Check 'Rust compiler and Cargo' $rustOk $rustDetail

$vswhereRoots = @()
foreach ($base in @(${env:ProgramFiles(x86)}, $env:ProgramFiles)) {
    if ($base) { $vswhereRoots += Join-Path $base 'Microsoft Visual Studio\Installer\vswhere.exe' }
}
$vswhere = $vswhereRoots | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
$msvc = $false
if ($vswhere) {
    $install = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
    $msvc = -not [string]::IsNullOrWhiteSpace(($install | Select-Object -First 1))
}
Write-Check 'MSVC build tools' $msvc $(if ($msvc) { "Found Visual Studio build tools at $($install | Select-Object -First 1)." } else { 'Install Visual Studio Build Tools with the C++ build tools workload.' })

$webViewRoots = @(
    (Join-Path $env:ProgramFiles 'Microsoft\EdgeWebView\Application'),
    (Join-Path ${env:ProgramFiles(x86)} 'Microsoft\EdgeWebView\Application'),
    (Join-Path $env:LOCALAPPDATA 'Microsoft\EdgeWebView\Application')
) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }
$webView = $false
foreach ($root in $webViewRoots) {
    if (Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue | Where-Object { Test-Path (Join-Path $_.FullName 'msedgewebview2.exe') } | Select-Object -First 1) { $webView = $true; break }
}
Write-Check 'WebView2 runtime' $webView $(if ($webView) { 'A WebView2 runtime was found.' } else { 'Install the Microsoft Edge WebView2 Runtime, then try opening the UI again.' })

$internet = $false
try { $internet = Test-NetConnection -ComputerName 'static.rust-lang.org' -Port 443 -InformationLevel Quiet -WarningAction SilentlyContinue } catch { $internet = $false }
Write-Check 'Internet access' $internet $(if ($internet) { 'Reachable; needed for the first Cargo build if crates are not cached.' } else { 'No connection was confirmed; connect to the internet before the first build if dependencies are not cached.' })

# Search only roots discovered from this machine's environment and standard user folders.
$searchRoots = @()
foreach ($base in @(
    $env:LOCALAPPDATA,
    $env:PROGRAMFILES,
    ${env:ProgramFiles(x86)},
    (Join-Path $env:USERPROFILE 'Desktop'),
    (Join-Path $env:USERPROFILE 'Downloads'),
    (Join-Path $env:USERPROFILE 'Documents')
)) {
    if ($base -and (Test-Path -LiteralPath $base)) { $searchRoots += (Resolve-Path -LiteralPath $base).Path }
}
$searchRoots = $searchRoots | Select-Object -Unique
$foundBundle = $null
foreach ($root in $searchRoots) {
    try {
        $candidate = Get-ChildItem -LiteralPath $root -Filter 'firefox.exe' -File -Recurse -Depth 5 -ErrorAction SilentlyContinue | Where-Object {
            $ini = Join-Path $_.DirectoryName 'application.ini'
            if (-not (Test-Path -LiteralPath $ini)) { return $false }
            $body = Get-Content -LiteralPath $ini -Raw -ErrorAction SilentlyContinue
            return ($body -match '(?im)^\[App\]\s*$[\s\S]*?^Name=.*Tor')
        } | Select-Object -First 1
        if ($candidate) { $foundBundle = $candidate; break }
    } catch { }
}
if ($foundBundle) {
    Write-Host "INFO: Tor Browser markers found: firefox.exe, application.ini, and [App] Name containing Tor at $($foundBundle.DirectoryName)."
} else {
    Write-Host 'INFO: No Tor Browser markers found (firefox.exe, application.ini, and [App] Name containing Tor). Install or locate the bundle before a real-browser demo.'
}

Write-Host "Next: if every required check passed, run .\scripts\build.ps1 from any directory. A Tor Browser result is informational."
