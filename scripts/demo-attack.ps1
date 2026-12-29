param([ValidateRange(1, 300)][int]$Seconds = 40)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$browserDir = Join-Path $repo 'demo-data\fake-bundle\Browser'
$fakeFirefox = Join-Path $browserDir 'firefox.exe'
if (-not (Test-Path -LiteralPath $fakeFirefox -PathType Leaf)) {
    New-Item -ItemType Directory -Path $browserDir -Force | Out-Null
    $cmd = Join-Path $env:WINDIR 'System32\cmd.exe'
    if (-not (Test-Path -LiteralPath $cmd -PathType Leaf)) { throw 'Windows cmd.exe could not be found. Next: check the Windows installation and try again.' }
    # Harmless stand-in: this copy is cmd.exe renamed to firefox.exe for the demo.
    Copy-Item -LiteralPath $cmd -Destination $fakeFirefox
    Write-Host 'Created the harmless cmd.exe stand-in at demo-data\fake-bundle\Browser\firefox.exe.'
}
$argumentLine = "/c `"cmd /c ping -n $Seconds 127.0.0.1`""
Write-Host "Starting the harmless attack stand-in for about $Seconds seconds..."
Start-Process -FilePath $fakeFirefox -ArgumentList $argumentLine -WorkingDirectory $browserDir
Write-Host 'Next: look at the grabe UI for the Firefox process alert and its dry-run containment result. Verify details with grabe log verify.'
