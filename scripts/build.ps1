param()
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$crates = @('grabe-daemon', 'grabe-cli', 'grabe-ui', 'grabe-replay')
foreach ($crate in $crates) {
    Write-Host "Building $crate in release mode..."
    $ErrorActionPreference = 'Continue'
    $output = & cargo build --release -p $crate 2>&1 | ForEach-Object {
        $line = "$_"
        Write-Host $line
        $line
    }
    $exitCode = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    if ($exitCode -ne 0) {
        Write-Host "Build failed for $crate. The last 30 output lines are:" -ForegroundColor Red
        $output | Select-Object -Last 30 | ForEach-Object { Write-Host $_ }
        Write-Host 'Next: fix the first reported compiler or dependency error, then run .\scripts\build.ps1 again.'
        exit $exitCode
    }
    Write-Host "PASS: $crate release build completed."
}
Write-Host "Next: run .\scripts\run-demo.ps1 to start the demo."
