param()
$ErrorActionPreference = 'Continue'
Write-Host 'Please press Ctrl+C in the elevated daemon window now.'
Write-Host 'Waiting up to 20 seconds for the daemon to close...'
$deadline = (Get-Date).AddSeconds(20)
do {
    $running = Get-Process -Name 'grabe-daemon' -ErrorAction SilentlyContinue
    if (-not $running) { Write-Host 'The daemon has stopped. Next: verify the log with grabe log verify.'; exit 0 }
    Start-Sleep -Milliseconds 500
} while ((Get-Date) -lt $deadline)
Write-Host 'The daemon is still running after 20 seconds. Stopping the grabe-daemon process now.'
$cleanup = "Get-Process -Name 'grabe-daemon' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; & logman stop grabe-etw -ets"
$encodedCleanup = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cleanup))
$powershell = Join-Path $PSHOME 'powershell.exe'
try {
    Start-Process -FilePath $powershell -ArgumentList "-NoProfile -EncodedCommand $encodedCleanup" -Verb RunAs -Wait
    Write-Host 'The elevated cleanup was requested. Next: verify the log with grabe log verify. If logman reported no session, it was already stopped.'
} catch {
    Write-Host "The daemon is still running because elevated cleanup could not start. Next: run this script again and approve the permission prompt, or stop the daemon and ETW session manually. Details: $($_.Exception.Message)" -ForegroundColor Red
}
