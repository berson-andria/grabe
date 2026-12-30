param(
  [ValidateSet("off","dry-run","suspend","terminate")]
  [string]$Contain = "dry-run",
  [string]$Bundle = "C:\Users\Cost\Desktop\Tor Browser\Browser"
)
$repo = (Get-Location).Path
$dataDir = 'C:\dev\grabe-demo'
$daemonArgs = "run --config `"$repo\config\config.toml`" --threats `"$repo\threats`" --data-dir `"$dataDir`" --bundle-dir `"$Bundle`" --contain $Contain"
Start-Process -FilePath "$repo\target\debug\grabe-daemon.exe" -ArgumentList $daemonArgs -Verb RunAs -WorkingDirectory $repo
$env:GRABE_CLI = "$repo\target\debug\grabe.exe"
Start-Process -FilePath "$repo\target\debug\grabe-ui.exe" -ArgumentList @('--data-dir', $dataDir) -WorkingDirectory $repo
