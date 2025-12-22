# Wrapper to run full wipe (clean all) for E: using the `wiper-engine` tool
Write-Host "Important: This will DESTROY all data on the target device and will ZERO the entire disk (may take a long time)."
Write-Host "To proceed, type the exact confirmation phrase: I CONFIRM ERASE E: FULL"
$resp = Read-Host 'Confirmation'
if ($resp -ne 'I CONFIRM ERASE E: FULL') {
    Write-Host "Confirmation mismatch; aborting."; exit 1
}
# Sanity check: confirm disk 1 is the SanDisk device
$disk = Get-Disk -Number 1 -ErrorAction SilentlyContinue
if (-not $disk) { Write-Host "Disk 1 not found; aborting."; exit 1 }
if ($disk.FriendlyName -notlike '*SanDisk*') {
    Write-Host "Warning: Disk 1 does not appear to be SanDisk (found: $($disk.FriendlyName)). Aborting."; exit 1
}
# choose binary path (prefer release build)
$cwd = Split-Path -Parent $PSCommandPath
$releasePath = Join-Path $cwd '..\target\release\wiper-engine.exe'
$debugPath = Join-Path $cwd '..\target\debug\wiper-engine.exe'
$exe = if (Test-Path $releasePath) { $releasePath } elseif (Test-Path $debugPath) { $debugPath } else { Write-Host "wiper-engine binary not found in target/; please build first."; exit 1 }
Write-Host "Invoking: $exe --wipe-usb E --mode full"
& $exe --wipe-usb E --mode full
if ($LASTEXITCODE -ne 0) { Write-Host "wiper-engine failed with exit code $LASTEXITCODE"; exit $LASTEXITCODE }
Write-Host "wiper-engine completed (verify disk state using Get-Disk/Get-Partition/Get-Volume)."