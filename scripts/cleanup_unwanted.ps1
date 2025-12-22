# List and remove common unwanted workspace artifacts.
param(
    [switch]$DryRun
)
$patterns = @(
    'target',
    '.vs',
    '.vscode',
    '*.log',
    '*.tmp',
    '.DS_Store',
    'Thumbs.db'
)
Write-Host "This will remove the following patterns from the workspace:`n"
foreach ($p in $patterns) { Write-Host " - $p" }
if ($DryRun) { Write-Host "Dry-run mode: no deletions will be performed."; exit 0 }
Write-Host "To proceed, type exact confirmation: I CONFIRM CLEAN WORKSPACE"
$resp = Read-Host 'Confirmation'
if ($resp -ne 'I CONFIRM CLEAN WORKSPACE') { Write-Host "Confirmation mismatch; aborting."; exit 1 }
foreach ($p in $patterns) {
    Write-Host "Processing pattern: $p"
    $matches = Get-ChildItem -Path . -Recurse -Force -Filter $p -ErrorAction SilentlyContinue
    foreach ($m in $matches) {
        try {
            if ($m.PSIsContainer) {
                Write-Host "Removing directory: $($m.FullName)"
                Remove-Item -LiteralPath $m.FullName -Recurse -Force -ErrorAction Stop
            } else {
                Write-Host "Removing file: $($m.FullName)"
                Remove-Item -LiteralPath $m.FullName -Force -ErrorAction Stop
            }
        } catch {
            Write-Warning "Failed to remove $($m.FullName): $($_.Exception.Message)"
        }
    }
}
Write-Host "Cleanup completed."