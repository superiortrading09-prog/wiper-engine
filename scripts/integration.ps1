<#
Integration script (Windows PowerShell)
- Formats, lints, tests, builds release
- Runs non-destructive runtime checks and an IPC verification
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Write-Host "== Integration: format, lint, test, build =="
cargo fmt
cargo clippy -- -D warnings
cargo test
cargo build --release

Write-Host "== Integration: runtime non-destructive checks =="
$exe = Join-Path -Path (Get-Location) -ChildPath 'target\release\wiper-engine.exe'
if (-Not (Test-Path $exe)) {
    Write-Error "Release binary not found: $exe"
    exit 2
}

& $exe --verify-log
& $exe --detect-nvme

Write-Host "== Integration: start IPC server and run IPC verify =="
$proc = Start-Process -FilePath $exe -ArgumentList '--ipc' -NoNewWindow -PassThru
try {
    $addrFile = Join-Path -Path (Get-Location) -ChildPath 'ipc.addr'
    $wait = 0
    while (-not (Test-Path $addrFile) -and $wait -lt 20) {
        Start-Sleep -Milliseconds 250
        $wait += 1
    }
    if (-not (Test-Path $addrFile)) {
        Write-Error "ipc.addr not created"
        throw "ipc.addr missing"
    }
    $addr = Get-Content $addrFile -Raw
    Write-Host "ipc.addr: $addr"
    $parts = $addr -split ':'
    $h = $parts[0]
    $port = [int]$parts[1]

    $client = New-Object System.Net.Sockets.TcpClient($h, $port)
    $stream = $client.GetStream()
    $sw = New-Object System.IO.StreamWriter($stream)
    $sw.AutoFlush = $true
    $sw.WriteLine('{"action":"verify_log"}')
    $sr = New-Object System.IO.StreamReader($stream)
    $resp = $sr.ReadLine()
    Write-Host "IPC RESPONSE: $resp"
    $client.Close()
} finally {
    if ($proc -and $proc.Id) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item ipc.addr -ErrorAction SilentlyContinue
}

Write-Host "Integration script completed successfully."
exit 0
