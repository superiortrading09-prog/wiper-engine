wiper-engine
============

Small Windows-focused audit & wipe tooling.

Usage
-----
- Build release:

```powershell
cargo build --release
```

- Verify audit log (non-destructive):

```powershell
target\release\wiper-engine.exe --verify-log
```

- Detect NVMe (runs PowerShell `Get-Disk`):

```powershell
target\release\wiper-engine.exe --detect-nvme
```

- Start IPC server (writes `ipc.addr` with bound address):

```powershell
# starts server and writes ipc.addr with the actual bound address
target\release\wiper-engine.exe --ipc
```

IPC protocol
------------
- Connect to the TCP address in `ipc.addr` (or 127.0.0.1:8765 if you configured it so).
- Send a single-line JSON command, e.g. `{"action":"verify_log"}` followed by newline.
- Server responds with a single-line JSON string result.

Notes
-----
- The tool writes an audit log to `audit.log` by default. Override with `AUDIT_LOG` env var.
- For tests, the code uses temporary per-test audit logs to avoid races.
- On IPC shutdown (Ctrl-C) the server removes `ipc.addr`.

Security
--------
- Several operations are destructive (`--wipe-hdd`, `--clear-tpm`). The tool refuses to run them when BitLocker or Secure Boot are detected.
- Use with caution.
