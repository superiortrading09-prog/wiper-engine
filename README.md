# Integration and CI

Run the provided integration scripts to validate the repository and runtime behavior.

- Windows (PowerShell):

```powershell
# run from repository root
.\scripts\integration.ps1
```

- POSIX (Linux/macOS):

```bash
chmod +x ./scripts/ci-run.sh
./scripts/ci-run.sh
```

The repository includes a GitHub Actions workflow at `.github/workflows/ci.yml` that runs format, lint, tests and build on Ubuntu and Windows runners.

IPC note:
- When started with `--ipc` the tool persists the bound address into `ipc.addr` so external scripts/tests can connect. The IPC protocol is line-delimited JSON. Example request:

```json
{"action":"verify_log"}
```

The server will respond with a JSON string like `"audit log valid"` or `"audit log tampered"`.

Safety:
- Integration scripts and tests run only non-destructive commands. Do not run destructive flags such as `--wipe-hdd` or `--clear-tpm` unless you explicitly intend to perform those operations.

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
\n[ci] tiny commit: prepare PR
