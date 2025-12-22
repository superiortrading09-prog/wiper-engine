Wipe wrappers (SanDisk E:)

Files included:
- `run_wipe_quick.ps1`: Safe wrapper that verifies disk identity and invokes `wiper-engine --wipe-usb E --mode quick` (no DiskPart).
- `run_wipe_full.ps1`: Safe wrapper that verifies disk identity and invokes `wiper-engine --wipe-usb E --mode full` (no DiskPart; full wipe zeros the disk).

Usage (inspect before running):
1. Verify the target disk is still the SanDisk device (expect Disk Number 1):
   ```powershell
   Get-Disk | Format-Table Number,FriendlyName,Model,SerialNumber,Size,IsReadOnly,IsOffline -AutoSize
   ```

2. Run wrapper (Administrator PowerShell) and type the exact confirmation phrase when prompted:
   ```powershell
   Set-Location <repo root>
   # Quick (fast):
   .\scripts\run_wipe_quick.ps1
   # Full (zero entire disk; slow):
   .\scripts\run_wipe_full.ps1
   ```

Notes & Warnings:
- These wrappers now call `wiper-engine` which performs wiping without relying on DiskPart.
- These operations DESTROY ALL DATA on the selected disk; they are irreversible. Ensure backups exist and that Disk > Number 1 is indeed the physical SanDisk device before running.
- If `Format-Volume` or `New-Partition` commands are needed after a wipe, administrative privileges are required; the tool will print clear errors if those operations fail due to lack of elevation.

If you want me to run one of these (or generate an alternative script), reply with the exact confirmation phrase shown in the wrappers.
