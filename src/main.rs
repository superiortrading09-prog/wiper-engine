use chrono::Utc;
use ctrlc::set_handler;
use log::{error, info, warn};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::error::Error as StdError;
use std::fmt::{self, Display};
use std::fs::{read_to_string, OpenOptions};
use std::io::BufRead;
use std::io::Write;
use std::io::Seek;
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::thread;
use std::time::Duration;

fn hash(prev: &str, cur: &str) -> String {
    let mut h = Sha256::new();
    h.update(prev.as_bytes());
    h.update(cur.as_bytes());
    format!("{:x}", h.finalize())
}

/// Read current chain head from `audit.log`. Returns `GENESIS` when file missing or empty.
fn get_chain_head() -> String {
    let path = std::env::var("AUDIT_LOG").unwrap_or_else(|_| "audit.log".to_string());
    if let Ok(data) = read_to_string(&path) {
        if let Some(last) = data.lines().last() {
            // last line format: "<timestamp>|<event>|<hash>"
            if let Some(pos) = last.rfind('|') {
                return last[pos + 1..].to_string();
            }
        }
    }
    String::from("GENESIS")
}

/// Check if BitLocker is active for a given drive (e.g., "C:").
fn bitlocker_protected_for(drive: &str) -> bool {
    // Use manage-bde for wide compatibility
    if let Ok(out) = Command::new("manage-bde").args(["-status", drive]).output() {
        let txt = String::from_utf8_lossy(&out.stdout).to_lowercase();
        if txt.contains("percentage encrypted") || txt.contains("protection status: on") {
            return true;
        }
    }
    // fallback: try PowerShell Get-BitLockerVolume
    if let Ok(out) = Command::new("powershell")
        .args([
            "-Command",
            &format!(
                "Get-BitLockerVolume -MountPoint {} | Select-Object -ExpandProperty ProtectionStatus",
                drive
            ),
        ])
        .output()
    {
        let txt = String::from_utf8_lossy(&out.stdout).to_lowercase();
        if txt.contains('1') || txt.contains("on") || txt.contains("true") {
            return true;
        }
    }
    false
}

/// Check if Secure Boot is enabled (UEFI). Returns true when enabled.
fn secure_boot_enabled() -> bool {
    if let Ok(out) = Command::new("powershell")
        .args(["-Command", "Confirm-SecureBootUEFI"])
        .output()
    {
        let txt = String::from_utf8_lossy(&out.stdout).to_lowercase();
        return txt.contains("true");
    }
    false
}

// Run a PowerShell command and return stdout trimmed
fn run_powershell(cmd: &str) -> Result<String, WiperError> {
    match Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", cmd])
        .output()
    {
        Ok(out) => Ok(String::from_utf8_lossy(&out.stdout).to_string()),
        Err(e) => Err(WiperError::Io(e)),
    }
}

// Parse an argument value supporting both "--key value" and "--key=value" styles
fn parse_arg_value(args: &[String], key: &str) -> Option<String> {
    if let Some(i) = args.iter().position(|a| a == key) {
        if let Some(v) = args.get(i + 1) {
            return Some(v.trim().to_string());
        }
    }
    if let Some(kv) = args.iter().find(|a| a.starts_with(&format!("{}=", key))) {
        if let Some((_, v)) = kv.split_once('=') {
            return Some(v.trim().to_string());
        }
    }
    None
}

fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

/// Given a drive letter like "E:" return the physical disk number if any.
fn get_disk_number_for_drive(drive: &str) -> Result<usize, WiperError> {
    // PowerShell: (Get-Partition -DriveLetter E).DiskNumber
    let letter = drive.trim_end_matches(':').trim();
    let ps = format!("(Get-Partition -DriveLetter {0} | Select-Object -ExpandProperty DiskNumber -ErrorAction Stop)", letter);
    let out = run_powershell(&ps)?;
    let out = out.trim();
    if out.is_empty() {
        return Err(WiperError::Msg(format!("no partition found for {}", drive)));
    }
    // parse number
    let n: usize = out
        .lines()
        .next()
        .ok_or_else(|| WiperError::Msg("empty output".into()))?
        .trim()
        .parse()
        .map_err(|e| WiperError::Msg(format!("parse disk number: {}", e)))?;
    Ok(n)
}

/// Return true when the disk model or bus indicates a removable SanDisk device
fn is_sandisk_removable(disk_number: usize) -> Result<bool, WiperError> {
    let ps = format!("Get-Disk -Number {} | Select-Object -ExpandProperty Model,BusType | ConvertTo-Json -Compress", disk_number);
    let out = run_powershell(&ps)?;
    let txt = out.to_lowercase();
    Ok(txt.contains("sandisk") || txt.contains("san disk") || txt.contains("removable"))
}

// DiskPart usage removed: we perform wipes directly using raw device I/O instead of invoking diskpart.
// The previous diskpart helper was intentionally removed to avoid reliance on Windows diskpart tool.
fn zero_region_physical_disk(disk_number: usize, offset: u64, length: u64) -> Result<(), WiperError> {
    let path = std::env::var("WIPE_TEST_DEVICE").unwrap_or_else(|_| format!("\\.\\PhysicalDrive{}", disk_number));
    let mut f = OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|e| WiperError::Msg(format!("open physical drive {}: {}", path, e)))?;
    // seek
    f.seek(std::io::SeekFrom::Start(offset)).map_err(WiperError::Io)?;
    const CHUNK: usize = 1024 * 1024 * 4; // 4MB
    let zero = vec![0u8; CHUNK];
    let mut remaining = length;
    while remaining > 0 {
        let to_write = std::cmp::min(CHUNK as u64, remaining) as usize;
        f.write_all(&zero[..to_write]).map_err(WiperError::Io)?;
        remaining -= to_write as u64;
    }
    f.flush().map_err(WiperError::Io)?;
    Ok(())
}

fn quick_wipe_physical_disk(disk_number: usize) -> Result<(), WiperError> {
    // Wipe first 10 MiB and last 10 MiB to remove partition tables (MBR/GPT)
    // Query disk size (allow test override via env WIPE_TEST_SIZE_BYTES)
    let size: u64 = if let Ok(s) = std::env::var("WIPE_TEST_SIZE_BYTES") {
        s.parse().map_err(|e| WiperError::Msg(format!("parse WIPE_TEST_SIZE_BYTES: {}", e)))?
    } else {
        let ps = format!("(Get-Disk -Number {} | Select-Object -ExpandProperty Size)", disk_number);
        let out = run_powershell(&ps)?;
        let size_str = out.trim();
        size_str
            .lines()
            .next()
            .ok_or_else(|| WiperError::Msg("empty size".into()))?
            .trim()
            .parse()
            .map_err(|e| WiperError::Msg(format!("parse size: {}", e)))?
    };
    let ten_mib: u64 = 10 * 1024 * 1024;
    // erase first 10 MiB
    let head_len = std::cmp::min(ten_mib, size);
    zero_region_physical_disk(disk_number, 0, head_len)?;
    // erase tail 10 MiB if disk larger
    if size > ten_mib {
        let tail_offset = size - ten_mib;
        let tail_len = ten_mib;
        zero_region_physical_disk(disk_number, tail_offset, tail_len)?;
    }
    Ok(())
}

fn full_wipe_physical_disk(disk_number: usize, show_progress: bool, verbose: bool) -> Result<(), WiperError> {
    // full wipe: single-pass zero entire disk
    // Query disk size (allow test override via env WIPE_TEST_SIZE_BYTES)
    let size: u64 = if let Ok(s) = std::env::var("WIPE_TEST_SIZE_BYTES") {
        s.parse().map_err(|e| WiperError::Msg(format!("parse WIPE_TEST_SIZE_BYTES: {}", e)))?
    } else {
        let ps = format!("(Get-Disk -Number {} | Select-Object -ExpandProperty Size)", disk_number);
        let out = run_powershell(&ps)?;
        let size_str = out.trim();
        size_str
            .lines()
            .next()
            .ok_or_else(|| WiperError::Msg("empty size".into()))?
            .trim()
            .parse()
            .map_err(|e| WiperError::Msg(format!("parse size: {}", e)))?
    };
    let path = std::env::var("WIPE_TEST_DEVICE").unwrap_or_else(|_| format!("\\.\\PhysicalDrive{}", disk_number));
    if verbose {
        println!("Verbose: will open device path: {}", path);
    }
    let mut f = OpenOptions::new()
.write(true)
        .open(&path)
        .map_err(|e| {
            let mut msg = format!("open physical drive {}: {}", path, e);
            if verbose {
                // best-effort include Get-Disk info
                match run_powershell(&format!("Get-Disk -Number {} | ConvertTo-Json -Compress", disk_number)) {
                    Ok(info) => msg = format!("{}; Get-Disk info: {}", msg, info.trim()),
                    Err(_) => msg = format!("{}; Get-Disk info: not available", msg),
                }
                // include a clear, consistent troubleshooting hint so verbose output is useful even when checks fail
                msg = format!("{}; Suggested diagnostics: run 'Get-Disk -Number {}' to verify device visibility; ensure the process is running with Administrator privileges (try 'Run as Administrator')", msg, disk_number);
            }
            WiperError::Msg(msg)
        })?;
    const CHUNK: usize = 1024 * 1024 * 4; // 4MB
    let zero = vec![0u8; CHUNK];
    let mut written: u64 = 0;
    let mut next_print: u64 = if size > 0 { size / 20 } else { 1 }; // 5% steps
    while written < size {
        let to_write = std::cmp::min(CHUNK as u64, size - written) as usize;
        f.write_all(&zero[..to_write]).map_err(WiperError::Io)?;
        written += to_write as u64;
        if show_progress && written >= next_print {
            let pct = (written as f64 / size as f64) * 100.0;
            println!("Progress: {:.0}%", pct);
            next_print += size / 20;
        }
        f.flush().map_err(WiperError::Io)?;
    }
    println!("full wipe: finished writing {} bytes", written);
    Ok(())
}

fn secure_wipe_physical_disk(disk_number: usize, passes: usize, show_progress: bool, verbose: bool) -> Result<(), WiperError> {
    // Secure wipe: multiple passes. Passes: 1=zero, 2=0xFF then 0x00, 3=random,0xFF,0x00
    if passes == 0 {
        return Err(WiperError::Msg("passes must be >= 1".into()));
    }
    // Query disk size (allow test override via env WIPE_TEST_SIZE_BYTES)
    let size: u64 = if let Ok(s) = std::env::var("WIPE_TEST_SIZE_BYTES") {
        s.parse().map_err(|e| WiperError::Msg(format!("parse WIPE_TEST_SIZE_BYTES: {}", e)))?
    } else {
        let ps = format!("(Get-Disk -Number {} | Select-Object -ExpandProperty Size)", disk_number);
        let out = run_powershell(&ps)?;
        let size_str = out.trim();
        size_str
            .lines()
            .next()
            .ok_or_else(|| WiperError::Msg("empty size".into()))?
            .trim()
            .parse()
            .map_err(|e| WiperError::Msg(format!("parse size: {}", e)))?
    };
    let path = std::env::var("WIPE_TEST_DEVICE").unwrap_or_else(|_| format!("\\\\.\\PhysicalDrive{}", disk_number));
    if verbose {
        println!("Verbose: will open device path: {}", path);
    }
    let mut f = OpenOptions::new()
        .write(true)
        .open(&path)
        .map_err(|e| {
            let mut msg = format!("open physical drive {}: {}", path, e);
            if verbose {
                // best-effort include Get-Disk info
                match run_powershell(&format!("Get-Disk -Number {} | ConvertTo-Json -Compress", disk_number)) {
                    Ok(info) => msg = format!("{}; Get-Disk info: {}", msg, info.trim()),
                    Err(_) => msg = format!("{}; Get-Disk info: not available", msg),
                }
                // include a clear, consistent troubleshooting hint so verbose output is useful even when checks fail
                msg = format!("{}; Suggested diagnostics: run 'Get-Disk -Number {}' to verify device visibility; ensure the process is running with Administrator privileges (try 'Run as Administrator')", msg, disk_number);
            }
            WiperError::Msg(msg)
        })?;

    const CHUNK: usize = 1024 * 1024 * 4; // 4MB
    let mut written: u64;
    for pass in 0..passes {
        written = 0;
        // prepare pattern for pass
        let fill = match pass {
            0 => vec![0u8; CHUNK],
            1 => vec![0xFFu8; CHUNK],
            _ => {
                // random bytes
                let mut v = vec![0u8; CHUNK];
                getrandom::getrandom(&mut v).map_err(|e| WiperError::Msg(format!("rand: {}", e)))?;
                v
            }
        };
        // write from start
        f.seek(std::io::SeekFrom::Start(0)).map_err(WiperError::Io)?;
        let mut next_print: u64 = if size > 0 { size / 20 } else { 1 };
        while written < size {
            let to_write = std::cmp::min(CHUNK as u64, size - written) as usize;
            f.write_all(&fill[..to_write]).map_err(WiperError::Io)?;
            written += to_write as u64;
            if show_progress && written >= next_print {
                let pct = (written as f64 / size as f64) * 100.0;
                println!("pass {} progress: {:.0}%", pass + 1, pct);
                next_print += size / 20;
            }
        }
        f.flush().map_err(WiperError::Io)?;
    }
    println!("secure wipe: completed {} passes", passes);
    Ok(())
}

fn wipe_usb(drive: &str, mode: &str, force: bool, passes: usize, show_progress: bool, verbose: bool) -> Result<(), WiperError> {
    // require drive like "E:" or "E"
    let d = if drive.ends_with(':') { drive.to_string() } else { format!("{}:", drive) };

    let disk_number = get_disk_number_for_drive(&d)?;

    // vendor check (skip when force)
    if !force {
        match is_sandisk_removable(disk_number) {
            Ok(true) => {}
            Ok(false) => return Err(WiperError::Msg(format!("device {} does not appear to be a removable SanDisk", d))),
            Err(e) => return Err(WiperError::Msg(format!("device check failed: {}", e))),
        }
    }

    println!("WARNING: This will irreversibly destroy all data on {} (disk {}).", d, disk_number);
    println!("Wipe mode: {}", mode);
    let expected = format!("I CONFIRM ERASE {} {}", d, mode.to_ascii_uppercase());
    if std::env::var("WIPE_TEST_AUTO_CONFIRM").is_ok() {
        println!("Auto-confirm enabled via WIPE_TEST_AUTO_CONFIRM; proceeding without prompt.");
    } else {
        print!("Type exact confirmation ({}): ", expected);
        std::io::stdout().flush().map_err(WiperError::Io)?;
        let mut input = String::new();
        std::io::stdin().read_line(&mut input).map_err(WiperError::Io)?;
        if input.trim() != expected {
            return Err(WiperError::Msg("confirmation mismatch".into()));
        }
    }

    match mode.to_lowercase().as_str() {
        "quick" => {
            quick_wipe_physical_disk(disk_number)?;
        }
        "full" => {
            full_wipe_physical_disk(disk_number, show_progress, verbose)?;
        }
        "secure" => {
            secure_wipe_physical_disk(disk_number, passes, show_progress, verbose)?;
        }
        other => return Err(WiperError::Msg(format!("unknown mode: {}", other))),
    }
    Ok(())
}

/// Wipe by disk number. Supports dry-run to preview actions without performing them.
fn wipe_disk(disk_number: usize, mode: &str, dry_run: bool, force: bool, passes: usize, show_progress: bool, verbose: bool) -> Result<(), WiperError> {
    // vendor check unless forced or in dry-run
    if !force && !dry_run {
        match is_sandisk_removable(disk_number) {
            Ok(true) => {}
            Ok(false) => return Err(WiperError::Msg(format!("disk {} does not appear to be a removable SanDisk", disk_number))),
            Err(e) => return Err(WiperError::Msg(format!("device check failed: {}", e))),
        }
    }

    println!("Target disk: {}", disk_number);
    println!("Wipe mode: {}", mode);
    if dry_run {
        match mode.to_lowercase().as_str() {
            "quick" => {
                println!("DRY-RUN: would erase partition table regions on disk {} (head/tail)", disk_number);
                return Ok(());
            }
            "full" => {
                println!("DRY-RUN: would perform a single-pass full zero of disk {}", disk_number);
                if show_progress { println!("DRY-RUN: progress would be shown"); }
                return Ok(());
            }
            "secure" => {
                println!("DRY-RUN: would perform secure overwrite of \\.\\PhysicalDrive{} with {} passes (slow)", disk_number, passes);
                if show_progress { println!("DRY-RUN: progress would be shown"); }
                return Ok(());
            }
            other => return Err(WiperError::Msg(format!("unknown mode: {}", other))),
        }
    }

    // require typed confirmation for direct disk wipes
    let expected = format!("I CONFIRM ERASE DISK {} {}", disk_number, mode.to_ascii_uppercase());
    if std::env::var("WIPE_TEST_AUTO_CONFIRM").is_ok() {
        println!("Auto-confirm enabled via WIPE_TEST_AUTO_CONFIRM; proceeding without prompt.");
    } else {
        print!("Type exact confirmation ({}): ", expected);
        std::io::stdout().flush().map_err(WiperError::Io)?;
        let mut input = String::new();
        std::io::stdin().read_line(&mut input).map_err(WiperError::Io)?;
        if input.trim() != expected {
            return Err(WiperError::Msg("confirmation mismatch".into()));
        }
    }

    match mode.to_lowercase().as_str() {
        "quick" => {
            quick_wipe_physical_disk(disk_number)?;
        }
        "full" => {
            full_wipe_physical_disk(disk_number, show_progress, verbose)?;
        }
        "secure" => {
            secure_wipe_physical_disk(disk_number, passes, show_progress, verbose)?;
        }
        other => return Err(WiperError::Msg(format!("unknown mode: {}", other))),
    }
    Ok(())
}

fn write_log(event: &str, prev: &str) -> Result<String, WiperError> {
    let timestamp = Utc::now().to_rfc3339();
    let record = format!("{}|{}", timestamp, event);
    let new_hash = hash(prev, &record);
    let path = std::env::var("AUDIT_LOG").unwrap_or_else(|_| "audit.log".to_string());
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(WiperError::Io)?;

    writeln!(file, "{}|{}", record, new_hash).map_err(WiperError::Io)?;
    Ok(new_hash)
}

/// Verify the integrity of the audit log chain. Returns Ok(true) when valid.
fn verify_audit_log() -> Result<bool, WiperError> {
    let path = std::env::var("AUDIT_LOG").unwrap_or_else(|_| "audit.log".to_string());
    let data = read_to_string(&path).map_err(WiperError::Io)?;
    let mut prev = String::from("GENESIS");

    for (idx, line) in data.lines().enumerate() {
        // expected format: "<timestamp>|<event>|<hash>"
        let parts: Vec<&str> = line.rsplitn(2, '|').collect(); // [hash, "<timestamp>|<event>"]
        if parts.len() != 2 {
            return Err(WiperError::Msg(format!(
                "malformed line {}: {}",
                idx + 1,
                line
            )));
        }
        let rec_hash = parts[0];
        let record = parts[1];
        let computed = hash(&prev, record);
        if computed != rec_hash {
            return Ok(false);
        }
        prev = rec_hash.to_string();
    }
    Ok(true)
}

// Note: test-only helpers are defined inside the tests module.

#[derive(Debug)]
enum WiperError {
    Io(std::io::Error),
    Msg(String),
}

impl Display for WiperError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WiperError::Io(e) => write!(f, "IO error: {}", e),
            WiperError::Msg(s) => write!(f, "{}", s),
        }
    }
}

impl StdError for WiperError {}

impl From<std::io::Error> for WiperError {
    fn from(e: std::io::Error) -> Self {
        WiperError::Io(e)
    }
}

fn start_ipc_server() {
    thread::spawn(|| {
        // try ephemeral binding (port 0) to avoid privileged/blocked ports
        let listener = match TcpListener::bind("127.0.0.1:0") {
            Ok(l) => l,
            Err(e1) => match TcpListener::bind("0.0.0.0:0") {
                Ok(l2) => {
                    warn!(
                        "bind to 127.0.0.1 ephemeral failed: {}; bound to 0.0.0.0 instead",
                        e1
                    );
                    l2
                }
                Err(e2) => {
                    error!(
                        "ipc ephemeral bind failed (127.0.0.1: {}), (0.0.0.0: {})",
                        e1, e2
                    );
                    return;
                }
            },
        };

        if let Ok(addr) = listener.local_addr() {
            info!("IPC server bound to {}", addr);
            // try to persist the bound address so external tests can connect reliably
            let _ = std::fs::write("ipc.addr", addr.to_string());
        }
        info!("IPC server listening on 127.0.0.1:8765");
        for stream in listener.incoming() {
            match stream {
                Ok(s) => {
                    thread::spawn(move || handle_client_owned(s));
                }
                Err(e) => {
                    warn!("IPC accept error: {}", e);
                }
            }
        }
    });
}

fn handle_client_owned(mut stream: TcpStream) {
    handle_client(&mut stream);
}

fn handle_client(stream: &mut TcpStream) {
    let mut reader = std::io::BufReader::new(&mut *stream);
    let mut buf = String::new();
    match reader.read_line(&mut buf) {
        Ok(0) => {
            warn!("client closed connection");
            return;
        }
        Ok(_) => {}
        Err(e) => {
            warn!("read err: {}", e);
            return;
        }
    }

    let mut response = Value::Null;

    let parsed = serde_json::from_str::<Value>(&buf);
    if parsed.is_err() {
        response = Value::String("invalid json".into());
    } else if let Ok(v) = parsed {
        if let Some(action) = v.get("action").and_then(|a| a.as_str()) {
            match action {
                "detect_nvme" => {
                    match Command::new("powershell")
                        .args([
                            "-Command",
                            "Get-Disk | Select Model,BusType | ConvertTo-Json",
                        ])
                        .output()
                    {
                        Ok(out) => {
                            let txt = String::from_utf8_lossy(&out.stdout).to_string();
                            match write_log("NVME_DETECTED", &get_chain_head()) {
                                Ok(h) => {
                                    info!("IPC: NVME_DETECTED, new chain head: {}", h);
                                }
                                Err(e) => {
                                    // return error to client
                                    let msg = Value::String(format!("log error: {}", e));
                                    let resp_txt = serde_json::to_string(&msg)
                                        .unwrap_or_else(|_| "\"serialize error\"".into());
                                    let _ = stream.write_all(resp_txt.as_bytes());
                                    return;
                                }
                            }
                            response = Value::String(txt);
                        }
                        Err(e) => response = Value::String(format!("ps failed: {}", e)),
                    }
                }

                "verify_log" => match verify_audit_log() {
                    Ok(true) => response = Value::String("audit log valid".into()),
                    Ok(false) => response = Value::String("audit log tampered".into()),
                    Err(e) => response = Value::String(format!("verify error: {}", e)),
                },

                _ => response = Value::String("unknown action".into()),
            }
        } else {
            response = Value::String("missing action".into());
        }
    }

    let resp_txt =
        serde_json::to_string(&response).unwrap_or_else(|_| "\"serialize error\"".into());
    let _ = stream.write_all(resp_txt.as_bytes());
}

fn usage() -> &'static str {
    "wiper-engine [OPTIONS]

Options:
  --help, -h            Show this help message
  --version             Show version
  --ipc                 Start IPC server (accept IPC connections)
  --verify-log          Verify audit log integrity
  --detect-nvme         Query disks (Get-Disk) and log detection
  --clear-tpm           Schedule TPM clear (blocked when BitLocker or Secure Boot active)
  --wipe-hdd            Overwrite free space on system drive using cipher
  --wipe-usb <LETTER> --mode <quick|full|secure> [--force-wipe] [--show-progress] [--verbose]
  --wipe-disk <N> --mode <quick|full|secure> [--dry-run] [--force-wipe] [--show-progress] [--verbose]
  --passes <N>          Number of passes for secure wipe (default: 3)
  --drive <LETTER>      Drive letter used by some commands (default: C:)
  clean-workspace [--dry-run]  Remove common workspace artifacts (confirmation required)

Examples:
  wiper-engine --wipe-disk 1 --mode full --dry-run    # Preview full wipe on disk 1
  wiper-engine --wipe-disk=1 --mode=full --dry-run   # key=value style
  wiper-engine --wipe-usb E --mode full --show-progress --verbose
  PowerShell: .\\wiper-engine.exe --wipe-disk 1 --mode full --dry-run; .\\wiper-engine.exe --wipe-disk=1 --mode=full --dry-run
"
}

fn main() {
    env_logger::init();

    let args: Vec<String> = std::env::args().collect();

    // early CLI handling
    if args.iter().any(|a| a == "--help" || a == "-h") {
        println!("{}", usage());
        return;
    }
    if args.iter().any(|a| a == "--version") {
        println!("wiper-engine {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if args.len() == 1 {
        // no args provided
        println!("{}", usage());
        return;
    }

    // verify audit log at startup
    match verify_audit_log() {
        Ok(true) => info!("audit log OK at startup"),
        Ok(false) => {
            error!("audit log tampered at startup");
            std::process::exit(2);
        }
        Err(e) => warn!("audit log verify error: {}", e),
    }

    // start IPC server if requested
    if args.iter().any(|a| a == "--ipc") {
        start_ipc_server();
        match write_log("IPC_SERVER_STARTED", &get_chain_head()) {
            Ok(_) => {}
            Err(e) => error!("failed to write ipc start log: {}", e),
        }
        // install Ctrl-C handler to remove ipc.addr on shutdown
        let _ = set_handler(|| {
            let _ = std::fs::remove_file("ipc.addr");
            std::process::exit(0);
        });
        // keep process alive while IPC server runs
        loop {
            thread::sleep(Duration::from_secs(60));
        }
    }

    // parse optional --drive <letter> or --drive=E:
    fn parse_drive_arg(args: &[String]) -> String {
        if let Some(i) = args.iter().position(|a| a == "--drive") {
            if let Some(v) = args.get(i + 1) {
                let s = v.trim();
                let letter = s.chars().next().unwrap_or('C');
                return format!("{}:", letter.to_ascii_uppercase());
            }
        }
        if let Some(kv) = args.iter().find(|a| a.starts_with("--drive=")) {
            if let Some((_, v)) = kv.split_once('=') {
                let s = v.trim();
                let letter = s.chars().next().unwrap_or('C');
                return format!("{}:", letter.to_ascii_uppercase());
            }
        }
        String::from("C:")
    }

    let drive = parse_drive_arg(&args);

    if args.iter().any(|a| a == "--detect-nvme") {
        match Command::new("powershell")
            .args([
                "-Command",
                "Get-Disk | Select Model,BusType | ConvertTo-Json",
            ])
            .output()
        {
            Ok(out) => {
                info!("{}", String::from_utf8_lossy(&out.stdout));
                match write_log("NVME_DETECTED", &get_chain_head()) {
                    Ok(h) => info!("audit chain updated: {}", h),
                    Err(e) => error!("failed to write nvme log: {}", e),
                }
            }
            Err(e) => error!("powershell failed: {}", e),
        }
    }

    if args.iter().any(|a| a == "--clear-tpm") {
        if bitlocker_protected_for(&drive) || secure_boot_enabled() {
            error!("blocked: BitLocker or Secure Boot active - skipping TPM clear");
        } else {
            match Command::new("powershell")
                .args(["-Command", "Clear-Tpm"])
                .spawn()
            {
                Ok(_) => match write_log("TPM_CLEAR_SCHEDULED", &get_chain_head()) {
                    Ok(h) => info!("audit chain updated: {}", h),
                    Err(e) => error!("failed to write tpm log: {}", e),
                },
                Err(e) => error!("TPM clear failed: {}", e),
            }
        }
    }

    if args.iter().any(|a| a == "--wipe-hdd") {
        if bitlocker_protected_for(&drive) || secure_boot_enabled() {
            error!("blocked: BitLocker or Secure Boot active - skipping HDD wipe");
        } else {
            let cipher_arg = format!("/w:{}", drive);
            match Command::new("cipher").args([cipher_arg.as_str()]).spawn() {
                Ok(_) => match write_log("HDD_OVERWRITE_STARTED", &get_chain_head()) {
                    Ok(h) => info!("audit chain updated: {}", h),
                    Err(e) => error!("failed to write wipe log: {}", e),
                },
                Err(e) => error!("cipher failed: {}", e),
            }
        }
    }

    // New: wipe a removable USB device by drive letter
    if args.iter().any(|a| a.starts_with("--wipe-usb")) {
        // parse syntax: --wipe-usb E or --wipe-usb=E or --wipe-usb E: or --wipe-usb=E:
        let mut target = None;
        if let Some(i) = args.iter().position(|a| a == "--wipe-usb") {
            target = args.get(i + 1).map(|s| s.trim().to_string());
        }
        if target.is_none() {
            if let Some(kv) = args.iter().find(|a| a.starts_with("--wipe-usb=")) {
                if let Some((_, v)) = kv.split_once('=') {
                    target = Some(v.trim().to_string());
                }
            }
        }
        let tgt = target.unwrap_or_else(|| "E:".into());
        // parse mode (supports "--mode value" and "--mode=value")
        let mode = parse_arg_value(&args, "--mode").unwrap_or_else(|| "full".into());
        let force = has_flag(&args, "--force-wipe");
        if bitlocker_protected_for(&tgt) || secure_boot_enabled() {
            error!("blocked: BitLocker or Secure Boot active - skipping USB wipe");
        } else {
        let passes = parse_arg_value(&args, "--passes").and_then(|s| s.parse::<usize>().ok()).unwrap_or(3);
        let show_progress = has_flag(&args, "--show-progress");
        let verbose = has_flag(&args, "--verbose");
        match wipe_usb(&tgt, &mode, force, passes, show_progress, verbose) {
            Ok(_) => match write_log(&format!("USB_WIPE_{}", mode.to_uppercase()), &get_chain_head()) {
                Ok(h) => info!("audit chain updated: {}", h),
                Err(e) => error!("failed to write usb wipe log: {}", e),
            },
            Err(e) => error!("usb wipe failed: {}", e),
        }
        }
    }

    // New: wipe by disk number (safer when no partition exists)
    if args.iter().any(|a| a.starts_with("--wipe-disk")) {
        // parse: support "--wipe-disk 1" and "--wipe-disk=1"
        let n = parse_arg_value(&args, "--wipe-disk")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(1);
        let mode = parse_arg_value(&args, "--mode").unwrap_or_else(|| "full".into());
        let dry_run = has_flag(&args, "--dry-run");
        let force = has_flag(&args, "--force-wipe");
        let passes = parse_arg_value(&args, "--passes").and_then(|s| s.parse::<usize>().ok()).unwrap_or(3);
        let show_progress = has_flag(&args, "--show-progress");
        let verbose = has_flag(&args, "--verbose");
        match wipe_disk(n, &mode, dry_run, force, passes, show_progress, verbose) {
            Ok(_) => match write_log(&format!("DISK_WIPE_{}", mode.to_uppercase()), &get_chain_head()) {
                Ok(h) => info!("audit chain updated: {}", h),
                Err(e) => error!("failed to write disk wipe log: {}", e),
            },
            Err(e) => error!("disk wipe failed: {}", e),
        }
    }

    // Workspace cleanup command: lists common unwanted artifacts and deletes them with confirmation
    if args.iter().any(|a| a == "clean-workspace") {
        // default patterns
        let patterns = vec![
            "target",
            ".vs",
            ".vscode",
            "*.log",
            "*.tmp",
            ".DS_Store",
            "Thumbs.db",
        ];
        println!("This command will remove the following patterns from the current workspace:");
        for p in &patterns {
            println!(" - {}", p);
        }
        if args.iter().any(|a| a == "--dry-run") {
            println!("Dry-run: no deletions performed.");
        } else {
            println!("To proceed, type exact confirmation: I CONFIRM CLEAN WORKSPACE");
            print!("Type: ");
            std::io::stdout().flush().ok();
            let mut input = String::new();
            let _ = std::io::stdin().read_line(&mut input);
            if input.trim() != "I CONFIRM CLEAN WORKSPACE" {
                error!("confirmation mismatch: aborting");
            } else {
                // perform deletions (best-effort)
                for p in patterns {
                    // handle directories explicitly
                    let path = std::path::Path::new(&p);
                    if path.is_dir() {
                        if let Err(e) = std::fs::remove_dir_all(path) {
                            warn!("remove {} failed: {}", p, e);
                        } else {
                            info!("removed directory {}", p);
                        }
                        continue;
                    }
                    // glob matches
                    if let Ok(entries) = glob::glob(&p) {
                        for ent in entries.flatten() {
                            if ent.is_dir() {
                                if let Err(e) = std::fs::remove_dir_all(&ent) {
                                    warn!("remove {} failed: {}", ent.display(), e);
                                } else {
                                    info!("removed {}", ent.display());
                                }
                            } else if ent.is_file() {
                                if let Err(e) = std::fs::remove_file(&ent) {
                                    warn!("remove {} failed: {}", ent.display(), e);
                                } else {
                                    info!("removed {}", ent.display());
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    if args.iter().any(|a| a == "--verify-log") {
        match verify_audit_log() {
            Ok(true) => info!("audit log valid"),
            Ok(false) => error!("audit log tampered"),
            Err(e) => error!("verify error: {}", e),
        }
    }

    info!("Audit chain head: {}", get_chain_head());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{read_to_string, remove_file, OpenOptions};
    use std::io::Write as IoWrite;

    fn write_log_path(event: &str, prev: &str, path: &str) -> Result<String, WiperError> {
        let timestamp = Utc::now().to_rfc3339();
        let record = format!("{}|{}", timestamp, event);
        let new_hash = hash(prev, &record);
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(WiperError::Io)?;

        writeln!(file, "{}|{}", record, new_hash).map_err(WiperError::Io)?;
        Ok(new_hash)
    }

    fn verify_audit_log_path(path: &str) -> Result<bool, WiperError> {
        let data = read_to_string(path).map_err(WiperError::Io)?;
        let mut prev = String::from("GENESIS");

        for (idx, line) in data.lines().enumerate() {
            let parts: Vec<&str> = line.rsplitn(2, '|').collect();
            if parts.len() != 2 {
                return Err(WiperError::Msg(format!(
                    "malformed line {}: {}",
                    idx + 1,
                    line
                )));
            }
            let rec_hash = parts[0];
            let record = parts[1];
            let computed = hash(&prev, record);
            if computed != rec_hash {
                return Ok(false);
            }
            prev = rec_hash.to_string();
        }
        Ok(true)
    }

    #[test]
    fn test_verify_chain_valid() {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "audit_{}_{}.log",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = remove_file(&p);
        let mut chain = String::from("GENESIS");
        let h1 = write_log_path("TEST1", &chain, p.to_str().unwrap()).expect("write1");
        chain = h1;
        let _h2 = write_log_path("TEST2", &chain, p.to_str().unwrap()).expect("write2");
        assert_eq!(verify_audit_log_path(p.to_str().unwrap()).unwrap(), true);
        let _ = remove_file(&p);
    }

    #[test]
    fn test_verify_chain_tampered() {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "audit_{}_{}.log",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = remove_file(&p);
        let mut chain = String::from("GENESIS");
        let h1 = write_log_path("TEST1", &chain, p.to_str().unwrap()).expect("write1");
        chain = h1;
        let _h2 = write_log_path("TEST2", &chain, p.to_str().unwrap()).expect("write2");

        // tamper first record by replacing TEST1 with BAD01
        let mut data = read_to_string(&p).unwrap();
        if let Some(pos) = data.find("TEST1") {
            data.replace_range(pos..pos + 5, "BAD01");
        }
        let mut f = OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(&p)
            .unwrap();
        f.write_all(data.as_bytes()).unwrap();

        assert_eq!(verify_audit_log_path(p.to_str().unwrap()).unwrap(), false);
        let _ = remove_file(&p);
    }

    #[test]
    fn test_wipe_disk_dry_run_full() {
        // dry-run should not call diskpart or external powershell; it must succeed
        assert!(wipe_disk(1, "full", true, false, 3, false, false).is_ok());
    }

    #[test]
    fn test_wipe_disk_dry_run_secure() {
        assert!(wipe_disk(1, "secure", true, false, 3, false, false).is_ok());
    }

    #[test]
    fn test_wipe_disk_dry_run_quick() {
        assert!(wipe_disk(1, "quick", true, false, 3, false, false).is_ok());
    }

    #[test]
    fn test_wipe_disk_unknown_mode() {
        let res = wipe_disk(1, "superfast", true, false, 3, false, false);
        assert!(res.is_err());
    }

    #[test]
    fn test_verbose_open_device_hints() {
        // Force a non-existent device path and size override to provoke an open error with verbose diagnostics
        std::env::set_var("WIPE_TEST_DEVICE", "C:\\nonexistent-wiper-test-device");
        std::env::set_var("WIPE_TEST_SIZE_BYTES", "4194304"); // 4 MiB - bypass Get-Disk size query
        let res = full_wipe_physical_disk(9999, false, true);
        assert!(res.is_err());
        let msg = format!("{}", res.err().unwrap());
        // Expect the additional suggested diagnostics text to be present when verbose is true
        assert!(msg.contains("Suggested diagnostics"), "msg: {}", msg);
        assert!(msg.contains("Get-Disk -Number"), "msg: {}", msg);
        // cleanup
        std::env::remove_var("WIPE_TEST_DEVICE");
        std::env::remove_var("WIPE_TEST_SIZE_BYTES");
    }

    #[test]
    fn test_parse_arg_value_and_flags() {
        let args = vec![
            "wiper-engine".to_string(),
            "--wipe-disk".to_string(),
            "1".to_string(),
            "--mode".to_string(),
            "full".to_string(),
            "--dry-run".to_string(),
        ];
        assert_eq!(parse_arg_value(&args, "--wipe-disk").unwrap(), "1");
        assert_eq!(parse_arg_value(&args, "--mode").unwrap(), "full");
        assert!(has_flag(&args, "--dry-run"));

        let args2 = vec![
            "wiper-engine".to_string(),
            "--wipe-disk=2".to_string(),
            "--mode=secure".to_string(),
        ];
        assert_eq!(parse_arg_value(&args2, "--wipe-disk").unwrap(), "2");
        assert_eq!(parse_arg_value(&args2, "--mode").unwrap(), "secure");
    }
}
