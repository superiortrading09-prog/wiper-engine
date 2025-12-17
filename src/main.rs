use chrono::Utc;
use log::{error, info, warn};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::error::Error as StdError;
use std::fmt::{self, Display};
use std::fs::{read_to_string, OpenOptions};
use std::io::BufRead;
use std::io::Write;
use std::net::{TcpListener, TcpStream};
use std::process::Command;
use std::thread;
use std::time::Duration;
use ctrlc::set_handler;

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

/// Check if BitLocker is active for C:. Returns true if encrypted / protected.
fn bitlocker_protected() -> bool {
    // Use manage-bde for wide compatibility
    if let Ok(out) = Command::new("manage-bde").args(["-status", "C:"]).output() {
        let txt = String::from_utf8_lossy(&out.stdout).to_lowercase();
        if txt.contains("percentage encrypted") || txt.contains("protection status: on") {
            return true;
        }
    }
    // fallback: try PowerShell Get-BitLockerVolume
    if let Ok(out) = Command::new("powershell")
        .args([
            "-Command",
            "Get-BitLockerVolume -MountPoint C: | Select-Object -ExpandProperty ProtectionStatus",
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
                    warn!("bind to 127.0.0.1 ephemeral failed: {}; bound to 0.0.0.0 instead", e1);
                    l2
                }
                Err(e2) => {
                    error!("ipc ephemeral bind failed (127.0.0.1: {}), (0.0.0.0: {})", e1, e2);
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

fn main() {
    env_logger::init();

    let args: Vec<String> = std::env::args().collect();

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
        if bitlocker_protected() || secure_boot_enabled() {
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
        if bitlocker_protected() || secure_boot_enabled() {
            error!("blocked: BitLocker or Secure Boot active - skipping HDD wipe");
        } else {
            match Command::new("cipher").args(["/w:C:"]).spawn() {
                Ok(_) => match write_log("HDD_OVERWRITE_STARTED", &get_chain_head()) {
                    Ok(h) => info!("audit chain updated: {}", h),
                    Err(e) => error!("failed to write wipe log: {}", e),
                },
                Err(e) => error!("cipher failed: {}", e),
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
    use std::env;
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
}
