#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::path::PathBuf;

    fn exe_path() -> PathBuf {
        let mut p = std::env::current_dir().expect("cwd");
        p.push("target");
        p.push("debug");
        let mut exe = p.join("wiper-engine");
        if cfg!(windows) {
            exe.set_extension("exe");
        }
        exe
    }

    #[test]
    #[cfg(target_os = "windows")]
    fn test_cli_sequence_semicolon() {
        let exe = exe_path();
        let cmd = format!("& '{}' --wipe-disk 1 --mode full --dry-run; & '{}' --wipe-disk=1 --mode=full --dry-run", exe.display(), exe.display());
        let out = Command::new("powershell")
            .args(["-NoProfile", "-Command", &cmd])
            .output()
            .expect("failed to run powershell");
        let s = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(s.contains("DRY-RUN:"));
        let count = s.matches("DRY-RUN:").count();
        assert!(count >= 2, "expected two dry-run outputs, got {}: {}", count, s);
    }
}
