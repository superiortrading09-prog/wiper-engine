#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::path::PathBuf;
    use std::fs::{File, remove_file};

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

    fn make_temp_file(name: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        p.push(name);
        // ensure file exists
        let _ = File::create(&p).expect("create temp file");
        p
    }

    #[test]
    fn test_full_wipe_progress() {
        let exe = exe_path();
        let tf = make_temp_file("wiper_test_device_full.bin");
        let out = Command::new(&exe)
            .args(["--wipe-disk", "1", "--mode", "full", "--show-progress", "--force-wipe"]) 
            .env("WIPE_TEST_DEVICE", tf.as_os_str())
            .env("WIPE_TEST_SIZE_BYTES", "4194304") // 4 MiB
            .env("WIPE_TEST_AUTO_CONFIRM", "1")
            .output()
            .expect("failed to run wiper-engine");
        let s = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(s.contains("Progress:"), "stdout did not contain Progress: output: {}", s);
        let _ = remove_file(&tf);
    }

    #[test]
    fn test_secure_wipe_progress() {
        let exe = exe_path();
        let tf = make_temp_file("wiper_test_device_secure.bin");
        let out = Command::new(&exe)
            .args(["--wipe-disk", "1", "--mode", "secure", "--show-progress", "--passes", "2", "--force-wipe"]) 
            .env("WIPE_TEST_DEVICE", tf.as_os_str())
            .env("WIPE_TEST_SIZE_BYTES", "4194304") // 4 MiB
            .env("WIPE_TEST_AUTO_CONFIRM", "1")
            .output()
            .expect("failed to run wiper-engine");
        let s = String::from_utf8_lossy(&out.stdout).to_string();
        assert!(s.contains("pass"), "stdout did not contain pass progress output: {}", s);
        let _ = remove_file(&tf);
    }
}
