use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::thread::sleep;
use std::time::{Duration, Instant};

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

fn spawn_ipc_server() -> Child {
    let exe = exe_path();
    Command::new(exe)
        .arg("--ipc")
        .spawn()
        .expect("failed to spawn ipc server")
}

fn read_ipc_addr(timeout: Duration) -> Option<String> {
    let start = Instant::now();
    let f = std::env::current_dir().unwrap().join("ipc.addr");
    while start.elapsed() < timeout {
        if f.exists() {
            if let Ok(s) = fs::read_to_string(&f) {
                return Some(s.trim().to_string());
            }
        }
        sleep(Duration::from_millis(100));
    }
    None
}

#[test]
fn integration_ipc_verify_log() {
    // spawn server
    let mut child = spawn_ipc_server();

    // wait for ipc.addr
    let addr = read_ipc_addr(Duration::from_secs(5)).expect("ipc.addr not created");

    // connect and send verify_log
    let mut stream = TcpStream::connect(&addr).expect("connect ipc");
    let _ = stream.write_all(b"{\"action\":\"verify_log\"}\n");
    let mut buf = String::new();
    let mut r = stream.try_clone().expect("clone");
    r.read_to_string(&mut buf).ok();

    // basic check: response contains 'audit log'
    assert!(buf.contains("audit log"));

    // cleanup
    let _ = child.kill();
    let _ = fs::remove_file("ipc.addr");
}
