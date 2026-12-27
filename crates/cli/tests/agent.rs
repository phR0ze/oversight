//! `oversight agent` as systemd starts it: it reports when it's ready, and logs for the journal

use std::fs::File;
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::UnixDatagram;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_oversight");

/// Stops the agent also when the test fails
struct Agent(Child);

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn agent(dir: &Path) -> (Command, File) {
    let config = serde_json::json!({
        "version": 1, "host": "vps-a", "role": "hub",
        "dataDir": dir.join("data"), "socket": dir.join("oversight.sock"), "sources": []
    });
    std::fs::write(dir.join("config.json"), config.to_string()).unwrap();
    let log = File::create(dir.join("log")).unwrap();
    let mut command = Command::new(BIN);
    command.args(["agent", "--config"]).arg(dir.join("config.json")).env_remove("RUST_LOG").env_remove("NO_COLOR");
    command.stdout(Stdio::null()).stderr(log.try_clone().unwrap());
    (command, log)
}

#[test]
fn reports_ready_once_the_socket_accepts_clients() {
    let dir = tempfile::tempdir().unwrap();
    let notify = dir.path().join("notify");
    let systemd = UnixDatagram::bind(&notify).unwrap();
    systemd.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let (mut command, log) = agent(dir.path());
    let journal = log.metadata().unwrap();
    command.env("NOTIFY_SOCKET", &notify).env("JOURNAL_STREAM", format!("{}:{}", journal.dev(), journal.ino()));
    let _agent = Agent(command.spawn().unwrap());

    let mut buf = [0; 64];
    let n = systemd.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"READY=1");
    // No waiting or retrying: ready means ready
    let status =
        Command::new(BIN).args(["events", "--socket"]).arg(dir.path().join("oversight.sock")).output().unwrap();
    assert!(status.status.success(), "{}", String::from_utf8_lossy(&status.stderr));

    let log = std::fs::read_to_string(dir.path().join("log")).unwrap();
    assert!(log.contains("agent started"), "{log}");
    assert!(log.lines().all(|l| l.starts_with("<6> INFO ")), "{log}");
    assert!(!log.contains('\x1b'), "{log}");
}

#[test]
fn startup_errors_have_a_priority_only_in_the_journal() {
    let dir = tempfile::tempdir().unwrap();
    let (mut command, log) = agent(dir.path());
    std::fs::remove_file(dir.path().join("config.json")).unwrap();
    let journal = log.metadata().unwrap();
    // Inherited from a service, but naming another stream
    command.env("JOURNAL_STREAM", format!("{}:{}", journal.dev(), journal.ino() + 1));
    assert!(!command.status().unwrap().success());
    let read = || std::fs::read_to_string(dir.path().join("log")).unwrap();
    assert!(read().starts_with("error: reading "), "{}", read());

    log.set_len(0).unwrap();
    command.env("JOURNAL_STREAM", format!("{}:{}", journal.dev(), journal.ino()));
    assert!(!command.status().unwrap().success());
    assert!(read().trim_start_matches('\0').starts_with("<3>error: reading "), "{}", read());
}
