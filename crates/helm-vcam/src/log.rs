//! Diagnostics for code running inside the Frame Server service, where there is no console.
//! Lines are appended to `%ProgramData%\HelmCamera\vcam.log` only if that directory exists (and
//! is writable for LocalService), so nothing is written in normal operation.

use std::io::Write;

pub fn log_dir() -> std::path::PathBuf {
    let base = std::env::var_os("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into());
    std::path::PathBuf::from(base).join("HelmCamera")
}

pub fn write(message: &str) {
    let dir = log_dir();
    if !dir.is_dir() {
        return;
    }
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("vcam.log"))
    {
        let t = helm_camera::shm::tick_ms();
        let exe = std::env::current_exe().unwrap_or_default();
        let user = std::env::var("USERNAME").unwrap_or_default();
        let _ = writeln!(
            f,
            "[{t} pid {} {} {user}] {message}",
            std::process::id(),
            exe.display()
        );
    }
}
