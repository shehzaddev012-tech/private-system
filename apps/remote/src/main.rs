//! Helm remote desktop: share this computer, or control another one, through a hub.

#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(windows)]
mod camera;
#[cfg(windows)]
mod clipboard;
#[cfg(windows)]
mod host;
#[cfg(windows)]
mod screen;
#[cfg(windows)]
mod state;
#[cfg(windows)]
mod store;
#[cfg(windows)]
mod ui;
#[cfg(windows)]
mod viewer;

#[cfg(windows)]
fn main() {
    use windows_sys::Win32::UI::HiDpi::{
        SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
    };

    // SAFETY: plain process-wide setting, before any window or capture exists. Fails
    // harmlessly when the manifest has already set it.
    unsafe { SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2) };

    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let code = match args.as_slice() {
        ["view", hub, id] => viewer::run_child(hub, id),
        ["install-camera"] => i32::from(camera::install().is_err()),
        ["uninstall-camera"] => i32::from(camera::uninstall().is_err()),
        _ => ui::run(),
    };
    std::process::exit(code);
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Vatt remote desktop runs on Windows only.");
    std::process::exit(1);
}
