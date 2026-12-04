//! State shared between the window and the background host thread.

use std::sync::{
    atomic::{AtomicIsize, AtomicU32, Ordering},
    Mutex,
};

use windows_sys::Win32::{
    Foundation::HWND,
    UI::WindowsAndMessaging::{PostMessageW, WM_APP},
};

/// Posted to the main window whenever something visible changed.
pub const WM_REFRESH: u32 = WM_APP + 10;

/// Connection to the hub.
#[derive(Clone, PartialEq, Eq)]
pub enum Link {
    Connecting,
    Online,
    Offline(String),
}

#[derive(Clone)]
pub struct View {
    pub link: Link,
    pub id: Option<u32>,
    pub password: String,
    pub hub: String,
    /// Shown under the status line, for example after the password was rotated.
    pub notice: String,
    pub in_session: bool,
    /// Accept connections without asking the person at this computer.
    pub unattended: bool,
    /// Start in the tray when Windows starts.
    pub autostart: bool,
    /// Replace the password automatically after each session ends. Off by default:
    /// the same password keeps working until it is changed by hand or by too many
    /// wrong guesses.
    pub one_time_password: bool,
    /// Progress or failure of the viewer started from this window.
    pub viewer: String,
    pub viewer_failed: bool,
    pub viewer_running: bool,
}

pub struct Shared {
    inner: Mutex<View>,
    window: AtomicIsize,
    /// How many viewers are currently connected. Several may be connected at once
    /// (everyone sees the screen); see [`crate::host`] for who may control the mouse
    /// and keyboard while that is true.
    sessions: AtomicU32,
}

impl Shared {
    pub fn new(
        password: String,
        hub: String,
        unattended: bool,
        autostart: bool,
        one_time_password: bool,
    ) -> Self {
        Self {
            inner: Mutex::new(View {
                link: Link::Connecting,
                id: None,
                password,
                hub,
                notice: String::new(),
                in_session: false,
                unattended,
                autostart,
                one_time_password,
                viewer: String::new(),
                viewer_failed: false,
                viewer_running: false,
            }),
            window: AtomicIsize::new(0),
            sessions: AtomicU32::new(0),
        }
    }

    pub fn attach(&self, window: HWND) {
        self.window.store(window as isize, Ordering::SeqCst);
    }

    pub fn snapshot(&self) -> View {
        self.inner.lock().unwrap().clone()
    }

    /// Change the state and tell the window.
    pub fn update(&self, change: impl FnOnce(&mut View)) {
        change(&mut self.inner.lock().unwrap());
        let window = self.window.load(Ordering::SeqCst);
        if window != 0 {
            // SAFETY: posting to a window handle is thread-safe; a stale handle fails harmlessly.
            unsafe { PostMessageW(window as HWND, WM_REFRESH, 0, 0) };
        }
    }

    /// A viewer joined. Several may be connected at the same time.
    pub fn begin_session(&self) {
        self.sessions.fetch_add(1, Ordering::SeqCst);
        self.update(|v| v.in_session = true);
    }

    pub fn end_session(&self) {
        let left = self.sessions.fetch_sub(1, Ordering::SeqCst) - 1;
        if left == 0 {
            self.update(|v| v.in_session = false);
        }
    }
}
