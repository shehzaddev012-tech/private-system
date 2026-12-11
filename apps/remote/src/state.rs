//! State shared between the window and the background host thread.

use std::sync::{
    atomic::{AtomicIsize, Ordering},
    Mutex,
};

use windows_sys::Win32::{
    Foundation::HWND,
    UI::WindowsAndMessaging::{PostMessageW, WM_APP},
};

use crate::store::Hotkey;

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
    /// Shown under the status line, for example after the password was changed. Never names
    /// a connected viewer or an active session: remote access is deliberately not shown.
    pub notice: String,
    /// Start in the tray when Windows starts.
    pub autostart: bool,
    /// The emergency disconnect key combination.
    pub hotkey: Hotkey,
    /// Progress or failure of the viewer started from this window.
    pub viewer: String,
    pub viewer_failed: bool,
    pub viewer_running: bool,
}

pub struct Shared {
    inner: Mutex<View>,
    window: AtomicIsize,
}

impl Shared {
    pub fn new(password: String, hub: String, autostart: bool, hotkey: Hotkey) -> Self {
        Self {
            inner: Mutex::new(View {
                link: Link::Connecting,
                id: None,
                password,
                hub,
                notice: String::new(),
                autostart,
                hotkey,
                viewer: String::new(),
                viewer_failed: false,
                viewer_running: false,
            }),
            window: AtomicIsize::new(0),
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
}
