//! Clipboard text sync, used by both the host and the viewer: plain text only, with a
//! guard against echoing a sync straight back out to whoever just sent it.

use std::{ptr, sync::Mutex};

use windows_sys::Win32::{
    Foundation::{GlobalFree, HWND},
    System::{
        DataExchange::{
            AddClipboardFormatListener, CloseClipboard, EmptyClipboard, GetClipboardData,
            OpenClipboard, SetClipboardData,
        },
        Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE},
    },
};

/// Win32 clipboard format for UTF-16 text.
const CF_UNICODETEXT: u32 = 13;
/// Longest text this will read or write; far above anything someone copies by hand, just
/// a sanity bound against reading something unbounded.
const MAX_CHARS: usize = 1 << 20;

/// The last text this process put on the clipboard itself, so the `WM_CLIPBOARDUPDATE`
/// that causes is never mistaken for something the person just copied and sent right
/// back out to whoever it came from.
static LAST_SYNCED: Mutex<Option<String>> = Mutex::new(None);

/// Start watching clipboard changes on `window`; it must handle `WM_CLIPBOARDUPDATE`.
pub fn watch(window: HWND) {
    // SAFETY: `window` is a live window on the calling thread.
    unsafe { AddClipboardFormatListener(window) };
}

/// Windows briefly holds the clipboard locked after any change (its own clipboard
/// history service, or just another app mid-copy), so a single failed open does not
/// mean it is unavailable.
///
/// # Safety
/// `CloseClipboard` must be called exactly once if this returns `true`.
unsafe fn open_clipboard() -> bool {
    for attempt in 0..5 {
        if OpenClipboard(ptr::null_mut()) != 0 {
            return true;
        }
        if attempt < 4 {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
    false
}

/// The clipboard's text, if that is what is on it.
pub fn read_text() -> Option<String> {
    // SAFETY: `OpenClipboard`/`CloseClipboard` are balanced; the locked pointer is only
    // read while locked.
    unsafe {
        if !open_clipboard() {
            return None;
        }
        let handle = GetClipboardData(CF_UNICODETEXT);
        let mut text = None;
        if !handle.is_null() {
            let locked = GlobalLock(handle).cast::<u16>();
            if !locked.is_null() {
                let mut len = 0usize;
                while len < MAX_CHARS && *locked.add(len) != 0 {
                    len += 1;
                }
                text = Some(String::from_utf16_lossy(std::slice::from_raw_parts(
                    locked, len,
                )));
                GlobalUnlock(handle);
            }
        }
        CloseClipboard();
        text
    }
}

/// Put `text` on the clipboard, remembering it so the change this causes is not reported
/// back by [`changed_locally`].
pub fn write_text(text: &str) {
    if text.is_empty() || text.chars().count() > MAX_CHARS {
        return;
    }
    *LAST_SYNCED.lock().unwrap() = Some(text.to_string());
    let wide: Vec<u16> = text.encode_utf16().chain([0]).collect();
    let bytes = wide.len() * std::mem::size_of::<u16>();
    // SAFETY: a correctly sized global block, fully written before being handed to the
    // clipboard; ownership passes to the system once `SetClipboardData` succeeds, so it
    // is freed here only when that handoff itself fails.
    unsafe {
        if !open_clipboard() {
            return;
        }
        EmptyClipboard();
        let handle = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if !handle.is_null() {
            let locked = GlobalLock(handle).cast::<u16>();
            if !locked.is_null() {
                ptr::copy_nonoverlapping(wide.as_ptr(), locked, wide.len());
                GlobalUnlock(handle);
            }
            if SetClipboardData(CF_UNICODETEXT, handle).is_null() {
                GlobalFree(handle);
            }
        }
        CloseClipboard();
    }
}

/// A genuine local clipboard change (not one this process just made), if there is one.
/// Call this when handling `WM_CLIPBOARDUPDATE`.
pub fn changed_locally() -> Option<String> {
    let text = read_text()?;
    if text.is_empty() || text.chars().count() > MAX_CHARS {
        return None;
    }
    let mut synced = LAST_SYNCED.lock().unwrap();
    if synced.as_deref() == Some(text.as_str()) {
        return None;
    }
    *synced = Some(text.clone());
    Some(text)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Sets the clipboard the way something other than this module would (no `LAST_SYNCED`
    /// update), so `changed_locally` has a genuine change to notice.
    fn raw_set(text: &str) {
        let wide: Vec<u16> = text.encode_utf16().chain([0]).collect();
        let bytes = wide.len() * std::mem::size_of::<u16>();
        // SAFETY: same pattern as `write_text`, minus the sync guard.
        unsafe {
            assert!(open_clipboard(), "clipboard never became available");
            EmptyClipboard();
            let handle = GlobalAlloc(GMEM_MOVEABLE, bytes);
            let locked = GlobalLock(handle).cast::<u16>();
            ptr::copy_nonoverlapping(wide.as_ptr(), locked, wide.len());
            GlobalUnlock(handle);
            SetClipboardData(CF_UNICODETEXT, handle);
            CloseClipboard();
        }
    }

    /// Our own write round-trips and is never reported as a "local" change (it would echo
    /// straight back to whoever sent it), but a change from outside this module is.
    #[test]
    fn write_then_read_roundtrips_and_only_outside_changes_are_reported() {
        let previous = read_text();

        write_text("hello from the clipboard test");
        assert_eq!(
            read_text().as_deref(),
            Some("hello from the clipboard test")
        );
        assert_eq!(changed_locally(), None, "our own write must not echo back");

        raw_set("a genuinely different copy");
        assert_eq!(
            changed_locally().as_deref(),
            Some("a genuinely different copy")
        );
        assert_eq!(changed_locally(), None, "already reported once");

        if let Some(text) = previous {
            write_text(&text);
        }
    }
}
