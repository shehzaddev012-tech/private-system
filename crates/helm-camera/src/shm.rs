//! Frame hand-off between the Helm process and the virtual camera media source, which runs inside
//! the Windows Camera Frame Server service (session 0, `NT AUTHORITY\LocalService`).
//!
//! The Helm process creates a named file mapping `Local\HelmCamera.Frames.v1` in its own session
//! with a DACL that lets LocalService read it. The media source opens it as
//! `Session\<id>\HelmCamera.Frames.v1` (see [`session_mapping_name`]). The mapping holds a
//! [`Header`] followed by one BGRA frame buffer guarded by a sequence lock: the writer makes `seq`
//! odd, copies the pixels, then makes it even again; a reader copies the frame and accepts it only if
//! `seq` was even and unchanged. No events or locks cross the process boundary, so a stuck or
//! crashed writer can never block the Frame Server: the source simply shows its placeholder when
//! `last_push_ms` gets old.

use std::sync::atomic::{fence, AtomicU32, AtomicU64, Ordering};

/// Name of the mapping inside the writer's session namespace (without `Local\`).
pub const MAPPING_BASE_NAME: &str = "HelmCamera.Frames.v1";
pub const MAGIC: u32 = u32::from_be_bytes(*b"HCAM");
pub const VERSION: u32 = 1;
pub const MAX_WIDTH: u32 = 1920;
pub const MAX_HEIGHT: u32 = 1080;
pub const HEADER_SIZE: usize = 64;
pub const DATA_SIZE: usize = MAX_WIDTH as usize * MAX_HEIGHT as usize * 4;
pub const MAPPING_SIZE: usize = HEADER_SIZE + DATA_SIZE;
/// After this long without a pushed frame the camera shows the placeholder.
pub const STALE_AFTER_MS: u64 = 1500;

/// Name a process in another session (the Frame Server) uses to open the mapping created in
/// session `session_id`.
pub fn session_mapping_name(session_id: u32) -> String {
    format!("Session\\{session_id}\\{MAPPING_BASE_NAME}")
}

/// Shared header at offset 0 of the mapping.
#[repr(C)]
pub struct Header {
    pub magic: AtomicU32,
    pub version: AtomicU32,
    /// Sequence lock: odd while the writer is copying a frame.
    pub seq: AtomicU32,
    pub width: AtomicU32,
    pub height: AtomicU32,
    /// Process id of the writer, 0 once it has closed the camera.
    pub writer_pid: AtomicU32,
    /// Number of frames pushed so far.
    pub frame_counter: AtomicU64,
    /// System tick count (`GetTickCount64`, comparable across processes) of the last push.
    pub last_push_ms: AtomicU64,
}

const _: () = assert!(std::mem::size_of::<Header>() <= HEADER_SIZE);

/// A view of the shared frame slot (header + pixel buffer) in some memory region.
pub struct FrameSlot {
    base: *mut u8,
}

// SAFETY: all shared state is accessed through atomics or the sequence lock.
unsafe impl Send for FrameSlot {}
unsafe impl Sync for FrameSlot {}

/// Metadata of a frame copied out by [`FrameSlot::read`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameInfo {
    pub width: u32,
    pub height: u32,
    pub counter: u64,
    pub last_push_ms: u64,
}

impl FrameSlot {
    /// # Safety
    /// `base` must point to at least [`MAPPING_SIZE`] bytes, 8-byte aligned, valid for the lifetime
    /// of the returned value.
    pub unsafe fn new(base: *mut u8) -> Self {
        Self { base }
    }

    pub fn header(&self) -> &Header {
        // SAFETY: guaranteed by `new`.
        unsafe { &*(self.base as *const Header) }
    }

    /// Initialises a freshly created slot (writer side).
    pub fn init(&self, pid: u32) {
        let h = self.header();
        h.seq.store(0, Ordering::SeqCst);
        h.width.store(0, Ordering::SeqCst);
        h.height.store(0, Ordering::SeqCst);
        h.frame_counter.store(0, Ordering::SeqCst);
        h.last_push_ms.store(0, Ordering::SeqCst);
        h.writer_pid.store(pid, Ordering::SeqCst);
        h.version.store(VERSION, Ordering::SeqCst);
        h.magic.store(MAGIC, Ordering::SeqCst);
    }

    pub fn is_valid(&self) -> bool {
        let h = self.header();
        h.magic.load(Ordering::Acquire) == MAGIC && h.version.load(Ordering::Acquire) == VERSION
    }

    /// Writes one BGRA frame (single writer only). Returns `false` if the size is unsupported.
    pub fn write(&self, width: u32, height: u32, bgra: &[u8], now_ms: u64) -> bool {
        let len = width as usize * height as usize * 4;
        if width == 0 || height == 0 || width > MAX_WIDTH || height > MAX_HEIGHT || bgra.len() < len
        {
            return false;
        }
        let h = self.header();
        let seq = h.seq.load(Ordering::Relaxed);
        h.seq.store(seq.wrapping_add(1) | 1, Ordering::Relaxed);
        fence(Ordering::Release);
        // SAFETY: the data area is DATA_SIZE bytes and len <= DATA_SIZE.
        unsafe { std::ptr::copy_nonoverlapping(bgra.as_ptr(), self.base.add(HEADER_SIZE), len) };
        h.width.store(width, Ordering::Relaxed);
        h.height.store(height, Ordering::Relaxed);
        h.frame_counter.fetch_add(1, Ordering::Relaxed);
        h.last_push_ms.store(now_ms, Ordering::Relaxed);
        h.seq.store((seq | 1).wrapping_add(1), Ordering::Release);
        true
    }

    /// Marks the writer as gone (the source then shows its placeholder at once).
    pub fn close(&self) {
        let h = self.header();
        h.writer_pid.store(0, Ordering::SeqCst);
        h.last_push_ms.store(0, Ordering::SeqCst);
    }

    /// Frame counter and push time without copying pixels.
    pub fn peek(&self) -> (u64, u64, bool) {
        let h = self.header();
        (
            h.frame_counter.load(Ordering::Acquire),
            h.last_push_ms.load(Ordering::Acquire),
            h.writer_pid.load(Ordering::Acquire) != 0,
        )
    }

    /// Copies the current frame into `out` (resized as needed). Returns `None` if there is no frame
    /// yet or the writer kept overwriting it during several attempts.
    pub fn read(&self, out: &mut Vec<u8>) -> Option<FrameInfo> {
        let h = self.header();
        for _ in 0..4 {
            let before = h.seq.load(Ordering::Acquire);
            if before & 1 == 1 {
                std::thread::yield_now();
                continue;
            }
            let width = h.width.load(Ordering::Relaxed);
            let height = h.height.load(Ordering::Relaxed);
            let counter = h.frame_counter.load(Ordering::Relaxed);
            let last_push_ms = h.last_push_ms.load(Ordering::Relaxed);
            if width == 0 || height == 0 || width > MAX_WIDTH || height > MAX_HEIGHT {
                return None;
            }
            let len = width as usize * height as usize * 4;
            out.resize(len, 0);
            // SAFETY: len <= DATA_SIZE; torn copies are detected by the sequence check below.
            unsafe {
                std::ptr::copy_nonoverlapping(self.base.add(HEADER_SIZE), out.as_mut_ptr(), len)
            };
            fence(Ordering::Acquire);
            if h.seq.load(Ordering::Relaxed) == before {
                return Some(FrameInfo {
                    width,
                    height,
                    counter,
                    last_push_ms,
                });
            }
        }
        None
    }
}

/// Milliseconds since boot (`GetTickCount64`), the clock both sides use for `last_push_ms`.
#[cfg(windows)]
pub fn tick_ms() -> u64 {
    // SAFETY: no preconditions.
    unsafe { windows::Win32::System::SystemInformation::GetTickCount64() }
}

/// Security descriptor of the mapping: full access for SYSTEM, administrators and the creating
/// user (owner), read-only for LocalService and the FrameServer service SID (the media source).
#[cfg(windows)]
pub const MAPPING_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;OW)(A;;GR;;;LS)\
(A;;GR;;;S-1-5-80-3915894004-2104103821-3047269622-1811662266-774708259)";

/// A mapped view of the frame slot, created by the Helm process or opened by the media source.
#[cfg(windows)]
pub struct Mapping {
    handle: windows::Win32::Foundation::HANDLE,
    view: windows::Win32::System::Memory::MEMORY_MAPPED_VIEW_ADDRESS,
    slot: FrameSlot,
}

// SAFETY: the handle and view are plain kernel/process resources; FrameSlot is Sync.
#[cfg(windows)]
unsafe impl Send for Mapping {}
#[cfg(windows)]
unsafe impl Sync for Mapping {}

#[cfg(windows)]
impl Mapping {
    /// Creates (or reopens) `Local\HelmCamera.Frames.v1` for writing and initialises it.
    pub fn create() -> crate::Result<Self> {
        use crate::Context;
        use windows::Win32::Foundation::{LocalFree, HLOCAL};
        use windows::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
        use windows::Win32::System::Memory::{
            CreateFileMappingW, FILE_MAP_ALL_ACCESS, PAGE_READWRITE,
        };
        use windows_core::HSTRING;

        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: valid SDDL string and out pointer.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(MAPPING_SDDL),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
        }
        .ctx("building the shared memory security descriptor")?;
        let attrs = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: false.into(),
        };
        let name = HSTRING::from(format!("Local\\{MAPPING_BASE_NAME}"));
        // SAFETY: valid attributes and name; INVALID_HANDLE_VALUE means pagefile-backed.
        let handle = unsafe {
            CreateFileMappingW(
                windows::Win32::Foundation::INVALID_HANDLE_VALUE,
                Some(&attrs),
                PAGE_READWRITE,
                0,
                MAPPING_SIZE as u32,
                &name,
            )
        };
        // SAFETY: sd was allocated by ConvertStringSecurityDescriptor... with LocalAlloc.
        unsafe { LocalFree(Some(HLOCAL(sd.0))) };
        let handle = handle.ctx("creating the camera shared memory")?;
        let mapping = Self::map(handle, FILE_MAP_ALL_ACCESS)?;
        mapping.slot.init(std::process::id());
        Ok(mapping)
    }

    /// Opens an existing mapping read-only by its full name (e.g. [`session_mapping_name`]).
    pub fn open(name: &str) -> crate::Result<Self> {
        use crate::Context;
        use windows::Win32::System::Memory::{OpenFileMappingW, FILE_MAP_READ};
        let name = windows_core::HSTRING::from(name);
        // SAFETY: valid name.
        let handle = unsafe { OpenFileMappingW(FILE_MAP_READ.0, false, &name) }
            .ctx("opening the camera shared memory")?;
        let mapping = Self::map(handle, FILE_MAP_READ)?;
        if !mapping.slot.is_valid() {
            return Err(crate::Error::new("camera shared memory is not initialised"));
        }
        Ok(mapping)
    }

    fn map(
        handle: windows::Win32::Foundation::HANDLE,
        access: windows::Win32::System::Memory::FILE_MAP,
    ) -> crate::Result<Self> {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Memory::MapViewOfFile;
        // SAFETY: handle is a valid section of MAPPING_SIZE bytes.
        let view = unsafe { MapViewOfFile(handle, access, 0, 0, MAPPING_SIZE) };
        if view.Value.is_null() {
            let err = windows_core::Error::from_thread();
            // SAFETY: we own the handle.
            unsafe { CloseHandle(handle).ok() };
            return Err(crate::Error::win("mapping the camera shared memory", err));
        }
        // SAFETY: the view is MAPPING_SIZE bytes, page aligned, and lives as long as `self`.
        let slot = unsafe { FrameSlot::new(view.Value as *mut u8) };
        Ok(Self { handle, view, slot })
    }

    pub fn slot(&self) -> &FrameSlot {
        &self.slot
    }
}

#[cfg(windows)]
impl Drop for Mapping {
    fn drop(&mut self) {
        use windows::Win32::Foundation::CloseHandle;
        use windows::Win32::System::Memory::UnmapViewOfFile;
        // SAFETY: view and handle were created by `map` and are released exactly once.
        unsafe {
            UnmapViewOfFile(self.view).ok();
            CloseHandle(self.handle).ok();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn region() -> Vec<u64> {
        vec![0u64; MAPPING_SIZE / 8]
    }

    #[test]
    fn write_then_read() {
        let mut mem = region();
        let slot = unsafe { FrameSlot::new(mem.as_mut_ptr() as *mut u8) };
        assert!(!slot.is_valid());
        slot.init(42);
        assert!(slot.is_valid());
        let mut out = Vec::new();
        assert!(slot.read(&mut out).is_none());
        let px: Vec<u8> = (0..4 * 4 * 2).map(|i| i as u8).collect();
        assert!(slot.write(4, 2, &px, 1000));
        let info = slot.read(&mut out).unwrap();
        assert_eq!(
            info,
            FrameInfo {
                width: 4,
                height: 2,
                counter: 1,
                last_push_ms: 1000
            }
        );
        assert_eq!(out, px);
        assert_eq!(slot.peek(), (1, 1000, true));
        slot.close();
        assert_eq!(slot.peek(), (1, 0, false));
        assert!(!slot.write(MAX_WIDTH + 1, 1, &px, 0));
        assert!(!slot.write(4, 4, &px, 0));
    }

    #[test]
    fn concurrent_reader_never_sees_torn_frames() {
        let mut mem = region();
        let slot = unsafe { FrameSlot::new(mem.as_mut_ptr() as *mut u8) };
        slot.init(1);
        let (w, h) = (320u32, 240u32);
        std::thread::scope(|s| {
            s.spawn(|| {
                for i in 0..300u32 {
                    let px = vec![(i % 251) as u8; (w * h * 4) as usize];
                    slot.write(w, h, &px, i as u64 + 1);
                }
            });
            s.spawn(|| {
                let mut out = Vec::new();
                for _ in 0..300 {
                    if slot.read(&mut out).is_some() {
                        let first = out[0];
                        assert!(out.iter().all(|&b| b == first), "torn frame");
                    }
                }
            });
        });
    }

    #[test]
    fn session_name() {
        assert_eq!(session_mapping_name(1), "Session\\1\\HelmCamera.Frames.v1");
    }
}
