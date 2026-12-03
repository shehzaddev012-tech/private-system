//! Produces the pixels of each camera sample: the latest frame from the Helm process (scaled to the
//! negotiated output size) or the "waiting for camera" placeholder.

use std::time::{Duration, Instant};

use helm_camera::frame::{bgra_len, bgra_to_nv12, fit_bgra, nv12_len};
use helm_camera::shm::{self, Mapping};

/// Output pixel format negotiated with the Frame Server.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PixelFormat {
    Nv12,
    Rgb32,
}

impl PixelFormat {
    pub fn frame_len(self, width: u32, height: u32) -> usize {
        match self {
            PixelFormat::Nv12 => nv12_len(width, height),
            PixelFormat::Rgb32 => bgra_len(width, height),
        }
    }
}

/// Opens the shared frame memory written by the Helm process.
pub trait FrameFeed: Send {
    fn open(&mut self) -> Option<Mapping>;
}

/// Looks for the mapping in the console session first, then in every other session.
pub struct SessionFeed;

impl FrameFeed for SessionFeed {
    fn open(&mut self) -> Option<Mapping> {
        candidate_sessions()
            .into_iter()
            .find_map(|id| Mapping::open(&shm::session_mapping_name(id)).ok())
    }
}

fn candidate_sessions() -> Vec<u32> {
    use windows::Win32::System::RemoteDesktop::{
        WTSEnumerateSessionsW, WTSFreeMemory, WTSGetActiveConsoleSessionId, WTS_SESSION_INFOW,
    };
    let mut ids = Vec::new();
    // SAFETY: plain query.
    let console = unsafe { WTSGetActiveConsoleSessionId() };
    if console != u32::MAX {
        ids.push(console);
    }
    let mut info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count = 0u32;
    // SAFETY: valid out pointers; the array is freed with WTSFreeMemory.
    unsafe {
        if WTSEnumerateSessionsW(None, 0, 1, &mut info, &mut count).is_ok() && !info.is_null() {
            for i in 0..count as usize {
                let id = (*info.add(i)).SessionId;
                if !ids.contains(&id) {
                    ids.push(id);
                }
            }
            WTSFreeMemory(info.cast());
        }
    }
    ids
}

pub struct Renderer {
    feed: Box<dyn FrameFeed>,
    mapping: Option<Mapping>,
    next_open: Instant,
    size: (u32, u32),
    canvas: Vec<u8>,
    nv12: Vec<u8>,
    nv12_valid: bool,
    incoming: Vec<u8>,
    last_counter: u64,
    showing_live: bool,
    dots: usize,
    next_dots: Instant,
    stale_since: Option<Instant>,
}

impl Renderer {
    pub fn new(feed: Box<dyn FrameFeed>) -> Self {
        let now = Instant::now();
        Self {
            feed,
            mapping: None,
            next_open: now,
            size: (0, 0),
            canvas: Vec::new(),
            nv12: Vec::new(),
            nv12_valid: false,
            incoming: Vec::new(),
            last_counter: u64::MAX,
            showing_live: false,
            dots: 0,
            next_dots: now,
            stale_since: None,
        }
    }

    /// Updates the canvas and writes one frame in `format` into `dst`
    /// (`dst.len() >= format.frame_len(width, height)`).
    pub fn render(
        &mut self,
        width: u32,
        height: u32,
        format: PixelFormat,
        now_ms: u64,
        dst: &mut [u8],
    ) {
        let now = Instant::now();
        if self.size != (width, height) {
            self.size = (width, height);
            self.canvas = vec![0; bgra_len(width, height)];
            self.nv12 = vec![0; nv12_len(width, height)];
            self.last_counter = u64::MAX;
            self.showing_live = false;
            self.next_dots = now;
        }
        if self.mapping.is_none() && now >= self.next_open {
            self.mapping = self.feed.open();
            self.next_open = now + Duration::from_secs(1);
        }
        let mut changed = false;
        let mut live = false;
        if let Some(mapping) = &self.mapping {
            let slot = mapping.slot();
            let (counter, last_push, writer_alive) = slot.peek();
            live = writer_alive
                && last_push != 0
                && now_ms.saturating_sub(last_push) < shm::STALE_AFTER_MS;
            if live && (counter != self.last_counter || !self.showing_live) {
                if let Some(info) = slot.read(&mut self.incoming) {
                    fit_bgra(
                        &self.incoming,
                        info.width,
                        info.height,
                        &mut self.canvas,
                        width,
                        height,
                    );
                    self.last_counter = info.counter;
                    self.showing_live = true;
                    changed = true;
                }
            }
            // A writer that went away may come back as a new Helm process: re-scan after a while.
            if !writer_alive {
                let since = *self.stale_since.get_or_insert(now);
                if now.duration_since(since) > Duration::from_secs(3) {
                    self.mapping = None;
                    self.stale_since = None;
                }
            } else {
                self.stale_since = None;
            }
        }
        if !live && (self.showing_live || now >= self.next_dots) {
            self.dots = (self.dots + 1) % 4;
            // Plain black: meeting participants should not see any text from Helm.
            let _ = self.dots;
            self.canvas = [0, 0, 0, 255].repeat((width * height) as usize);
            self.next_dots = now + Duration::from_millis(500);
            self.showing_live = false;
            changed = true;
        }
        if changed {
            self.nv12_valid = false;
        }
        match format {
            PixelFormat::Rgb32 => dst[..self.canvas.len()].copy_from_slice(&self.canvas),
            PixelFormat::Nv12 => {
                if !self.nv12_valid {
                    bgra_to_nv12(&self.canvas, width, height, &mut self.nv12);
                    self.nv12_valid = true;
                }
                dst[..self.nv12.len()].copy_from_slice(&self.nv12);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use helm_camera::frame::{matches_test_pattern, nv12_to_bgra, test_pattern};

    struct NoFeed;
    impl FrameFeed for NoFeed {
        fn open(&mut self) -> Option<Mapping> {
            None
        }
    }

    #[test]
    fn placeholder_without_writer() {
        let mut r = Renderer::new(Box::new(NoFeed));
        let mut out = vec![0u8; PixelFormat::Rgb32.frame_len(640, 360)];
        r.render(640, 360, PixelFormat::Rgb32, 0, &mut out);
        assert_eq!(&out[..4], &[40, 36, 32, 255]);
        let mut nv = vec![0u8; PixelFormat::Nv12.frame_len(640, 360)];
        r.render(640, 360, PixelFormat::Nv12, 0, &mut nv);
        assert!(nv[0] > 16 && nv[0] < 80, "dark grey luma, got {}", nv[0]);
    }

    /// Full path inside one process: VirtualCamera-style writer -> named mapping -> renderer.
    #[test]
    fn renders_frames_from_shared_memory() {
        struct LocalFeed;
        impl FrameFeed for LocalFeed {
            fn open(&mut self) -> Option<Mapping> {
                let mut session = 0u32;
                // SAFETY: valid out pointer.
                unsafe {
                    windows::Win32::System::RemoteDesktop::ProcessIdToSessionId(
                        std::process::id(),
                        &mut session,
                    )
                    .ok()?
                };
                Mapping::open(&shm::session_mapping_name(session)).ok()
            }
        }
        let writer = Mapping::create().expect("create mapping");
        writer
            .slot()
            .write(640, 360, &test_pattern(640, 360), shm::tick_ms());
        let mut r = Renderer::new(Box::new(LocalFeed));
        let mut nv = vec![0u8; PixelFormat::Nv12.frame_len(1280, 720)];
        r.render(1280, 720, PixelFormat::Nv12, shm::tick_ms(), &mut nv);
        let mut bgra = vec![0u8; bgra_len(1280, 720)];
        nv12_to_bgra(&nv, 1280, 720, &mut bgra);
        assert!(matches_test_pattern(&bgra, 1280, 720, 8));
        // Writer gone -> placeholder.
        writer.slot().close();
        let mut out = vec![0u8; PixelFormat::Rgb32.frame_len(1280, 720)];
        r.render(1280, 720, PixelFormat::Rgb32, shm::tick_ms(), &mut out);
        assert!(!matches_test_pattern(&out, 1280, 720, 40));
    }
}
