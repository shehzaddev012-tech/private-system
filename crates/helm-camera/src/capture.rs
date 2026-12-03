//! Viewer side: webcam capture through Media Foundation.
//!
//! [`list_cameras`] enumerates video capture devices (`MFEnumDeviceSources` with
//! `MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID`), [`CameraCapture::start`] opens one with an
//! `IMFSourceReader` on a background thread, picks the native format closest to the requested size
//! and frame rate, lets the reader's video processor convert it to RGB32 and delivers packed,
//! top-down BGRA [`Frame`]s to a callback.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows::Win32::Media::MediaFoundation::{
    IMF2DBuffer, IMFActivate, IMFAttributes, IMFMediaSource, IMFMediaType, IMFSample,
    IMFSourceReader, MFCreateAttributes, MFCreateMediaType, MFCreateSourceReaderFromMediaSource,
    MFEnumDeviceSources, MFMediaType_Video, MFVideoFormat_RGB32,
    MF_DEVSOURCE_ATTRIBUTE_FRIENDLY_NAME, MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE,
    MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID,
    MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_SYMBOLIC_LINK, MF_LOW_LATENCY, MF_MT_DEFAULT_STRIDE,
    MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE, MF_MT_MAJOR_TYPE, MF_MT_SUBTYPE,
    MF_SOURCE_READERF_ENDOFSTREAM, MF_SOURCE_READERF_ERROR,
    MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, MF_SOURCE_READER_FIRST_VIDEO_STREAM,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows_core::{Interface, GUID, PWSTR};

use crate::frame::Frame;
use crate::win::MfThread;
use crate::{Context, Error, Result};

/// A video capture device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CameraInfo {
    pub name: String,
    /// Unique device path (`MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_SYMBOLIC_LINK`).
    pub id: String,
}

/// What to capture.
#[derive(Clone, Debug)]
pub struct CaptureOptions {
    /// Camera to open: matched against [`CameraInfo::id`] exactly, then as a case-insensitive
    /// substring of [`CameraInfo::name`]. `None` opens the first camera.
    pub device: Option<String>,
    /// Preferred frame size; the closest native format is used (frames are not rescaled here).
    pub width: u32,
    pub height: u32,
    /// Upper bound on delivered frames per second (extra frames are dropped).
    pub max_fps: u32,
}

impl Default for CaptureOptions {
    fn default() -> Self {
        Self {
            device: None,
            width: 640,
            height: 360,
            max_fps: 15,
        }
    }
}

fn mf_string(attrs: &IMFAttributes, key: &GUID) -> Option<String> {
    let mut ptr = PWSTR::null();
    let mut len = 0u32;
    // SAFETY: valid out pointers; the string is freed with CoTaskMemFree.
    unsafe {
        attrs.GetAllocatedString(key, &mut ptr, &mut len).ok()?;
        let s = ptr.to_string().ok();
        CoTaskMemFree(Some(ptr.0 as *const _));
        s
    }
}

/// Enumerates video capture devices (needs COM/MF on the calling thread).
fn enum_devices() -> Result<Vec<(IMFActivate, CameraInfo)>> {
    let mut attrs: Option<IMFAttributes> = None;
    // SAFETY: standard MF calls with valid out pointers.
    unsafe {
        MFCreateAttributes(&mut attrs, 1).ctx("MFCreateAttributes")?;
        let attrs = attrs.ok_or_else(|| Error::new("MFCreateAttributes returned nothing"))?;
        attrs
            .SetGUID(
                &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE,
                &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_GUID,
            )
            .ctx("selecting video capture devices")?;
        let mut list: *mut Option<IMFActivate> = std::ptr::null_mut();
        let mut count = 0u32;
        MFEnumDeviceSources(&attrs, &mut list, &mut count).ctx("MFEnumDeviceSources")?;
        let mut out = Vec::with_capacity(count as usize);
        for i in 0..count as usize {
            // Take ownership of each element so it is released once.
            if let Some(activate) = std::ptr::read(list.add(i)) {
                let info = CameraInfo {
                    name: mf_string(&activate.cast()?, &MF_DEVSOURCE_ATTRIBUTE_FRIENDLY_NAME)
                        .unwrap_or_default(),
                    id: mf_string(
                        &activate.cast()?,
                        &MF_DEVSOURCE_ATTRIBUTE_SOURCE_TYPE_VIDCAP_SYMBOLIC_LINK,
                    )
                    .unwrap_or_default(),
                };
                out.push((activate, info));
            }
        }
        if !list.is_null() {
            CoTaskMemFree(Some(list as *const _));
        }
        Ok(out)
    }
}

/// Lists the video capture devices of this PC (physical webcams and virtual cameras).
pub fn list_cameras() -> Result<Vec<CameraInfo>> {
    let _mf = MfThread::init()?;
    Ok(enum_devices()?.into_iter().map(|(_, info)| info).collect())
}

fn pick_device(
    devices: Vec<(IMFActivate, CameraInfo)>,
    wanted: Option<&str>,
) -> Option<(IMFActivate, CameraInfo)> {
    match wanted {
        None => devices.into_iter().next(),
        Some(w) => {
            let lower = w.to_lowercase();
            let idx = devices.iter().position(|(_, i)| i.id == w).or_else(|| {
                devices
                    .iter()
                    .position(|(_, i)| i.name.to_lowercase().contains(&lower))
            })?;
            devices.into_iter().nth(idx)
        }
    }
}

fn split_u64(v: u64) -> (u32, u32) {
    ((v >> 32) as u32, v as u32)
}

/// Score of a native format: lower is better. Prefers sizes at least as large as requested (so the
/// sender can downscale) and close to it, with a frame rate of at least `fps`.
pub(crate) fn format_score(width: u32, height: u32, fps: f64, want: &CaptureOptions) -> u64 {
    let area = width as i64 * height as i64;
    let want_area = want.width as i64 * want.height as i64;
    let size_penalty = if area >= want_area {
        (area - want_area) as u64
    } else {
        4 * (want_area - area) as u64
    };
    let fps_penalty = if fps + 0.5 >= want.max_fps as f64 {
        0
    } else {
        1_000_000
    };
    size_penalty + fps_penalty
}

fn configure_reader(reader: &IMFSourceReader, opts: &CaptureOptions) -> Result<(u32, u32, i32)> {
    let stream = MF_SOURCE_READER_FIRST_VIDEO_STREAM.0 as u32;
    // SAFETY: plain COM calls on a valid reader.
    unsafe {
        let mut best: Option<(u64, IMFMediaType)> = None;
        for i in 0.. {
            let Ok(t) = reader.GetNativeMediaType(stream, i) else {
                break;
            };
            let (w, h) = split_u64(t.GetUINT64(&MF_MT_FRAME_SIZE).unwrap_or(0));
            let (num, den) = split_u64(t.GetUINT64(&MF_MT_FRAME_RATE).unwrap_or(0));
            let fps = if den == 0 {
                0.0
            } else {
                num as f64 / den as f64
            };
            let score = format_score(w, h, fps, opts);
            if best.as_ref().is_none_or(|(s, _)| score < *s) {
                best = Some((score, t));
            }
        }
        if let Some((_, native)) = &best {
            reader
                .SetCurrentMediaType(stream, None, native)
                .ctx("selecting the camera format")?;
        }
        let rgb = MFCreateMediaType().ctx("MFCreateMediaType")?;
        rgb.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)
            .ctx("media type")?;
        rgb.SetGUID(&MF_MT_SUBTYPE, &MFVideoFormat_RGB32)
            .ctx("media type")?;
        reader
            .SetCurrentMediaType(stream, None, &rgb)
            .ctx("requesting RGB32 output")?;
        let current = reader
            .GetCurrentMediaType(stream)
            .ctx("reading the output format")?;
        let (w, h) = split_u64(current.GetUINT64(&MF_MT_FRAME_SIZE).ctx("frame size")?);
        let stride = current
            .GetUINT32(&MF_MT_DEFAULT_STRIDE)
            .map(|s| s as i32)
            .unwrap_or(w as i32 * 4);
        Ok((w, h, stride))
    }
}

/// Copies an RGB32 sample into packed top-down BGRA with opaque alpha.
fn sample_to_bgra(
    sample: &IMFSample,
    width: u32,
    height: u32,
    default_stride: i32,
) -> Result<Vec<u8>> {
    let row = width as usize * 4;
    let mut out = vec![0u8; row * height as usize];
    // SAFETY: the buffer stays locked while we read `height` rows of `row` bytes at `pitch` spacing.
    unsafe {
        let buffer = sample
            .ConvertToContiguousBuffer()
            .ctx("reading the camera sample")?;
        if let Ok(buf2d) = buffer.cast::<IMF2DBuffer>() {
            let mut scan0 = std::ptr::null_mut();
            let mut pitch = 0i32;
            buf2d
                .Lock2D(&mut scan0, &mut pitch)
                .ctx("locking the camera sample")?;
            copy_rows(scan0, pitch as isize, row, height as usize, &mut out);
            let _ = buf2d.Unlock2D();
        } else {
            let mut data = std::ptr::null_mut();
            let mut len = 0u32;
            buffer
                .Lock(&mut data, None, Some(&mut len))
                .ctx("locking the camera sample")?;
            let needed = row * height as usize;
            if (len as usize) < needed {
                let _ = buffer.Unlock();
                return Err(Error::new("camera sample is smaller than its format"));
            }
            let (start, pitch) = if default_stride < 0 {
                (data.add((height as usize - 1) * row), -(row as isize))
            } else {
                (data, row as isize)
            };
            copy_rows(start, pitch, row, height as usize, &mut out);
            let _ = buffer.Unlock();
        }
    }
    for px in out.as_chunks_mut::<4>().0.iter_mut() {
        px[3] = 255;
    }
    Ok(out)
}

/// # Safety
/// `scan0` must point to `rows` rows of at least `row` bytes spaced `pitch` bytes apart.
unsafe fn copy_rows(scan0: *const u8, pitch: isize, row: usize, rows: usize, out: &mut [u8]) {
    for y in 0..rows {
        // SAFETY: guaranteed by the caller.
        let src = unsafe { std::slice::from_raw_parts(scan0.offset(pitch * y as isize), row) };
        out[y * row..(y + 1) * row].copy_from_slice(src);
    }
}

/// MF state of an opened camera: init guard, source, reader, device, (width, height, stride).
type OpenedCamera = (
    MfThread,
    IMFMediaSource,
    IMFSourceReader,
    CameraInfo,
    (u32, u32, i32),
);

/// A running webcam capture. Frames are delivered on a background thread until this is dropped.
pub struct CameraCapture {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
    camera: CameraInfo,
    size: (u32, u32),
}

impl CameraCapture {
    /// Opens the first camera with the default options (about 640x360, at most 15 fps).
    pub fn start(on_frame: impl FnMut(Frame) + Send + 'static) -> Result<Self> {
        Self::start_with(CaptureOptions::default(), on_frame)
    }

    /// Opens a camera. Fails with an error if no camera exists or it cannot be opened (e.g. the
    /// Windows camera privacy setting blocks desktop apps).
    pub fn start_with(
        options: CaptureOptions,
        mut on_frame: impl FnMut(Frame) + Send + 'static,
    ) -> Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(CameraInfo, u32, u32)>>();
        let stop_flag = stop.clone();
        let thread = std::thread::Builder::new()
            .name("helm-camera-capture".into())
            .spawn(move || {
                let setup = || -> Result<OpenedCamera> {
                    let mf = MfThread::init()?;
                    let (activate, info) = pick_device(enum_devices()?, options.device.as_deref())
                        .ok_or_else(|| Error::new("no camera found"))?;
                    // SAFETY: standard MF activation and reader creation.
                    unsafe {
                        let source: IMFMediaSource =
                            activate.ActivateObject().ctx("opening the camera")?;
                        let mut attrs: Option<IMFAttributes> = None;
                        MFCreateAttributes(&mut attrs, 2).ctx("MFCreateAttributes")?;
                        let attrs = attrs
                            .ok_or_else(|| Error::new("MFCreateAttributes returned nothing"))?;
                        // Hand over the newest frame instead of buffering several.
                        attrs.SetUINT32(&MF_LOW_LATENCY, 1).ctx("low latency")?;
                        attrs
                            .SetUINT32(&MF_SOURCE_READER_ENABLE_VIDEO_PROCESSING, 1)
                            .ctx("reader attributes")?;
                        let reader = MFCreateSourceReaderFromMediaSource(&source, &attrs)
                            .ctx("creating the source reader")?;
                        let format = configure_reader(&reader, &options)?;
                        Ok((mf, source, reader, info, format))
                    }
                };
                let (_mf, source, reader, info, (w, h, stride)) = match setup() {
                    Ok(v) => v,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                let _ = ready_tx.send(Ok((info, w, h)));
                let min_gap = Duration::from_millis(1000 / options.max_fps.max(1) as u64);
                let started = Instant::now();
                let mut last: Option<Instant> = None;
                while !stop_flag.load(Ordering::Acquire) {
                    let mut flags = 0u32;
                    let mut ts = 0i64;
                    let mut sample: Option<IMFSample> = None;
                    // SAFETY: valid reader and out pointers.
                    let read = unsafe {
                        reader.ReadSample(
                            MF_SOURCE_READER_FIRST_VIDEO_STREAM.0 as u32,
                            0,
                            None,
                            Some(&mut flags),
                            Some(&mut ts),
                            Some(&mut sample),
                        )
                    };
                    if read.is_err()
                        || flags
                            & (MF_SOURCE_READERF_ERROR.0 as u32
                                | MF_SOURCE_READERF_ENDOFSTREAM.0 as u32)
                            != 0
                    {
                        break;
                    }
                    let Some(sample) = sample else { continue };
                    let now = Instant::now();
                    if last
                        .is_some_and(|l| now.duration_since(l) + Duration::from_millis(3) < min_gap)
                    {
                        continue;
                    }
                    last = Some(now);
                    if let Ok(data) = sample_to_bgra(&sample, w, h, stride) {
                        if let Some(frame) = Frame::new(w, h, data, started.elapsed()) {
                            on_frame(frame);
                        }
                    }
                }
                // SAFETY: valid source; releases the camera promptly.
                unsafe {
                    let _ = source.Shutdown();
                }
            })
            .map_err(|e| Error::new(format!("spawning the capture thread: {e}")))?;
        match ready_rx.recv() {
            Ok(Ok((camera, w, h))) => Ok(Self {
                stop,
                thread: Some(thread),
                camera,
                size: (w, h),
            }),
            Ok(Err(e)) => {
                let _ = thread.join();
                Err(e)
            }
            Err(_) => {
                let _ = thread.join();
                Err(Error::new("capture thread ended unexpectedly"))
            }
        }
    }

    /// The camera being captured.
    pub fn camera(&self) -> &CameraInfo {
        &self.camera
    }

    /// Size of the delivered frames.
    pub fn frame_size(&self) -> (u32, u32) {
        self.size
    }
}

impl Drop for CameraCapture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_score_prefers_close_and_fast_enough() {
        let want = CaptureOptions::default();
        let hd30 = format_score(1280, 720, 30.0, &want);
        let exact15 = format_score(640, 360, 15.0, &want);
        let vga30 = format_score(640, 480, 30.0, &want);
        let small = format_score(320, 240, 30.0, &want);
        let slow = format_score(640, 360, 5.0, &want);
        assert!(exact15 < vga30 && vga30 < hd30);
        assert!(vga30 < small);
        assert!(hd30 < slow);
    }

    #[test]
    fn copy_rows_handles_bottom_up() {
        let src: Vec<u8> = (0..16).collect(); // 2 rows of 8 bytes
        let mut out = vec![0u8; 16];
        unsafe { copy_rows(src.as_ptr().add(8), -8, 8, 2, &mut out) };
        assert_eq!(&out[..8], &src[8..]);
        assert_eq!(&out[8..], &src[..8]);
    }

    /// This PC may have no webcam: enumeration must still work and report an empty list, and
    /// opening must fail cleanly instead of hanging.
    #[test]
    fn enumerate_and_open_without_crashing() {
        let cams = list_cameras().expect("enumeration works");
        let wanted = Some("no such camera 1d0c".to_string());
        let res = CameraCapture::start_with(
            CaptureOptions {
                device: wanted,
                ..Default::default()
            },
            |_| {},
        );
        assert!(res.is_err());
        eprintln!("cameras: {cams:?}");
    }
}
