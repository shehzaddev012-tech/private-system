//! The single video stream of the Helm Camera media source.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{E_FAIL, S_OK};
use windows::Win32::Media::KernelStreaming::PINNAME_VIDEO_CAPTURE;
use windows::Win32::Media::MediaFoundation::{
    IMFAsyncCallback, IMFAsyncResult, IMFAttributes, IMFMediaEvent, IMFMediaEventGenerator_Impl,
    IMFMediaEventQueue, IMFMediaSource, IMFMediaStream2, IMFMediaStream2_Impl, IMFMediaStream_Impl,
    IMFMediaType, IMFStreamDescriptor, MEMediaSample, MEStreamStarted, MEStreamStopped,
    MFCreateAttributes, MFCreateEventQueue, MFCreateMediaType, MFCreateMemoryBuffer,
    MFCreateSample, MFCreateStreamDescriptor, MFFrameSourceTypes_Color, MFGetSystemTime,
    MFMediaType_Video, MFSampleExtension_Token, MFVideoFormat_NV12, MFVideoFormat_RGB32,
    MFVideoInterlace_Progressive, MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS,
    MF_DEVICESTREAM_ATTRIBUTE_FRAMESOURCE_TYPES, MF_DEVICESTREAM_FRAMESERVER_SHARED,
    MF_DEVICESTREAM_STREAM_CATEGORY, MF_DEVICESTREAM_STREAM_ID, MF_E_INVALIDMEDIATYPE,
    MF_E_MEDIA_SOURCE_WRONGSTATE, MF_E_SHUTDOWN, MF_MT_ALL_SAMPLES_INDEPENDENT, MF_MT_AVG_BITRATE,
    MF_MT_DEFAULT_STRIDE, MF_MT_FIXED_SIZE_SAMPLES, MF_MT_FRAME_RATE, MF_MT_FRAME_SIZE,
    MF_MT_INTERLACE_MODE, MF_MT_MAJOR_TYPE, MF_MT_PIXEL_ASPECT_RATIO, MF_MT_SAMPLE_SIZE,
    MF_MT_SUBTYPE, MF_STREAM_STATE, MF_STREAM_STATE_RUNNING, MF_STREAM_STATE_STOPPED,
};
use windows::Win32::System::Com::StructuredStorage::PROPVARIANT;
use windows_core::{implement, IUnknown, Ref, GUID, HRESULT};

use crate::render::{PixelFormat, Renderer, SessionFeed};

/// Frame rate offered to consumers.
pub const FPS: u32 = 30;
/// Offered formats, most preferred first.
pub const FORMATS: [(u32, u32, PixelFormat); 4] = [
    (1280, 720, PixelFormat::Nv12),
    (1280, 720, PixelFormat::Rgb32),
    (640, 360, PixelFormat::Nv12),
    (640, 360, PixelFormat::Rgb32),
];

fn pack(hi: u32, lo: u32) -> u64 {
    ((hi as u64) << 32) | lo as u64
}

fn media_type(width: u32, height: u32, format: PixelFormat) -> windows_core::Result<IMFMediaType> {
    // SAFETY: plain attribute setters on a new media type.
    unsafe {
        let t = MFCreateMediaType()?;
        t.SetGUID(&MF_MT_MAJOR_TYPE, &MFMediaType_Video)?;
        let (subtype, stride, bpp) = match format {
            PixelFormat::Nv12 => (MFVideoFormat_NV12, width, 12),
            PixelFormat::Rgb32 => (MFVideoFormat_RGB32, width * 4, 32),
        };
        t.SetGUID(&MF_MT_SUBTYPE, &subtype)?;
        t.SetUINT64(&MF_MT_FRAME_SIZE, pack(width, height))?;
        t.SetUINT64(&MF_MT_FRAME_RATE, pack(FPS, 1))?;
        t.SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, pack(1, 1))?;
        t.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)?;
        t.SetUINT32(&MF_MT_ALL_SAMPLES_INDEPENDENT, 1)?;
        t.SetUINT32(&MF_MT_FIXED_SIZE_SAMPLES, 1)?;
        t.SetUINT32(&MF_MT_DEFAULT_STRIDE, stride)?;
        t.SetUINT32(&MF_MT_SAMPLE_SIZE, format.frame_len(width, height) as u32)?;
        t.SetUINT32(&MF_MT_AVG_BITRATE, width * height * bpp * FPS)?;
        Ok(t)
    }
}

/// Builds the stream descriptor (all offered media types, first one current) and the stream
/// attributes the Frame Server expects from a camera source.
pub fn create_descriptor() -> windows_core::Result<(IMFStreamDescriptor, IMFAttributes)> {
    let types = FORMATS
        .iter()
        .map(|&(w, h, f)| media_type(w, h, f).map(Some))
        .collect::<windows_core::Result<Vec<_>>>()?;
    // SAFETY: standard MF object construction.
    unsafe {
        let descriptor = MFCreateStreamDescriptor(0, &types)?;
        let handler = descriptor.GetMediaTypeHandler()?;
        if let Some(first) = &types[0] {
            handler.SetCurrentMediaType(first)?;
        }
        let mut attrs: Option<IMFAttributes> = None;
        MFCreateAttributes(&mut attrs, 8)?;
        let attrs = attrs.ok_or_else(|| windows_core::Error::from(E_FAIL))?;
        attrs.SetGUID(&MF_DEVICESTREAM_STREAM_CATEGORY, &PINNAME_VIDEO_CAPTURE)?;
        attrs.SetUINT32(&MF_DEVICESTREAM_STREAM_ID, 0)?;
        attrs.SetUINT32(&MF_DEVICESTREAM_FRAMESERVER_SHARED, 1)?;
        attrs.SetUINT32(
            &MF_DEVICESTREAM_ATTRIBUTE_FRAMESOURCE_TYPES,
            MFFrameSourceTypes_Color.0 as u32,
        )?;
        attrs.CopyAllItems(&descriptor)?;
        Ok((descriptor, attrs))
    }
}

#[derive(Clone, Copy, Debug)]
struct Output {
    width: u32,
    height: u32,
    format: PixelFormat,
    interval: Duration,
}

struct State {
    source: Option<IMFMediaSource>,
    state: MF_STREAM_STATE,
    shutdown: bool,
    output: Option<Output>,
    next_due: Option<Instant>,
}

#[implement(IMFMediaStream2)]
pub struct Stream {
    queue: IMFMediaEventQueue,
    descriptor: IMFStreamDescriptor,
    state: Mutex<State>,
    renderer: Mutex<Renderer>,
}

fn lock_err() -> windows_core::Error {
    E_FAIL.into()
}

impl Stream {
    pub fn new(
        descriptor: IMFStreamDescriptor,
        source: IMFMediaSource,
    ) -> windows_core::Result<Self> {
        Ok(Self {
            // SAFETY: plain constructor.
            queue: unsafe { MFCreateEventQueue()? },
            descriptor,
            state: Mutex::new(State {
                source: Some(source),
                state: MF_STREAM_STATE_STOPPED,
                shutdown: false,
                output: None,
                next_due: None,
            }),
            renderer: Mutex::new(Renderer::new(Box::new(SessionFeed))),
        })
    }

    fn current_output(&self) -> windows_core::Result<Output> {
        // SAFETY: plain getters.
        unsafe {
            let t = self
                .descriptor
                .GetMediaTypeHandler()?
                .GetCurrentMediaType()?;
            let subtype = t.GetGUID(&MF_MT_SUBTYPE)?;
            let format = if subtype == MFVideoFormat_NV12 {
                PixelFormat::Nv12
            } else if subtype == MFVideoFormat_RGB32 {
                PixelFormat::Rgb32
            } else {
                return Err(MF_E_INVALIDMEDIATYPE.into());
            };
            let size = t.GetUINT64(&MF_MT_FRAME_SIZE)?;
            let (width, height) = ((size >> 32) as u32, size as u32);
            let rate = t.GetUINT64(&MF_MT_FRAME_RATE).unwrap_or(pack(FPS, 1));
            let (num, den) = ((rate >> 32).max(1), (rate & 0xffff_ffff).max(1));
            let interval = Duration::from_nanos(1_000_000_000 * den / num);
            Ok(Output {
                width,
                height,
                format,
                interval,
            })
        }
    }

    /// Called by the source's `Start`.
    pub fn start(&self, start_position: *const PROPVARIANT) -> windows_core::Result<()> {
        let output = self.current_output()?;
        {
            let mut st = self.state.lock().map_err(|_| lock_err())?;
            if st.shutdown {
                return Err(MF_E_SHUTDOWN.into());
            }
            st.output = Some(output);
            st.state = MF_STREAM_STATE_RUNNING;
            st.next_due = None;
        }
        crate::log::write(&format!("stream start {output:?}"));
        // SAFETY: valid queue; the PROPVARIANT pointer comes from our caller.
        unsafe {
            self.queue.QueueEventParamVar(
                MEStreamStarted.0 as u32,
                &GUID::zeroed(),
                S_OK,
                start_position,
            )
        }
    }

    pub fn stop(&self) -> windows_core::Result<()> {
        {
            let mut st = self.state.lock().map_err(|_| lock_err())?;
            if st.shutdown {
                return Err(MF_E_SHUTDOWN.into());
            }
            st.state = MF_STREAM_STATE_STOPPED;
        }
        // SAFETY: valid queue.
        unsafe {
            self.queue.QueueEventParamVar(
                MEStreamStopped.0 as u32,
                &GUID::zeroed(),
                S_OK,
                std::ptr::null(),
            )
        }
    }

    pub fn shutdown(&self) {
        if let Ok(mut st) = self.state.lock() {
            st.shutdown = true;
            st.source = None;
            st.state = MF_STREAM_STATE_STOPPED;
        }
        // SAFETY: valid queue.
        unsafe {
            let _ = self.queue.Shutdown();
        }
    }
}

impl IMFMediaEventGenerator_Impl for Stream_Impl {
    fn GetEvent(
        &self,
        flags: MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS,
    ) -> windows_core::Result<IMFMediaEvent> {
        // SAFETY: the queue is thread-safe; no lock is held while it blocks.
        unsafe { self.queue.GetEvent(flags.0) }
    }
    fn BeginGetEvent(
        &self,
        callback: Ref<IMFAsyncCallback>,
        state: Ref<IUnknown>,
    ) -> windows_core::Result<()> {
        unsafe { self.queue.BeginGetEvent(callback.as_ref(), state.as_ref()) }
    }
    fn EndGetEvent(&self, result: Ref<IMFAsyncResult>) -> windows_core::Result<IMFMediaEvent> {
        unsafe { self.queue.EndGetEvent(result.as_ref()) }
    }
    fn QueueEvent(
        &self,
        met: u32,
        ext: *const GUID,
        hr: HRESULT,
        value: *const PROPVARIANT,
    ) -> windows_core::Result<()> {
        unsafe { self.queue.QueueEventParamVar(met, ext, hr, value) }
    }
}

impl IMFMediaStream_Impl for Stream_Impl {
    fn GetMediaSource(&self) -> windows_core::Result<IMFMediaSource> {
        let st = self.state.lock().map_err(|_| lock_err())?;
        st.source.clone().ok_or_else(|| MF_E_SHUTDOWN.into())
    }

    fn GetStreamDescriptor(&self) -> windows_core::Result<IMFStreamDescriptor> {
        let st = self.state.lock().map_err(|_| lock_err())?;
        if st.shutdown {
            return Err(MF_E_SHUTDOWN.into());
        }
        Ok(self.descriptor.clone())
    }

    fn RequestSample(&self, token: Ref<IUnknown>) -> windows_core::Result<()> {
        let (output, wait) = {
            let mut st = self.state.lock().map_err(|_| lock_err())?;
            if st.shutdown {
                return Err(MF_E_SHUTDOWN.into());
            }
            if st.state != MF_STREAM_STATE_RUNNING {
                return Err(MF_E_MEDIA_SOURCE_WRONGSTATE.into());
            }
            let output = st
                .output
                .ok_or_else(|| windows_core::Error::from(MF_E_MEDIA_SOURCE_WRONGSTATE))?;
            // Pace delivery to the negotiated frame rate.
            let now = Instant::now();
            let due = match st.next_due {
                Some(d) if d > now => d,
                _ => now,
            };
            st.next_due = Some(due + output.interval);
            (
                output,
                due.saturating_duration_since(now).min(output.interval),
            )
        };
        if !wait.is_zero() {
            std::thread::sleep(wait);
        }
        let len = output.format.frame_len(output.width, output.height);
        // SAFETY: the buffer is locked while the renderer writes exactly `len` bytes into it.
        unsafe {
            let buffer = MFCreateMemoryBuffer(len as u32)?;
            let mut data = std::ptr::null_mut();
            let mut max = 0u32;
            buffer.Lock(&mut data, Some(&mut max), None)?;
            if (max as usize) < len {
                let _ = buffer.Unlock();
                return Err(E_FAIL.into());
            }
            let dst = std::slice::from_raw_parts_mut(data, len);
            match self.renderer.lock() {
                Ok(mut r) => r.render(
                    output.width,
                    output.height,
                    output.format,
                    helm_camera::shm::tick_ms(),
                    dst,
                ),
                Err(_) => dst.fill(0),
            }
            buffer.Unlock()?;
            buffer.SetCurrentLength(len as u32)?;
            let sample = MFCreateSample()?;
            sample.AddBuffer(&buffer)?;
            sample.SetSampleTime(MFGetSystemTime())?;
            sample.SetSampleDuration((output.interval.as_nanos() / 100) as i64)?;
            if let Some(token) = token.as_ref() {
                sample.SetUnknown(&MFSampleExtension_Token, token)?;
            }
            self.queue
                .QueueEventParamUnk(MEMediaSample.0 as u32, &GUID::zeroed(), S_OK, &sample)
        }
    }
}

impl IMFMediaStream2_Impl for Stream_Impl {
    fn SetStreamState(&self, value: MF_STREAM_STATE) -> windows_core::Result<()> {
        let mut st = self.state.lock().map_err(|_| lock_err())?;
        if st.shutdown {
            return Err(MF_E_SHUTDOWN.into());
        }
        if value == MF_STREAM_STATE_RUNNING && st.output.is_none() {
            st.output = Some(self.current_output()?);
        }
        st.state = value;
        Ok(())
    }

    fn GetStreamState(&self) -> windows_core::Result<MF_STREAM_STATE> {
        let st = self.state.lock().map_err(|_| lock_err())?;
        if st.shutdown {
            return Err(MF_E_SHUTDOWN.into());
        }
        Ok(st.state)
    }
}
