//! Capture side: WASAPI loopback (system audio) and microphone capture to Opus packets.
//!
//! The cpal input callback only downmixes to mono and copies into a lock-free ring; a
//! worker thread resamples to 48 kHz (sinc), runs voice processing (mic only), encodes
//! 20 ms Opus frames and hands packets to the caller's `on_packet` closure.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle, Thread};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{FromSample, SampleFormat, SizedSample};
use ringbuf::traits::{Consumer, Observer, Producer, Split};
use ringbuf::{HeapCons, HeapProd, HeapRb};

use crate::codec::{Content, EncoderConfig, FrameEncoder};
use crate::devices::device_name;
use crate::dsp::{downmix, StreamResampler, BLOCK_10MS, FRAME, RATE};
use crate::packet;
use crate::voice::{EchoCapture, VoiceProcessing, VoiceProcessor};

/// Consecutive silent 20 ms frames sent before the sender pauses (with `skip_silence`).
const SILENT_FRAMES_BEFORE_PAUSE: u32 = 5;

/// System-audio (loopback) capture settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SystemAudioConfig {
    /// Opus bitrate in bit/s (default 32 000).
    pub bitrate: i32,
    /// Opus complexity 0..=10 (default 10).
    pub complexity: i32,
    /// Do not send frames of pure digital silence (after 100 ms of it). The receiver
    /// simply runs dry and plays silence. Default true.
    pub skip_silence: bool,
}

impl Default for SystemAudioConfig {
    fn default() -> Self {
        Self {
            bitrate: 32_000,
            complexity: 10,
            skip_silence: true,
        }
    }
}

/// Microphone capture settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MicConfig {
    /// Opus bitrate in bit/s (default 24 000).
    pub bitrate: i32,
    /// Opus complexity 0..=10 (default 10).
    pub complexity: i32,
    /// Echo cancellation / noise suppression / gain.
    pub processing: VoiceProcessing,
    /// Start muted.
    pub start_muted: bool,
}

impl Default for MicConfig {
    fn default() -> Self {
        Self {
            bitrate: 24_000,
            complexity: 10,
            processing: VoiceProcessing::default(),
            start_muted: false,
        }
    }
}

/// Capture statistics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureStats {
    /// Device name.
    pub device: String,
    /// Device sample rate.
    pub device_rate: u32,
    /// Device channel count.
    pub device_channels: u16,
    /// Packets handed to `on_packet`.
    pub packets: u64,
    /// Total packet bytes (incl. header).
    pub bytes: u64,
    /// Samples lost because the worker fell behind (should stay 0).
    pub overflow_samples: u64,
    /// Errors reported by the audio device.
    pub stream_errors: u64,
    /// Text of the most recent device error.
    pub last_error: Option<String>,
    /// Echo cancellation active (mic only).
    pub echo_cancellation: bool,
}

#[derive(Default)]
struct Counters {
    packets: AtomicU64,
    bytes: AtomicU64,
    overflow: AtomicU64,
    errors: AtomicU64,
    last_error: Mutex<Option<String>>,
    aec: AtomicBool,
}

struct Core {
    stream: Option<cpal::Stream>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    counters: Arc<Counters>,
    device: String,
    rate: u32,
    channels: u16,
}

impl Core {
    fn stats(&self) -> CaptureStats {
        CaptureStats {
            device: self.device.clone(),
            device_rate: self.rate,
            device_channels: self.channels,
            packets: self.counters.packets.load(Relaxed),
            bytes: self.counters.bytes.load(Relaxed),
            overflow_samples: self.counters.overflow.load(Relaxed),
            stream_errors: self.counters.errors.load(Relaxed),
            last_error: self.counters.last_error.lock().ok().and_then(|e| e.clone()),
            echo_cancellation: self.counters.aec.load(Relaxed),
        }
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        // Stop the device first so the callback no longer touches the ring.
        drop(self.stream.take());
        self.stop.store(true, Relaxed);
        if let Some(w) = self.worker.take() {
            w.thread().unpark();
            let _ = w.join();
        }
    }
}

struct WorkerSetup {
    rate: u32,
    cons: HeapCons<f32>,
    stop: Arc<AtomicBool>,
    counters: Arc<Counters>,
    enc: EncoderConfig,
    skip_silence: bool,
    voice: Option<(VoiceProcessing, Option<EchoCapture>)>,
    muted: Option<Arc<AtomicBool>>,
}

fn start_core(
    device: cpal::Device,
    loopback: bool,
    enc: EncoderConfig,
    skip_silence: bool,
    voice: Option<(VoiceProcessing, Option<EchoCapture>)>,
    muted: Option<Arc<AtomicBool>>,
    on_packet: Box<dyn FnMut(Vec<u8>) + Send>,
) -> Result<Core> {
    let name = device_name(&device);
    let supported = if loopback {
        device.default_output_config()
    } else {
        device.default_input_config()
    }
    .with_context(|| format!("querying format of {name}"))?;
    let format = supported.sample_format();
    let config: cpal::StreamConfig = supported.config();
    let rate = config.sample_rate;
    let channels = config.channels;
    if rate == 0 || channels == 0 {
        bail!("device {name} reports an invalid format");
    }

    // Two seconds of mono audio between callback and worker.
    let (prod, cons) = HeapRb::<f32>::new(rate as usize * 2).split();
    let stop = Arc::new(AtomicBool::new(false));
    let counters = Arc::new(Counters::default());

    // Validate encoder settings before spawning anything.
    FrameEncoder::new(enc)?;
    let setup = WorkerSetup {
        rate,
        cons,
        stop: stop.clone(),
        counters: counters.clone(),
        enc,
        skip_silence,
        voice,
        muted,
    };
    let worker = thread::Builder::new()
        .name(if loopback {
            "helm-audio-loopback".into()
        } else {
            "helm-audio-mic".into()
        })
        .spawn(move || worker_main(setup, on_packet))
        .context("spawning audio worker")?;

    let stream = build_input(
        &device,
        config,
        format,
        prod,
        worker.thread().clone(),
        counters.clone(),
    );
    let stream = match stream {
        Ok(s) => s,
        Err(e) => {
            stop.store(true, Relaxed);
            worker.thread().unpark();
            let _ = worker.join();
            return Err(e.context(format!("opening {name}")));
        }
    };
    if let Err(e) = stream.play() {
        stop.store(true, Relaxed);
        worker.thread().unpark();
        let _ = worker.join();
        return Err(anyhow!("starting {name}: {e}"));
    }
    Ok(Core {
        stream: Some(stream),
        stop,
        worker: Some(worker),
        counters,
        device: name,
        rate,
        channels,
    })
}

fn build_input(
    device: &cpal::Device,
    config: cpal::StreamConfig,
    format: SampleFormat,
    prod: HeapProd<f32>,
    waker: Thread,
    counters: Arc<Counters>,
) -> Result<cpal::Stream> {
    match format {
        SampleFormat::F32 => build_input_typed::<f32>(device, config, prod, waker, counters),
        SampleFormat::F64 => build_input_typed::<f64>(device, config, prod, waker, counters),
        SampleFormat::I16 => build_input_typed::<i16>(device, config, prod, waker, counters),
        SampleFormat::I32 => build_input_typed::<i32>(device, config, prod, waker, counters),
        SampleFormat::U16 => build_input_typed::<u16>(device, config, prod, waker, counters),
        SampleFormat::U8 => build_input_typed::<u8>(device, config, prod, waker, counters),
        SampleFormat::I8 => build_input_typed::<i8>(device, config, prod, waker, counters),
        other => bail!("unsupported sample format {other:?}"),
    }
}

fn build_input_typed<T>(
    device: &cpal::Device,
    config: cpal::StreamConfig,
    mut prod: HeapProd<f32>,
    waker: Thread,
    counters: Arc<Counters>,
) -> Result<cpal::Stream>
where
    T: SizedSample + Send + 'static,
    f32: FromSample<T>,
{
    let ch = usize::from(config.channels.max(1));
    let err_counters = counters.clone();
    let stream = device.build_input_stream(
        config,
        move |data: &[T], _: &cpal::InputCallbackInfo| {
            let mut tmp = [0.0f32; 512];
            for chunk in data.chunks(512 * ch) {
                let frames = chunk.len() / ch;
                downmix(chunk, ch, &mut tmp[..frames], |s: T| s.to_sample::<f32>());
                let pushed = prod.push_slice(&tmp[..frames]);
                if pushed < frames {
                    counters
                        .overflow
                        .fetch_add((frames - pushed) as u64, Relaxed);
                }
            }
            waker.unpark();
        },
        move |err| {
            err_counters.errors.fetch_add(1, Relaxed);
            if let Ok(mut e) = err_counters.last_error.lock() {
                *e = Some(err.to_string());
            }
        },
        None,
    )?;
    Ok(stream)
}

fn worker_main(mut s: WorkerSetup, mut on_packet: Box<dyn FnMut(Vec<u8>) + Send>) {
    let Ok(mut enc) = FrameEncoder::new(s.enc) else {
        return;
    };
    let Ok(mut rs) = StreamResampler::new(s.rate, RATE, (s.rate as usize / 100).max(1), false)
    else {
        return;
    };
    let mut vp = s
        .voice
        .take()
        .map(|(cfg, echo)| VoiceProcessor::new(cfg, echo));
    if let Some(v) = vp.as_ref() {
        s.counters.aec.store(v.aec_active(), Relaxed);
    }
    let mut pop_buf = vec![0.0f32; 4096];
    let mut acc: Vec<f32> = Vec::with_capacity(RATE as usize);
    let mut frame: Vec<f32> = Vec::with_capacity(FRAME);
    let mut silent_run = 0u32;
    let mut was_muted = true;

    while !s.stop.load(Relaxed) {
        if s.cons.occupied_len() == 0 {
            thread::park_timeout(Duration::from_millis(20));
            continue;
        }
        while s.cons.occupied_len() > 0 {
            let n = s.cons.pop_slice(&mut pop_buf);
            rs.process(&pop_buf[..n], |o| acc.extend_from_slice(o));
        }
        let mut used = 0;
        while acc.len() - used >= BLOCK_10MS {
            let block = &mut acc[used..used + BLOCK_10MS];
            used += BLOCK_10MS;
            if let Some(v) = vp.as_mut() {
                let _ = v.process(block);
            }
            frame.extend_from_slice(block);
            if frame.len() < FRAME {
                continue;
            }
            let muted = s.muted.as_ref().is_some_and(|m| m.load(Relaxed));
            // (send?, flags)
            let (send, flags) = if muted {
                if was_muted {
                    (false, 0)
                } else {
                    // Last frame before muting: fade out and tell the receiver.
                    let n = frame.len() as f32;
                    for (i, v) in frame.iter_mut().enumerate() {
                        *v *= 1.0 - (i as f32 + 0.5) / n;
                    }
                    was_muted = true;
                    (true, packet::FLAG_PAUSE)
                }
            } else {
                let peak = frame.iter().fold(0.0f32, |m, v| m.max(v.abs()));
                if peak < 1e-5 {
                    silent_run = silent_run.saturating_add(1);
                } else {
                    silent_run = 0;
                }
                if was_muted {
                    for (i, v) in frame[..240].iter_mut().enumerate() {
                        *v *= (i as f32 + 0.5) / 240.0;
                    }
                    was_muted = false;
                }
                match (s.skip_silence, silent_run) {
                    (true, r) if r > SILENT_FRAMES_BEFORE_PAUSE => (false, 0),
                    (true, SILENT_FRAMES_BEFORE_PAUSE) => (true, packet::FLAG_PAUSE),
                    _ => (true, 0),
                }
            };
            if send {
                if let Ok(pkt) = enc.encode_with_flags(&frame, flags) {
                    s.counters.packets.fetch_add(1, Relaxed);
                    s.counters.bytes.fetch_add(pkt.len() as u64, Relaxed);
                    on_packet(pkt);
                }
            }
            frame.clear();
        }
        acc.drain(..used);
    }
}

/// Captures everything played on the default output device (WASAPI loopback) and emits
/// 20 ms Opus packets. Stops when dropped.
pub struct SystemAudioCapture {
    core: Core,
}

impl SystemAudioCapture {
    /// Starts loopback capture of the default output device. `on_packet` is called from a
    /// dedicated worker thread (never from the audio callback) with each packet.
    pub fn start(
        config: SystemAudioConfig,
        on_packet: impl FnMut(Vec<u8>) + Send + 'static,
    ) -> Result<Self> {
        let device = cpal::default_host()
            .default_output_device()
            .ok_or_else(|| anyhow!("no default output device to capture"))?;
        let enc = EncoderConfig {
            bitrate: config.bitrate,
            complexity: config.complexity,
            content: Content::General,
        };
        let core = start_core(
            device,
            true,
            enc,
            config.skip_silence,
            None,
            None,
            Box::new(on_packet),
        )?;
        Ok(Self { core })
    }

    /// Statistics.
    pub fn stats(&self) -> CaptureStats {
        self.core.stats()
    }
}

/// Captures the default microphone, applies voice processing and emits 20 ms Opus
/// packets. Stops when dropped.
pub struct MicCapture {
    core: Core,
    muted: Arc<AtomicBool>,
}

impl MicCapture {
    /// Starts capturing the default input device. Pass the [`EchoCapture`] end of an
    /// [`crate::echo_link`] whose [`crate::EchoRender`] end was given to the local
    /// [`crate::Player`] to enable echo cancellation. `on_packet` runs on a worker thread.
    pub fn start(
        config: MicConfig,
        echo: Option<EchoCapture>,
        on_packet: impl FnMut(Vec<u8>) + Send + 'static,
    ) -> Result<Self> {
        let device = cpal::default_host()
            .default_input_device()
            .ok_or_else(|| anyhow!("no microphone (default input device) found"))?;
        let enc = EncoderConfig {
            bitrate: config.bitrate,
            complexity: config.complexity,
            content: Content::Voice,
        };
        let muted = Arc::new(AtomicBool::new(config.start_muted));
        let core = start_core(
            device,
            false,
            enc,
            false,
            Some((config.processing, echo)),
            Some(muted.clone()),
            Box::new(on_packet),
        )?;
        Ok(Self { core, muted })
    }

    /// Mutes or unmutes. While muted nothing is sent.
    pub fn set_muted(&self, muted: bool) {
        self.muted.store(muted, Relaxed);
    }

    /// Current mute state.
    pub fn is_muted(&self) -> bool {
        self.muted.load(Relaxed)
    }

    /// Statistics.
    pub fn stats(&self) -> CaptureStats {
        self.core.stats()
    }
}
