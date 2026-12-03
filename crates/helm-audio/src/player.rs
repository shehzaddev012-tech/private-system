//! Playback of received packets on an output device.

use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use anyhow::{anyhow, bail, Context, Result};
use cpal::traits::{DeviceTrait, StreamTrait};
use cpal::{FromSample, SampleFormat, SizedSample};
use ringbuf::traits::{Producer, Split};
use ringbuf::{HeapProd, HeapRb};

use crate::devices::{device_name, open_output, Output};
use crate::playout::{Engine, JitterConfig, Slot, StatsCell, QUEUE_PACKETS};
use crate::voice::EchoRender;

/// Player settings.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PlayerConfig {
    /// Output device.
    pub output: Output,
    /// Jitter-buffer tuning.
    pub jitter: JitterConfig,
}

/// Playback statistics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlayerStats {
    /// Device name.
    pub device: String,
    /// Device sample rate.
    pub device_rate: u32,
    /// Device channel count.
    pub device_channels: u16,
    /// Smoothed jitter-buffer depth in ms (audio received but not yet played, excluding
    /// the device's own buffer).
    pub buffered_ms: u32,
    /// Current adaptive buffering target in ms.
    pub target_ms: u32,
    /// Times the buffer ran dry while playing.
    pub underruns: u64,
    /// 20 ms frames synthesised by packet-loss concealment.
    pub concealed_frames: u64,
    /// Frames dropped to keep latency bounded (latency cap, or backlog at (re)start).
    pub dropped_frames: u64,
    /// Packets that arrived after their slot was already played (or duplicates).
    pub stale_packets: u64,
    /// Malformed packets, or packets dropped because the queue was full.
    pub rejected_packets: u64,
    /// Frames decoded from real packets.
    pub played_frames: u64,
    /// Errors reported by the audio device.
    pub stream_errors: u64,
    /// Text of the most recent device error.
    pub last_error: Option<String>,
    /// Longest time spent in one audio callback, in microseconds.
    pub max_callback_us: u32,
    /// Largest number of frames the device requested in one callback.
    pub max_callback_frames: u32,
    /// Callbacks that took longer than 5 ms (audio thread starved or preempted).
    pub slow_callbacks: u64,
    /// Frames missing from the sequence (dropped by sender or transport); up to 3 in a
    /// row are concealed, longer gaps are skipped.
    pub lost_frames: u64,
}

/// Plays packets produced by [`crate::SystemAudioCapture`] / [`crate::MicCapture`] on
/// an output device. Stops when dropped.
pub struct Player {
    _stream: cpal::Stream,
    prod: Mutex<HeapProd<Slot>>,
    stats: Arc<StatsCell>,
    last_error: Arc<Mutex<Option<String>>>,
    device: String,
    rate: u32,
    channels: u16,
}

impl Player {
    /// Opens the output device and starts playout (silence until packets arrive).
    /// Pass an [`EchoRender`] to feed the local microphone's echo canceller.
    pub fn start(config: PlayerConfig, echo: Option<EchoRender>) -> Result<Self> {
        let device = open_output(&config.output)?;
        let name = device_name(&device);
        let supported = device
            .default_output_config()
            .with_context(|| format!("querying format of {name}"))?;
        let format = supported.sample_format();
        let stream_cfg: cpal::StreamConfig = supported.config();
        let rate = stream_cfg.sample_rate;
        let channels = stream_cfg.channels;
        if rate == 0 || channels == 0 {
            bail!("device {name} reports an invalid format");
        }
        let (prod, cons) = HeapRb::<Slot>::new(QUEUE_PACKETS).split();
        let stats = Arc::new(StatsCell::default());
        let tap = echo.map(|e| {
            e.rate.store(rate, Relaxed);
            e.prod
        });
        let engine = Engine::new(rate, config.jitter, cons, stats.clone(), tap)?;
        let last_error = Arc::new(Mutex::new(None));
        let errs = ErrorSink {
            stats: stats.clone(),
            last: last_error.clone(),
        };
        let stream = build_output(&device, stream_cfg, format, engine, errs)
            .with_context(|| format!("opening {name}"))?;
        stream.play().map_err(|e| anyhow!("starting {name}: {e}"))?;
        Ok(Self {
            _stream: stream,
            prod: Mutex::new(prod),
            stats,
            last_error,
            device: name,
            rate,
            channels,
        })
    }

    /// Queues one received packet. Cheap, never waits for the audio thread.
    pub fn push(&self, packet: &[u8]) {
        let Some(slot) = Slot::from_packet(packet) else {
            self.stats.rejected_packets.fetch_add(1, Relaxed);
            return;
        };
        let mut prod = match self.prod.lock() {
            Ok(p) => p,
            Err(poisoned) => poisoned.into_inner(),
        };
        if prod.try_push(slot).is_err() {
            self.stats.rejected_packets.fetch_add(1, Relaxed);
        }
    }

    /// Statistics.
    pub fn stats(&self) -> PlayerStats {
        let s = &self.stats;
        PlayerStats {
            device: self.device.clone(),
            device_rate: self.rate,
            device_channels: self.channels,
            buffered_ms: s.buffered_ms.load(Relaxed),
            target_ms: s.target_ms.load(Relaxed),
            underruns: s.underruns.load(Relaxed),
            concealed_frames: s.concealed_frames.load(Relaxed),
            dropped_frames: s.dropped_frames.load(Relaxed),
            stale_packets: s.stale_packets.load(Relaxed),
            rejected_packets: s.rejected_packets.load(Relaxed),
            played_frames: s.played_frames.load(Relaxed),
            stream_errors: s.stream_errors.load(Relaxed),
            last_error: self.last_error.lock().ok().and_then(|e| e.clone()),
            max_callback_us: s.max_callback_us.load(Relaxed),
            max_callback_frames: s.max_callback_frames.load(Relaxed),
            slow_callbacks: s.slow_callbacks.load(Relaxed),
            lost_frames: s.lost_frames.load(Relaxed),
        }
    }
}

/// Receives device errors (called by cpal outside the data callback).
struct ErrorSink {
    stats: Arc<StatsCell>,
    last: Arc<Mutex<Option<String>>>,
}

impl ErrorSink {
    fn report(&self, err: &cpal::Error) {
        self.stats.stream_errors.fetch_add(1, Relaxed);
        if let Ok(mut e) = self.last.lock() {
            *e = Some(err.to_string());
        }
    }
}

fn build_output(
    device: &cpal::Device,
    config: cpal::StreamConfig,
    format: SampleFormat,
    engine: Engine,
    errs: ErrorSink,
) -> Result<cpal::Stream> {
    match format {
        SampleFormat::F32 => build_output_typed::<f32>(device, config, engine, errs),
        SampleFormat::F64 => build_output_typed::<f64>(device, config, engine, errs),
        SampleFormat::I16 => build_output_typed::<i16>(device, config, engine, errs),
        SampleFormat::I32 => build_output_typed::<i32>(device, config, engine, errs),
        SampleFormat::U16 => build_output_typed::<u16>(device, config, engine, errs),
        SampleFormat::U8 => build_output_typed::<u8>(device, config, engine, errs),
        SampleFormat::I8 => build_output_typed::<i8>(device, config, engine, errs),
        other => bail!("unsupported sample format {other:?}"),
    }
}

fn build_output_typed<T>(
    device: &cpal::Device,
    config: cpal::StreamConfig,
    mut engine: Engine,
    errs: ErrorSink,
) -> Result<cpal::Stream>
where
    T: SizedSample + FromSample<f32> + Send + 'static,
{
    let ch = usize::from(config.channels.max(1));
    let stats = errs.stats.clone();
    let stream = device.build_output_stream(
        config,
        move |data: &mut [T], _: &cpal::OutputCallbackInfo| {
            let t0 = Instant::now();
            let mut mono = [0.0f32; 1024];
            for chunk in data.chunks_mut(1024 * ch) {
                let frames = chunk.len() / ch;
                engine.render(&mut mono[..frames]);
                for (frame, v) in chunk.chunks_exact_mut(ch).zip(&mono[..frames]) {
                    let s = T::from_sample(v.clamp(-1.0, 1.0));
                    frame.fill(s);
                }
            }
            let us = t0.elapsed().as_micros().min(u128::from(u32::MAX)) as u32;
            stats.max_callback_us.fetch_max(us, Relaxed);
            if us > 5_000 {
                stats.slow_callbacks.fetch_add(1, Relaxed);
            }
            stats
                .max_callback_frames
                .fetch_max((data.len() / ch) as u32, Relaxed);
        },
        move |err| errs.report(&err),
        None,
    )?;
    Ok(stream)
}
