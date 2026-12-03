//! Receiver side: jitter buffer, decoding, concealment and clock-drift compensation.
//!
//! The [`Engine`] runs inside the audio output callback. The network thread only copies
//! packets into a lock-free SPSC queue of fixed-size slots; everything else (sequence
//! checks, Opus decoding, concealment, resampling to the device rate) happens on demand
//! in the callback, so concealment is timed exactly when audio is missing. Nothing in the
//! callback path allocates or locks.
//!
//! Policy:
//! * Start (and restart after an underrun) once `target` ms of packets are queued; the
//!   first frame is faded in.
//! * Queue empty while playing: up to 3 frames (60 ms) of Opus PLC, the last one faded
//!   out, then silence until the target is buffered again. Every underrun raises the
//!   adaptive target by 20 ms (up to `max_target_ms`); 15 s without underruns lowers it
//!   by 10 ms again.
//! * Queue empty right after a packet flagged PAUSE (sender stopped on silence or mute):
//!   silence without PLC, no underrun counted, target unchanged.
//! * Sequence gap (sender or transport dropped frames, e.g. a lane that drops the oldest
//!   unsent packets under congestion): up to 3 missing frames are concealed with Opus PLC
//!   in place (timeline kept); larger gaps are skipped (the audio is late anyway) with a
//!   5 ms crossfade from concealment into the next packet. Both count as `lost_frames`.
//! * The playout speed is nudged (+-1 % max, via the resampler ratio) to hold the
//!   buffer at the target; this absorbs sender/receiver clock drift and slowly removes
//!   extra latency after network stalls.
//! * Buffer above `max_latency_ms` (e.g. a burst after a TCP stall): the oldest packets
//!   are dropped down to the target, with a 5 ms crossfade from concealment into the
//!   new audio.

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::Arc;

use anyhow::Result;
use ringbuf::traits::{Consumer, Observer, Producer};
use ringbuf::{HeapCons, HeapProd};

use crate::codec::FrameDecoder;
use crate::dsp::{StreamResampler, FRAME, RATE};
use crate::packet::{self, MAX_PAYLOAD};

/// Frames of PLC before an underrun turns into silence.
const MAX_PLC_FRAMES: u32 = 3;
/// Largest sequence gap that is concealed frame by frame.
const MAX_GAP_CONCEAL: i32 = 3;
/// Packets this far behind the expected sequence are treated as a sender restart.
const RESYNC_BACKWARDS: i32 = 50;
/// Crossfade / fade length (5 ms).
const FADE: usize = 240;
/// Blocks (20 ms) without underrun before the adaptive target decreases.
const TARGET_DECAY_BLOCKS: u32 = 750;
/// Queue capacity in packets (1.28 s).
pub(crate) const QUEUE_PACKETS: usize = 64;

/// Jitter-buffer settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct JitterConfig {
    /// Initial / minimum buffering target in ms (default 60).
    pub target_ms: u32,
    /// Upper bound for the adaptive target in ms (default 140).
    pub max_target_ms: u32,
    /// Hard latency cap in ms; above it the oldest audio is dropped (default 220).
    pub max_latency_ms: u32,
}

impl Default for JitterConfig {
    fn default() -> Self {
        Self {
            target_ms: 60,
            max_target_ms: 140,
            max_latency_ms: 220,
        }
    }
}

impl JitterConfig {
    fn sanitized(self) -> Self {
        let target_ms = self.target_ms.clamp(20, 1000);
        let max_target_ms = self.max_target_ms.clamp(target_ms, 1000);
        let max_latency_ms = self.max_latency_ms.max(max_target_ms + 40);
        Self {
            target_ms,
            max_target_ms,
            max_latency_ms,
        }
    }
}

/// One queued packet, fixed size so the queue never allocates.
pub(crate) struct Slot {
    seq: u32,
    flags: u8,
    len: u16,
    data: [u8; MAX_PAYLOAD],
}

impl Slot {
    /// Parses a wire packet into a slot.
    pub(crate) fn from_packet(bytes: &[u8]) -> Option<Self> {
        let p = packet::decode(bytes)?;
        let mut data = [0u8; MAX_PAYLOAD];
        data[..p.payload.len()].copy_from_slice(p.payload);
        Some(Self {
            seq: p.seq,
            flags: p.flags,
            len: p.payload.len() as u16,
            data,
        })
    }
}

/// Counters shared between the callback and the API.
#[derive(Default)]
pub(crate) struct StatsCell {
    pub buffered_ms: AtomicU32,
    pub target_ms: AtomicU32,
    pub underruns: AtomicU64,
    pub concealed_frames: AtomicU64,
    pub dropped_frames: AtomicU64,
    pub stale_packets: AtomicU64,
    pub rejected_packets: AtomicU64,
    pub played_frames: AtomicU64,
    pub stream_errors: AtomicU64,
    pub max_callback_us: AtomicU32,
    pub max_callback_frames: AtomicU32,
    pub slow_callbacks: AtomicU64,
    pub lost_frames: AtomicU64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Buffering,
    Playing,
}

/// Small linear FIFO of device-rate samples.
struct Fifo {
    buf: Vec<f32>,
    start: usize,
    end: usize,
}

impl Fifo {
    fn new(cap: usize) -> Self {
        Self {
            buf: vec![0.0; cap],
            start: 0,
            end: 0,
        }
    }
    fn len(&self) -> usize {
        self.end - self.start
    }
    fn push(&mut self, x: &[f32]) {
        if self.end + x.len() > self.buf.len() {
            self.buf.copy_within(self.start..self.end, 0);
            self.end -= self.start;
            self.start = 0;
        }
        let n = x.len().min(self.buf.len() - self.end);
        self.buf[self.end..self.end + n].copy_from_slice(&x[..n]);
        self.end += n;
    }
    fn pop_into(&mut self, out: &mut [f32]) -> usize {
        let n = out.len().min(self.len());
        out[..n].copy_from_slice(&self.buf[self.start..self.start + n]);
        self.start += n;
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        }
        n
    }
}

/// The playout engine (see module docs).
pub(crate) struct Engine {
    cons: HeapCons<Slot>,
    dec: FrameDecoder,
    rs: StreamResampler,
    fifo: Fifo,
    block: [f32; FRAME],
    tail: [f32; FADE],
    state: State,
    expected: Option<u32>,
    plc_run: u32,
    fade_in: bool,
    crossfade: bool,
    paused: bool,
    cfg: JitterConfig,
    target_ms: u32,
    ema_ms: f32,
    blocks_since_underrun: u32,
    device_rate: u32,
    stats: Arc<StatsCell>,
    echo_tap: Option<HeapProd<f32>>,
}

impl Engine {
    pub(crate) fn new(
        device_rate: u32,
        cfg: JitterConfig,
        cons: HeapCons<Slot>,
        stats: Arc<StatsCell>,
        echo_tap: Option<HeapProd<f32>>,
    ) -> Result<Self> {
        let cfg = cfg.sanitized();
        stats.target_ms.store(cfg.target_ms, Relaxed);
        let mut engine = Self {
            cons,
            dec: FrameDecoder::new()?,
            rs: StreamResampler::new(RATE, device_rate, FRAME, true)?,
            fifo: Fifo::new(16_384),
            block: [0.0; FRAME],
            tail: [0.0; FADE],
            state: State::Buffering,
            expected: None,
            plc_run: 0,
            fade_in: true,
            crossfade: false,
            paused: false,
            cfg,
            target_ms: cfg.target_ms,
            ema_ms: 0.0,
            blocks_since_underrun: 0,
            device_rate,
            stats,
            echo_tap,
        };
        engine.warm_up();
        Ok(engine)
    }

    /// Runs the decode/concealment and resampling code once outside the audio callback so
    /// its first real invocation does not pay for page faults or lazy initialisation.
    fn warm_up(&mut self) {
        let mut scratch = [0.0f32; FRAME];
        self.dec.conceal(&mut scratch);
        let fifo = &mut self.fifo;
        self.rs.process(&[0.0f32; FRAME], |o| fifo.push(o));
        self.fifo.start = 0;
        self.fifo.end = 0;
    }

    /// Fills `out` (mono, device rate). Real-time safe.
    pub(crate) fn render(&mut self, out: &mut [f32]) {
        let mut filled = 0;
        while filled < out.len() {
            if self.fifo.len() == 0 {
                self.produce_block();
                if self.fifo.len() == 0 {
                    // Resampler still priming; should not happen past the first call.
                    out[filled..].fill(0.0);
                    break;
                }
            }
            filled += self.fifo.pop_into(&mut out[filled..]);
        }
        if let Some(tap) = self.echo_tap.as_mut() {
            tap.push_slice(out);
        }
    }

    /// Current buffer depth in ms (queued packets + decoded but unplayed audio).
    fn level_ms(&self) -> f32 {
        self.cons.occupied_len() as f32 * 20.0
            + self.fifo.len() as f32 * 1000.0 / self.device_rate as f32
            + self.rs.pending() as f32 / 48.0
    }

    fn produce_block(&mut self) {
        if self.state == State::Buffering {
            let queued_ms = self.cons.occupied_len() as u32 * 20;
            if queued_ms >= self.target_ms {
                // Nothing is audible yet, so start with the freshest `target` ms instead
                // of a backlog (device started late, or a burst after a stall).
                let keep = (self.target_ms as usize).div_ceil(20);
                let mut dropped = 0u64;
                while self.cons.occupied_len() > keep {
                    self.cons.try_pop();
                    dropped += 1;
                }
                if dropped > 0 {
                    self.stats.dropped_frames.fetch_add(dropped, Relaxed);
                    self.expected = None;
                }
                self.state = State::Playing;
                self.fade_in = true;
                self.plc_run = 0;
                self.ema_ms = self.level_ms();
            } else {
                self.block.fill(0.0);
                self.emit_block();
                return;
            }
        }

        self.enforce_latency_cap();
        self.next_frame();
        self.adapt();
        self.emit_block();
    }

    fn enforce_latency_cap(&mut self) {
        let level = self.level_ms();
        if level <= self.cfg.max_latency_ms as f32 {
            return;
        }
        let excess = ((level - self.target_ms as f32) / 20.0) as usize;
        let mut dropped = 0u64;
        while (dropped as usize) < excess && self.cons.occupied_len() > 1 {
            self.cons.try_pop();
            dropped += 1;
        }
        if dropped > 0 {
            self.stats.dropped_frames.fetch_add(dropped, Relaxed);
            self.expected = None;
            self.crossfade = true;
        }
    }

    /// Produces the next 20 ms at 48 kHz into `self.block`.
    fn next_frame(&mut self) {
        loop {
            let Some(slot) = self.cons.try_peek() else {
                self.underrun();
                return;
            };
            let (seq, flags) = (slot.seq, slot.flags);
            let exp = match self.expected {
                Some(e) if flags & packet::FLAG_START == 0 => e,
                _ => {
                    if self.expected.is_some() {
                        self.crossfade = true;
                    }
                    self.expected = Some(seq);
                    seq
                }
            };
            let d = seq.wrapping_sub(exp) as i32;
            if d == 0 {
                self.decode_head();
                return;
            } else if d < 0 {
                if d < -RESYNC_BACKWARDS {
                    self.expected = Some(seq);
                    self.crossfade = true;
                } else {
                    self.cons.try_pop();
                    self.stats.stale_packets.fetch_add(1, Relaxed);
                }
            } else if d <= MAX_GAP_CONCEAL {
                // Missing frame(s): conceal one, keep the packet queued.
                self.dec.conceal(&mut self.block);
                self.stats.lost_frames.fetch_add(1, Relaxed);
                self.stats.concealed_frames.fetch_add(1, Relaxed);
                self.expected = Some(exp.wrapping_add(1));
                return;
            } else {
                // Large gap: skip it.
                self.stats.lost_frames.fetch_add(d as u64, Relaxed);
                self.expected = Some(seq);
                self.crossfade = true;
            }
        }
    }

    fn decode_head(&mut self) {
        if self.crossfade {
            self.dec.conceal(&mut self.tail);
        }
        if let Some(slot) = self.cons.try_pop() {
            let len = usize::from(slot.len);
            let n = self.dec.decode(&slot.data[..len], &mut self.block);
            if n < FRAME {
                self.block[n..].fill(0.0);
            }
            self.expected = Some(slot.seq.wrapping_add(1));
            self.paused = slot.flags & packet::FLAG_PAUSE != 0;
        }
        self.stats.played_frames.fetch_add(1, Relaxed);
        if self.crossfade && !self.fade_in {
            for i in 0..FADE {
                let w = (i as f32 + 0.5) / FADE as f32;
                self.block[i] = self.block[i] * w + self.tail[i] * (1.0 - w);
            }
        }
        if self.fade_in {
            for (i, s) in self.block[..FADE].iter_mut().enumerate() {
                *s *= (i as f32 + 0.5) / FADE as f32;
            }
        }
        self.crossfade = false;
        self.fade_in = false;
        self.plc_run = 0;
    }

    fn underrun(&mut self) {
        if self.paused {
            // The sender announced a pause (silence / mute): not a network problem.
            self.block.fill(0.0);
            self.state = State::Buffering;
            self.plc_run = 0;
            return;
        }
        if self.plc_run == 0 {
            self.stats.underruns.fetch_add(1, Relaxed);
            self.target_ms = (self.target_ms + 20).min(self.cfg.max_target_ms);
            self.stats.target_ms.store(self.target_ms, Relaxed);
            self.blocks_since_underrun = 0;
        }
        self.dec.conceal(&mut self.block);
        self.stats.concealed_frames.fetch_add(1, Relaxed);
        self.plc_run += 1;
        if self.plc_run >= MAX_PLC_FRAMES {
            let n = self.block.len() as f32;
            for (i, s) in self.block.iter_mut().enumerate() {
                *s *= 1.0 - (i as f32 + 0.5) / n;
            }
            self.state = State::Buffering;
            self.plc_run = 0;
        }
    }

    /// Adaptive target decay and drift compensation.
    fn adapt(&mut self) {
        self.blocks_since_underrun = self.blocks_since_underrun.saturating_add(1);
        if self.blocks_since_underrun >= TARGET_DECAY_BLOCKS && self.target_ms > self.cfg.target_ms
        {
            self.target_ms = (self.target_ms - 10).max(self.cfg.target_ms);
            self.stats.target_ms.store(self.target_ms, Relaxed);
            self.blocks_since_underrun = 0;
        }
        let level = self.level_ms();
        // ~1 s smoothing so packet-arrival jitter does not modulate the pitch.
        self.ema_ms += 0.02 * (level - self.ema_ms);
        self.stats
            .buffered_ms
            .store(self.ema_ms.round() as u32, Relaxed);
        let err = self.ema_ms - self.target_ms as f32;
        // 20 ms deadband, 0.02 % per ms beyond it, at most 1 % (17 cents): inaudible on
        // speech; real clock drift is < 0.1 %. Larger excess is handled by the hard cap.
        let e = err.signum() * (err.abs() - 20.0).max(0.0);
        let speed = (f64::from(e) * 0.0002).clamp(-0.01, 0.01);
        // Playing faster == fewer output samples per input sample.
        self.rs.set_relative_ratio(1.0 - speed);
    }

    fn emit_block(&mut self) {
        let fifo = &mut self.fifo;
        self.rs.process(&self.block, |o| fifo.push(o));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{Content, EncoderConfig, FrameEncoder};
    use crate::dsp::analysis::*;
    use ringbuf::traits::Split;
    use ringbuf::HeapRb;

    const DEV: u32 = 48_000;
    const CB: usize = 480; // 10 ms callback

    struct Rig {
        prod: HeapProd<Slot>,
        eng: Engine,
        enc: FrameEncoder,
        stats: Arc<StatsCell>,
        phase: usize,
        out: Vec<f32>,
    }

    impl Rig {
        fn new(dev_rate: u32) -> Self {
            let (prod, cons) = HeapRb::<Slot>::new(QUEUE_PACKETS).split();
            let stats = Arc::new(StatsCell::default());
            let eng =
                Engine::new(dev_rate, JitterConfig::default(), cons, stats.clone(), None).unwrap();
            let enc = FrameEncoder::new(EncoderConfig {
                bitrate: 32_000,
                complexity: 10,
                content: Content::General,
            })
            .unwrap();
            Self {
                prod,
                eng,
                enc,
                stats,
                phase: 0,
                out: Vec::new(),
            }
        }
        /// Encodes the next tone frame; returns the packet.
        fn next_packet(&mut self) -> Vec<u8> {
            let f: Vec<f32> = (self.phase..self.phase + FRAME)
                .map(|i| 0.5 * (2.0 * std::f32::consts::PI * 1000.0 * i as f32 / 48_000.0).sin())
                .collect();
            self.phase += FRAME;
            self.enc.encode(&f).unwrap()
        }
        fn send(&mut self) {
            let p = self.next_packet();
            self.deliver(&p);
        }
        fn deliver(&mut self, p: &[u8]) {
            let _ = self.prod.try_push(Slot::from_packet(p).unwrap());
        }
        fn play(&mut self, ms: usize) {
            let mut buf = vec![0.0f32; CB];
            for _ in 0..ms / 10 {
                self.eng.render(&mut buf);
                self.out.extend_from_slice(&buf);
            }
        }
    }

    fn ld(s: &AtomicU64) -> u64 {
        s.load(Relaxed)
    }

    /// Real-time steady stream: one packet per 20 ms, played in 10 ms callbacks.
    #[test]
    fn steady_stream_no_underruns_and_clean() {
        let mut r = Rig::new(DEV);
        for _ in 0..500 {
            r.send();
            r.play(20);
        }
        assert_eq!(ld(&r.stats.underruns), 0);
        assert_eq!(ld(&r.stats.dropped_frames), 0);
        let tail = &r.out[r.out.len() - 48_000..];
        assert!((estimate_frequency(tail, 48_000.0).unwrap() - 1000.0).abs() < 1.0);
        // A 0.5 amplitude 1 kHz sine moves at most ~0.065 per sample.
        let step = max_step(&r.out);
        assert!(step < 0.1, "click: {step}");
        let lvl = r.stats.buffered_ms.load(Relaxed);
        eprintln!("steady: buffered {lvl} ms");
        assert!((40..=90).contains(&lvl), "{lvl}");
    }

    #[test]
    fn sequence_gap_is_concealed_smoothly() {
        let mut r = Rig::new(DEV);
        for k in 0..200 {
            let p = r.next_packet();
            if k != 100 && k != 150 && k != 151 {
                r.deliver(&p);
            }
            r.play(20);
        }
        assert_eq!(ld(&r.stats.concealed_frames), 3);
        assert_eq!(ld(&r.stats.lost_frames), 3);
        assert_eq!(ld(&r.stats.underruns), 0);
        let step = max_step(&r.out);
        assert!(step < 0.15, "click: {step}");
        // No dropout: every 10 ms block after start has signal.
        let start = 48_000 / 5;
        for b in r.out[start..].chunks(480) {
            assert!(rms(b) > 0.2, "dropout {}", rms(b));
        }
    }

    #[test]
    fn overflow_is_capped() {
        let mut r = Rig::new(DEV);
        for _ in 0..50 {
            r.send();
            r.play(20);
        }
        // A 600 ms burst arrives at once (TCP stall).
        for _ in 0..30 {
            r.send();
        }
        for _ in 0..100 {
            r.send();
            r.play(20);
        }
        let dropped = ld(&r.stats.dropped_frames);
        let lvl = r.stats.buffered_ms.load(Relaxed);
        eprintln!("overflow: dropped {dropped} frames, buffered now {lvl} ms");
        assert!(dropped >= 15, "{dropped}");
        assert!(lvl < 120, "{lvl}");
        let step = max_step(&r.out);
        assert!(step < 0.15, "click: {step}");
    }

    #[test]
    fn underrun_conceals_then_fades_and_recovers() {
        let mut r = Rig::new(DEV);
        for _ in 0..100 {
            r.send();
            r.play(20);
        }
        // Network stalls for 300 ms.
        r.play(300);
        assert_eq!(ld(&r.stats.underruns), 1);
        assert!(ld(&r.stats.concealed_frames) >= 3);
        // Target grew after the underrun.
        assert_eq!(r.stats.target_ms.load(Relaxed), 80);
        for _ in 0..200 {
            r.send();
            r.play(20);
        }
        assert_eq!(ld(&r.stats.underruns), 1);
        let step = max_step(&r.out);
        assert!(step < 0.1, "click: {step}");
        let tail = &r.out[r.out.len() - 9600..];
        assert!(rms(tail) > 0.3);
    }

    #[test]
    fn drift_is_absorbed_without_drops() {
        // Sender clock 0.5 % fast (crystal drift is ~0.01 %; this is a stress case), 60 s.
        let mut r = Rig::new(44_100);
        let mut credit = 0.0f64;
        for _ in 0..3000 {
            credit += 1.005;
            while credit >= 1.0 {
                r.send();
                credit -= 1.0;
            }
            let mut buf = vec![0.0f32; 882];
            r.eng.render(&mut buf);
        }
        let lvl = r.stats.buffered_ms.load(Relaxed);
        eprintln!("drift +0.5%: buffered {lvl} ms after 60 s");
        assert_eq!(ld(&r.stats.dropped_frames), 0);
        assert!(lvl < 120, "{lvl}");
    }

    /// Transport lane dropped the oldest 160 ms (8 packets) under congestion; newer packets
    /// keep arriving on time. The gap is skipped with a crossfade, without underrun.
    #[test]
    fn transport_drop_of_eight_frames_is_skipped_smoothly() {
        let mut r = Rig::new(DEV);
        for k in 0..200 {
            if k == 100 {
                for _ in 0..8 {
                    let _ = r.next_packet();
                }
            }
            r.send();
            r.play(20);
        }
        assert_eq!(ld(&r.stats.lost_frames), 8);
        assert_eq!(ld(&r.stats.underruns), 0);
        let step = max_step(&r.out);
        assert!(step < 0.15, "click: {step}");
        let start = 48_000 / 5;
        for b in r.out[start..].chunks(480) {
            assert!(rms(b) > 0.2, "dropout {}", rms(b));
        }
    }

    #[test]
    fn announced_pause_is_not_an_underrun() {
        let mut r = Rig::new(DEV);
        for k in 0..100 {
            let p = if k == 99 {
                let silent = [0.0f32; FRAME];
                r.enc
                    .encode_with_flags(&silent, packet::FLAG_PAUSE)
                    .unwrap()
            } else {
                r.next_packet()
            };
            r.deliver(&p);
            r.play(20);
        }
        // Sender is silent for 2 s, then resumes.
        r.play(2000);
        for _ in 0..50 {
            r.send();
            r.play(20);
        }
        assert_eq!(ld(&r.stats.underruns), 0);
        assert_eq!(r.stats.target_ms.load(Relaxed), 60);
        assert!(max_step(&r.out) < 0.1);
        assert!(rms(&r.out[r.out.len() - 9600..]) > 0.3);
    }

    #[test]
    fn render_cost() {
        let mut r = Rig::new(DEV);
        let mut buf = vec![0.0f32; 1056];
        let mut times = Vec::new();
        for k in 0..1000u32 {
            if k.is_multiple_of(2) {
                r.send();
                r.send();
                r.send();
            }
            let t = std::time::Instant::now();
            r.eng.render(&mut buf);
            times.push(t.elapsed().as_micros());
            if !k.is_multiple_of(2) {
                // keep queue bounded
                while r.eng.cons.occupied_len() > 4 {
                    r.eng.cons.try_pop();
                }
            }
        }
        let first = times[0];
        times.sort_unstable();
        eprintln!(
            "render(1056 frames): first {first} us, median {} us, p99 {} us, max {} us",
            times[500], times[990], times[999]
        );
    }

    #[test]
    fn backlog_before_start_is_trimmed_to_target() {
        let mut r = Rig::new(DEV);
        // Device starts late: 400 ms of packets are already queued.
        for _ in 0..20 {
            r.send();
        }
        for _ in 0..100 {
            r.send();
            r.play(20);
        }
        // 21 queued at the first callback, 3 (60 ms) kept.
        assert_eq!(ld(&r.stats.dropped_frames), 18);
        assert_eq!(ld(&r.stats.underruns), 0);
        let lvl = r.stats.buffered_ms.load(Relaxed);
        assert!((40..=90).contains(&lvl), "{lvl}");
    }

    #[test]
    fn sender_restart_resyncs() {
        let mut r = Rig::new(DEV);
        for _ in 0..50 {
            r.send();
            r.play(20);
        }
        let played = ld(&r.stats.played_frames);
        // New encoder: seq restarts at 0 with the START flag.
        r.enc = FrameEncoder::new(EncoderConfig {
            bitrate: 32_000,
            complexity: 10,
            content: Content::General,
        })
        .unwrap();
        for _ in 0..50 {
            r.send();
            r.play(20);
        }
        assert_eq!(ld(&r.stats.stale_packets), 0);
        assert!(ld(&r.stats.played_frames) >= played + 45);
    }
}
