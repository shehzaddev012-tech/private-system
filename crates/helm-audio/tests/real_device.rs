//! Tests against the real audio hardware of this machine. They play short, quiet 1 kHz
//! beeps on the default output device, so they are ignored by default:
//!
//! ```text
//! cargo test -p helm-audio --test real_device -- --ignored --nocapture --test-threads=1
//! ```

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use helm_audio::codec::{Content, EncoderConfig, FrameDecoder, FrameEncoder};
use helm_audio::dsp::analysis::{peak_frequency, rms, tone_amplitude};
use helm_audio::dsp::FRAME;
use helm_audio::*;

const TONE: f32 = 1000.0;

struct Decoded {
    at: Instant,
    seq: u32,
    pcm: Vec<f32>,
}

fn decode_all(rx: &mpsc::Receiver<(Instant, Vec<u8>)>) -> Vec<Decoded> {
    let mut dec = FrameDecoder::new().unwrap();
    let mut out = Vec::new();
    while let Ok((at, pkt)) = rx.try_recv() {
        let p = packet::decode(&pkt).expect("valid packet");
        let mut pcm = vec![0.0f32; FRAME];
        let n = dec.decode(p.payload, &mut pcm);
        assert_eq!(n, FRAME);
        out.push(Decoded {
            at,
            seq: p.seq,
            pcm,
        });
    }
    out
}

fn has_tone(f: &Decoded) -> bool {
    tone_amplitude(&f.pcm, 48_000.0, TONE) > 0.05
}

/// Analyses the run of consecutive tone frames with the most 1 kHz energy (robust when
/// other audio is playing) and the frames without the tone. Returns (peak frequency,
/// tone amplitude, residual rms in the run, rms outside tone frames, run length).
fn analyse(frames: &[Decoded]) -> (f32, f32, f32, f32, usize) {
    let mut best = (0usize, 0usize, 0.0f32);
    let mut start = 0usize;
    let mut energy = 0.0f32;
    for i in 0..=frames.len() {
        if i == frames.len() || !has_tone(&frames[i]) {
            if energy > best.2 {
                best = (start, i, energy);
            }
            start = i + 1;
            energy = 0.0;
        } else {
            energy += tone_amplitude(&frames[i].pcm, 48_000.0, TONE);
        }
    }
    // Skip the first and last frame of the burst (partial onset / offset).
    let (a, b) = (best.0 + 1, best.1.saturating_sub(1).max(best.0 + 1));
    let run: Vec<f32> = frames[a..b]
        .iter()
        .flat_map(|f| f.pcm.iter().copied())
        .collect();
    let freq = peak_frequency(&run, 48_000.0, 500.0, 2000.0, 0.25);
    let amp = tone_amplitude(&run, 48_000.0, TONE);
    let resid = (rms(&run).powi(2) - amp * amp / 2.0).max(0.0).sqrt();
    let bg: Vec<f32> = frames
        .iter()
        .filter(|f| !has_tone(f))
        .flat_map(|f| f.pcm.iter().copied())
        .collect();
    (freq, amp, resid, rms(&bg), b.saturating_sub(a))
}

fn median(mut v: Vec<f64>) -> Option<f64> {
    if v.is_empty() {
        return None;
    }
    v.sort_by(|a, b| a.total_cmp(b));
    Some(v[v.len() / 2])
}

/// For every tone onset, time until the first decoded frame that contains the tone.
fn onset_latencies(onsets: &[Instant], frames: &[Decoded]) -> Vec<f64> {
    onsets
        .iter()
        .filter_map(|on| {
            frames
                .iter()
                .find(|f| f.at >= *on && has_tone(f))
                .map(|f| (f.at - *on).as_secs_f64() * 1000.0)
        })
        .collect()
}

fn report_devices() {
    eprintln!("default output: {:?}", default_output_device());
    eprintln!("default input:  {:?}", default_input_device());
    eprintln!("outputs: {:?}", output_devices());
    eprintln!("inputs:  {:?}", input_devices());
    eprintln!("virtual cable: {:?}", find_virtual_cable());
}

/// Host side: a tone played by another app on the default output is captured through
/// WASAPI loopback, encoded, and decodes back to the tone.
#[test]
#[ignore]
fn loopback_captures_played_tone() {
    report_devices();
    let host = cpal::default_host();
    let Some(dev) = host.default_output_device() else {
        panic!("no default output device on this machine");
    };
    let cfg: cpal::StreamConfig = dev.default_output_config().unwrap().config();
    eprintln!("output format: {cfg:?}");

    let (tx, rx) = mpsc::channel();
    let cap = SystemAudioCapture::start(SystemAudioConfig::default(), move |p| {
        let _ = tx.send((Instant::now(), p));
    })
    .unwrap();

    // Tone bursts: 400 ms on, 400 ms off, amplitude 0.1. Onset times recorded from the
    // output callback (when samples are handed to WASAPI).
    let onsets = Arc::new(Mutex::new(Vec::<Instant>::new()));
    let ons = onsets.clone();
    let rate = cfg.sample_rate as usize;
    let ch = cfg.channels as usize;
    let mut n = 0usize;
    let stream = dev
        .build_output_stream(
            cfg,
            move |data: &mut [f32], _: &cpal::OutputCallbackInfo| {
                let period = rate * 8 / 10;
                for frame in data.chunks_exact_mut(ch) {
                    let pos = n % period;
                    if pos == 0 {
                        if let Ok(mut o) = ons.try_lock() {
                            o.push(Instant::now());
                        }
                    }
                    let v = if pos < period / 2 {
                        0.1 * (2.0 * std::f32::consts::PI * TONE * n as f32 / rate as f32).sin()
                    } else {
                        0.0
                    };
                    frame.fill(v);
                    n += 1;
                }
            },
            |e| eprintln!("output error: {e}"),
            None,
        )
        .expect("output stream (f32)");
    stream.play().unwrap();
    thread::sleep(Duration::from_millis(4000));
    drop(stream);
    thread::sleep(Duration::from_millis(200));
    let stats = cap.stats();
    drop(cap);

    let frames = decode_all(&rx);
    eprintln!("capture stats: {stats:?}");
    eprintln!("decoded frames: {}", frames.len());
    assert!(!frames.is_empty(), "no packets: loopback delivered nothing");
    for w in frames.windows(2) {
        assert_eq!(w[1].seq, w[0].seq.wrapping_add(1), "sequence gap");
    }
    let toned = frames.iter().filter(|f| has_tone(f)).count();
    assert!(toned > 50, "only {toned} frames with the tone");
    let (freq, amp, resid, bg, run) = analyse(&frames);
    eprintln!(
        "{toned} tone frames; longest burst {run} frames: peak {freq:.2} Hz, 1 kHz amplitude {amp:.4} \
         (played 0.1000), residual rms in burst {resid:.5}, rms between bursts {bg:.5}"
    );
    assert!((freq - TONE).abs() < 1.0, "frequency {freq}");
    assert!(amp > 0.02, "amplitude {amp}");
    let lat = onset_latencies(&onsets.lock().unwrap(), &frames);
    eprintln!(
        "output-callback -> packet ready latency: median {:.1} ms over {} onsets ({:?})",
        median(lat.clone()).unwrap_or(f64::NAN),
        lat.len(),
        lat.iter().map(|v| v.round()).collect::<Vec<_>>()
    );
}

/// Viewer side + host side together: packets played by `Player` on the default output
/// are captured again by loopback and decode to the tone. Measures push -> recapture.
#[test]
#[ignore]
fn player_output_roundtrip_via_loopback() {
    let (tx, rx) = mpsc::channel();
    let cap = SystemAudioCapture::start(SystemAudioConfig::default(), move |p| {
        let _ = tx.send((Instant::now(), p));
    })
    .unwrap();
    let player = Arc::new(Player::start(PlayerConfig::default(), None).unwrap());
    eprintln!(
        "player on {:?} {} Hz x{}",
        player.stats().device,
        player.stats().device_rate,
        player.stats().device_channels
    );

    // Real-time sender thread: 500 ms tone / 500 ms silence, one packet per 20 ms.
    let stop = Arc::new(AtomicBool::new(false));
    let onsets = Arc::new(Mutex::new(Vec::<Instant>::new()));
    let sent = Arc::new(AtomicUsize::new(0));
    let max_gap_us = Arc::new(AtomicUsize::new(0));
    let g2 = max_gap_us.clone();
    let (p2, s2, o2, n2) = (player.clone(), stop.clone(), onsets.clone(), sent.clone());
    let sender = thread::spawn(move || {
        let mut last_push: Option<Instant> = None;
        let mut enc = FrameEncoder::new(EncoderConfig {
            bitrate: 32_000,
            complexity: 10,
            content: Content::General,
        })
        .unwrap();
        let start = Instant::now();
        let mut k = 0usize;
        while !s2.load(Ordering::Relaxed) {
            let on = (k / 25).is_multiple_of(2);
            let frame: Vec<f32> = (0..FRAME)
                .map(|i| {
                    if on {
                        let t = (k * FRAME + i) as f32 / 48_000.0;
                        0.1 * (2.0 * std::f32::consts::PI * TONE * t).sin()
                    } else {
                        0.0
                    }
                })
                .collect();
            let pkt = enc.encode(&frame).unwrap();
            if on && k.is_multiple_of(25) {
                o2.lock().unwrap().push(Instant::now());
            }
            let now = Instant::now();
            if let Some(l) = last_push {
                g2.fetch_max((now - l).as_micros() as usize, Ordering::Relaxed);
            }
            last_push = Some(now);
            p2.push(&pkt);
            n2.fetch_add(1, Ordering::Relaxed);
            k += 1;
            let due = start + Duration::from_millis(20 * k as u64);
            if let Some(d) = due.checked_duration_since(Instant::now()) {
                thread::sleep(d);
            }
        }
    });
    thread::sleep(Duration::from_millis(1000));
    let early = player.stats();
    thread::sleep(Duration::from_millis(5000));
    stop.store(true, Ordering::Relaxed);
    sender.join().unwrap();
    let pstats = player.stats();
    eprintln!(
        "after 1 s: underruns {}, dropped {}, buffered {} ms; sender max push gap {:.1} ms",
        early.underruns,
        early.dropped_frames,
        early.buffered_ms,
        max_gap_us.load(Ordering::Relaxed) as f64 / 1000.0
    );
    thread::sleep(Duration::from_millis(300));
    drop(player);
    let cstats = cap.stats();
    drop(cap);

    eprintln!("player stats: {pstats:?}");
    eprintln!("capture stats: {cstats:?}");
    let frames = decode_all(&rx);
    let toned = frames.iter().filter(|f| has_tone(f)).count();
    eprintln!(
        "sent {} packets, recaptured {} frames, {} with tone",
        sent.load(Ordering::Relaxed),
        frames.len(),
        toned
    );
    assert!(toned > 50);
    let (freq, amp, resid, bg, run) = analyse(&frames);
    eprintln!(
        "recaptured: longest burst {run} frames, peak {freq:.2} Hz, amplitude {amp:.4} (sent 0.1000), \
         residual rms {resid:.5}, rms between bursts {bg:.5}"
    );
    // The player may run up to 1 % fast/slow to hold its buffer target.
    assert!((freq - TONE).abs() < 12.0, "frequency {freq}");
    // In steady state the player must not run dry, unless the sender itself stalled
    // longer than the buffer (this test's sender is a normal-priority thread, which
    // starves on a heavily loaded machine; then underruns are the correct reaction).
    let gap_ms = max_gap_us.load(Ordering::Relaxed) as f64 / 1000.0;
    if gap_ms < 40.0 {
        assert_eq!(pstats.underruns, 0, "underruns");
    } else {
        eprintln!(
            "NOTE: sender stalled {gap_ms:.0} ms (machine overloaded); {} underrun(s) accepted",
            pstats.underruns
        );
    }
    // Hard invariant regardless of load: latency stays under the cap.
    assert!(pstats.buffered_ms <= 220, "buffered {}", pstats.buffered_ms);
    let lat = onset_latencies(&onsets.lock().unwrap(), &frames);
    eprintln!(
        "push -> Player -> speakers -> loopback -> packet latency: median {:.1} ms ({:?})",
        median(lat.clone()).unwrap_or(f64::NAN),
        lat.iter().map(|v| v.round()).collect::<Vec<_>>()
    );
}

/// Measures what the machine is already playing (no test audio), via loopback.
#[test]
#[ignore]
fn background_level() {
    let (tx, rx) = mpsc::channel();
    let cap = SystemAudioCapture::start(
        SystemAudioConfig {
            skip_silence: false,
            ..Default::default()
        },
        move |p| {
            let _ = tx.send((Instant::now(), p));
        },
    )
    .unwrap();
    thread::sleep(Duration::from_millis(3000));
    drop(cap);
    let frames = decode_all(&rx);
    let pcm: Vec<f32> = frames.iter().flat_map(|f| f.pcm.iter().copied()).collect();
    eprintln!(
        "background: {} frames in 3 s, rms {:.5}, 1 kHz amplitude {:.5}",
        frames.len(),
        rms(&pcm),
        tone_amplitude(&pcm, 48_000.0, TONE)
    );
}

/// Measures the player's callback cost offline-ish: plays 3 s of real packets and
/// reports the slowest callback.
#[test]
#[ignore]
fn player_callback_cost() {
    let player = Player::start(PlayerConfig::default(), None).unwrap();
    let mut enc = FrameEncoder::new(EncoderConfig {
        bitrate: 32_000,
        complexity: 10,
        content: Content::General,
    })
    .unwrap();
    let start = Instant::now();
    for k in 0..150usize {
        let frame = vec![0.0f32; FRAME];
        player.push(&enc.encode(&frame).unwrap());
        let due = start + Duration::from_millis(20 * (k as u64 + 1));
        if let Some(d) = due.checked_duration_since(Instant::now()) {
            thread::sleep(d);
        }
    }
    eprintln!("silent playout stats: {:?}", player.stats());
}

/// Microphone capture, if this machine has one.
#[test]
#[ignore]
fn mic_capture_if_present() {
    let Some(name) = default_input_device() else {
        eprintln!("SKIPPED: no microphone on this machine");
        return;
    };
    eprintln!("microphone: {name}");
    let (render, capture) = echo_link();
    let count = Arc::new(AtomicUsize::new(0));
    let c2 = count.clone();
    let mic = match MicCapture::start(MicConfig::default(), Some(capture), move |_p| {
        c2.fetch_add(1, Ordering::Relaxed);
    }) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("SKIPPED: microphone could not be opened: {e:#}");
            return;
        }
    };
    // Player with the far-end tap so the AEC path runs too.
    let _player = Player::start(PlayerConfig::default(), Some(render)).unwrap();
    thread::sleep(Duration::from_millis(2000));
    let live = count.load(Ordering::Relaxed);
    mic.set_muted(true);
    thread::sleep(Duration::from_millis(200));
    let at_mute = count.load(Ordering::Relaxed);
    thread::sleep(Duration::from_millis(1000));
    let after_mute = count.load(Ordering::Relaxed);
    eprintln!(
        "mic stats: {:?}; packets in 2 s: {live}; while muted: {}",
        mic.stats(),
        after_mute - at_mute
    );
    assert!(live >= 80, "{live}");
    assert_eq!(after_mute, at_mute);
    assert!(mic.stats().echo_cancellation);
}
