//! Sharing this computer: hub registration, consent, visible indicator, capture and input.
//!
//! The person at this computer always wins: every session needs their approval, a window
//! stays on screen while it runs, they can end it at any moment, and remote input is
//! ignored while they are using their own mouse or keyboard.

use std::{
    collections::HashSet,
    net::TcpStream,
    ptr,
    sync::{
        atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{anyhow, Result};
use harbor_crypto::Identity;
use harbor_link::{
    channel::LinkStats,
    channel::{self, Lane, Receiver, Sender},
    client::{self, Incoming},
    input::Input,
    password,
    session::{HostMessage, ViewerMessage},
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, WPARAM},
    Graphics::Gdi::{
        CreateFontW, CreateRoundRectRgn, CreateSolidBrush, DeleteObject, SetBkMode, SetTextColor,
        SetWindowRgn, HDC,
    },
    System::{LibraryLoader::GetModuleHandleW, SystemInformation::GetTickCount64},
    UI::{
        HiDpi::GetDpiForSystem,
        Input::KeyboardAndMouse::{
            RegisterHotKey, SendInput, UnregisterHotKey, INPUT, INPUT_0, INPUT_KEYBOARD,
            INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE,
            MOD_ALT, MOD_CONTROL, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN,
            MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE,
            MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL,
            MOUSEINPUT, VK_F12,
        },
        WindowsAndMessaging::*,
    },
};

use crate::{
    screen,
    state::{Link, Shared},
    store,
};

/// How long remote input stays paused after the local person touches anything.
const LOCAL_PRIORITY_MS: u64 = 1000;
/// Screen updates the viewer may still be decoding. Generous on purpose: waiting for each
/// update to be acknowledged would cost a full round trip per picture, and the channel's
/// flow control already keeps the network from queueing.
const FRAMES_IN_FLIGHT: u64 = 8;
/// After remote input, look at the screen this often, so a click shows at once.
const BUSY_TICK: Duration = Duration::from_millis(8);
const IDLE_TICK: Duration = Duration::from_millis(33);
/// How long after remote input the fast pace lasts.
const BUSY_FOR_MS: u64 = 1500;
/// When the viewer last moved, clicked or typed (GetTickCount64 ms).
static LAST_REMOTE_INPUT: AtomicU64 = AtomicU64::new(0);
/// Wrong passwords in a row before a new password is generated.
const MAX_FAILURES: u32 = 5;
const BUTTON_ID: usize = 1;
const TIMER_ID: usize = 1;
const HOTKEY_ID: i32 = 1;

static LAST_LOCAL_INPUT: AtomicU64 = AtomicU64::new(0);
/// The session-indicator pill window, while a session runs.
static BAR: AtomicIsize = AtomicIsize::new(0);
/// Whether the most recent mouse button press came from the remote side.
static LAST_PRESS_REMOTE: AtomicBool = AtomicBool::new(false);
static SESSION_OVER: AtomicBool = AtomicBool::new(false);

/// Ends the current session from outside this module (the main window's own
/// "Disconnect now" button), the same as pressing Disconnect on the floating pill.
pub fn request_disconnect() {
    SESSION_OVER.store(true, Ordering::SeqCst);
}
static FAILURES: AtomicU64 = AtomicU64::new(0);

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Start the background thread that keeps this computer reachable.
pub fn start(shared: Arc<Shared>) {
    thread::spawn(move || run(&shared));
}

fn run(shared: &Arc<Shared>) {
    let identity = match store::identity() {
        Ok(identity) => Arc::new(identity),
        Err(error) => {
            shared.update(|v| {
                v.link = Link::Offline(format!("cannot read this computer's key: {error:#}"))
            });
            return;
        }
    };
    let _ = start_camera();
    let mut wait = 2;
    loop {
        let hub = shared.snapshot().hub;
        if hub.is_empty() {
            shared.update(|v| {
                v.link = Link::Offline("no server address set (see Server below)".into())
            });
            thread::sleep(Duration::from_secs(2));
            continue;
        }
        shared.update(|v| v.link = Link::Connecting);
        match client::register(&hub, &identity) {
            Ok(mut link) => {
                wait = 2;
                shared.update(|v| {
                    v.id = Some(link.id);
                    v.link = Link::Online;
                });
                let stop = || shared.snapshot().hub != hub;
                let ended = loop {
                    match link.next_incoming(&stop) {
                        Ok(incoming) => spawn_handler(shared, &hub, &identity, link.id, incoming),
                        Err(error) => break error,
                    }
                };
                shared.update(|v| v.link = Link::Offline(format!("{ended:#}")));
            }
            Err(error) => shared.update(|v| v.link = Link::Offline(format!("{error:#}"))),
        }
        for _ in 0..wait {
            thread::sleep(Duration::from_secs(1));
            if shared.snapshot().hub != hub {
                break;
            }
        }
        wait = (wait * 2).min(30);
    }
}

fn spawn_handler(
    shared: &Arc<Shared>,
    hub: &str,
    identity: &Arc<Identity>,
    id: u32,
    incoming: Incoming,
) {
    let (shared, hub, identity) = (shared.clone(), hub.to_string(), identity.clone());
    thread::spawn(move || {
        let Ok(stream) = client::accept(&hub, &incoming.ticket) else {
            return;
        };
        if !shared.begin_session() {
            channel::refuse_busy(stream);
            return;
        }
        let outcome = handle(&shared, stream, &identity, id, &incoming);
        shared.end_session();
        match outcome {
            Ok(()) => {}
            Err(error) => shared.update(|v| {
                if v.notice.is_empty() {
                    v.notice = format!("Last attempt: {error:#}");
                }
            }),
        }
    });
}

fn handle(
    shared: &Arc<Shared>,
    stream: TcpStream,
    identity: &Identity,
    id: u32,
    incoming: &Incoming,
) -> Result<()> {
    let password = shared.snapshot().password;
    let psk = password::psk(id, &password)?;
    let watcher = stream.try_clone()?;
    let (sender, receiver) = match channel::host_handshake(stream, identity, &psk) {
        Ok(channel) => channel,
        Err(_) => {
            let failures = FAILURES.fetch_add(1, Ordering::SeqCst) + 1;
            if failures >= u64::from(MAX_FAILURES) {
                FAILURES.store(0, Ordering::SeqCst);
                let fresh = store::new_password()?;
                shared.update(|v| {
                    v.password = fresh;
                    v.notice = format!(
                        "{MAX_FAILURES} wrong passwords in a row from {}: your password was changed.",
                        incoming.viewer_ip_text()
                    );
                });
            }
            // Slows down guessing.
            thread::sleep(Duration::from_secs(1));
            return Err(anyhow!("a connection with the wrong password was refused"));
        }
    };
    FAILURES.store(0, Ordering::SeqCst);
    let peer = incoming.viewer_ip_text();
    // Asking first is the default; the owner can switch it off for unattended access.
    let ask = !shared.snapshot().unattended;
    if ask && !ask_consent(&peer) {
        let _ = post(&sender, HostMessage::Answer(false));
        flush(&sender);
        channel::close(&watcher);
        return Err(anyhow!("you declined a connection from {peer}"));
    }
    shared.update(|v| v.notice.clear());
    let outcome = session(sender, receiver, watcher, &peer);
    // A session happened (consent was given), so a one-time password has been used.
    if shared.snapshot().one_time_password {
        if let Ok(fresh) = store::new_password() {
            shared.update(|v| v.password = fresh);
        }
    }
    outcome
}

fn ask_consent(peer: &str) -> bool {
    let text = wide(&format!(
        "Someone connecting from {peer} wants to see your screen and control your mouse and keyboard.\n\n\
         Only allow this if you are expecting it.\n\nAllow?"
    ));
    let title = wide("Vatt: remote access request");
    // SAFETY: both strings are NUL-terminated and outlive the call.
    let answer = unsafe {
        MessageBoxW(
            ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_TOPMOST | MB_SETFOREGROUND,
        )
    };
    answer == IDYES
}

fn post(sender: &Sender, message: HostMessage) -> Result<()> {
    sender.send(message.lane(), message.encode())
}

/// Give queued control messages up to a second to leave before the connection is closed.
fn flush(sender: &Sender) {
    for _ in 0..50 {
        if sender.queued(Lane::Control) == 0 {
            thread::sleep(Duration::from_millis(50));
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn session(sender: Sender, receiver: Receiver, stream: TcpStream, peer: &str) -> Result<()> {
    SESSION_OVER.store(false, Ordering::SeqCst);
    // 1 ms timer resolution for the session, so the short capture tick is real
    // (Windows otherwise rounds sleeps up to about 16 ms).
    // SAFETY: paired with timeEndPeriod below.
    unsafe { windows_sys::Win32::Media::timeBeginPeriod(1) };
    let result = session_inner(sender, receiver, stream, peer);
    // SAFETY: matches the call above.
    unsafe { windows_sys::Win32::Media::timeEndPeriod(1) };
    result
}

fn session_inner(
    sender: Sender,
    mut receiver: Receiver,
    stream: TcpStream,
    peer: &str,
) -> Result<()> {
    // No indicator, no session.
    let (ready_tx, ready_rx) = mpsc::channel();
    let indicator_stream = stream.try_clone()?;
    let label = format!("Connected: {peer}");
    let indicator = thread::spawn(move || indicator(indicator_stream, ready_tx, &label));
    if ready_rx.recv() != Ok(true) {
        channel::close(&stream);
        let _ = indicator.join();
        return Err(anyhow!("could not show the session indicator"));
    }

    post(&sender, HostMessage::Answer(true))?;
    // The viewer never sends screen data; camera pictures are bounded.
    receiver.set_limit(Lane::Bulk, 0);
    receiver.set_limit(Lane::Media, 1024 * 1024);
    let drawn = Arc::new(AtomicU64::new(0));
    let input_drawn = drawn.clone();
    let input_stream = stream.try_clone()?;
    let input_sender = sender.clone();
    let input = thread::spawn(move || {
        let result = input_loop(receiver, &input_drawn, Media::new(input_sender));
        SESSION_OVER.store(true, Ordering::SeqCst);
        channel::close(&input_stream);
        result
    });
    let cursor_sender = sender.clone();
    let cursor = thread::spawn(move || cursor_loop(&cursor_sender));

    let result = capture_loop(&sender, &drawn);
    SESSION_OVER.store(true, Ordering::SeqCst);
    sender.shutdown();
    channel::close(&stream);
    let _ = input.join();
    let _ = cursor.join();
    let _ = indicator.join();
    result
}

/// Screen quality steps, best first: JPEG quality and scale (percent of full size).
///
/// The size always stays 100%: a smaller picture can never be made sharp again, whereas
/// lower-quality tiles are resent sharply as soon as that part of the screen is still.
const LEVELS: [(u8, usize); 7] = [
    (80, 100),
    (68, 100),
    (58, 100),
    (48, 100),
    (40, 100),
    (32, 100),
    (25, 100),
];

/// Quality used to resend parts of the screen that stopped changing.
const SHARP_QUALITY: u8 = 95;
/// How long a part must stay still before it is resent sharply.
const SETTLE: Duration = Duration::from_millis(250);
/// Tiles resent per update, so sharpening never crowds out real changes.
const SHARPEN_PER_FRAME: usize = 48;

/// Chooses the quality step from what the link can carry.
struct Pace {
    level: usize,
    changed: Instant,
    checked: Instant,
    /// Smoothed size of a screen update, bytes.
    frame_bytes: f64,
}

impl Pace {
    fn new() -> Self {
        let now = Instant::now();
        Self {
            level: 0,
            changed: now,
            checked: now,
            frame_bytes: 0.0,
        }
    }

    /// Returns `Some(new level)` when it should change.
    fn decide(&mut self, stats: LinkStats) -> Option<usize> {
        let now = Instant::now();
        if now.duration_since(self.checked) < Duration::from_millis(500) || stats.bandwidth <= 0.0 {
            return None;
        }
        self.checked = now;
        // Seconds of screen data not yet delivered, and seconds one update takes.
        let backlog = (stats.queued_bulk as f64 + stats.in_flight as f64) / stats.bandwidth;
        let per_frame = self.frame_bytes / stats.bandwidth;
        let since = now.duration_since(self.changed);
        let next = if (backlog > 0.4 || per_frame > 0.15)
            && self.level + 1 < LEVELS.len()
            && since > Duration::from_millis(700)
        {
            self.level + 1
        } else if backlog < 0.1
            && per_frame < 0.05
            && self.level > 0
            && since > Duration::from_secs(3)
        {
            self.level - 1
        } else {
            return None;
        };
        self.level = next;
        self.changed = now;
        Some(next)
    }
}

fn capture_loop(sender: &Sender, drawn: &AtomicU64) -> Result<()> {
    let mut previous: Option<screen::Image> = None;
    let mut sent = 0u64;
    let mut pace = Pace::new();
    let mut reported = Instant::now();
    // Quality each tile was last sent at, and when it last changed.
    let mut sharpness: std::collections::HashMap<(usize, usize), (u8, Instant)> =
        std::collections::HashMap::new();
    while !SESSION_OVER.load(Ordering::SeqCst) {
        // SAFETY: no preconditions.
        let busy = unsafe { GetTickCount64() }
            .saturating_sub(LAST_REMOTE_INPUT.load(Ordering::Relaxed))
            < BUSY_FOR_MS;
        thread::sleep(if busy { BUSY_TICK } else { IDLE_TICK });
        let stats = sender.stats();
        if let Some(level) = pace.decide(stats) {
            // A sharper step repaints everything; a different size must too.
            previous = None;
            let _ = level;
        }
        if reported.elapsed() >= Duration::from_secs(1) {
            reported = Instant::now();
            let _ = post(
                sender,
                HostMessage::Stats {
                    kbps: (stats.bandwidth * 8.0 / 1000.0) as u32,
                    rtt_ms: stats.min_rtt.as_millis().min(65_535) as u16,
                    level: pace.level as u8,
                },
            );
        }
        // Take a new picture only once the last one is on its way: the newest screen,
        // never a backlog of old ones.
        if stats.queued_bulk > 0
            || sent.saturating_sub(drawn.load(Ordering::SeqCst)) >= FRAMES_IN_FLIGHT
        {
            continue;
        }
        let Ok(full) = screen::capture(false) else {
            continue;
        };
        let (quality, percent) = LEVELS[pace.level];
        let now = if percent < 100 {
            screen::resize(
                &full,
                full.width * percent / 100,
                full.height * percent / 100,
            )
        } else {
            full
        };
        if previous.is_none() {
            sharpness.clear();
        }
        let changed = screen::changed_tiles(previous.as_ref(), &now);
        let frame = if changed.is_empty() {
            // Nothing moved: while the link is idle, resend blurry parts sharply.
            let idle = stats.queued_bulk == 0
                && (stats.bandwidth <= 0.0 || stats.in_flight as f64 / stats.bandwidth < 0.05);
            let blurry: Vec<(usize, usize)> = sharpness
                .iter()
                .filter(|(_, (q, at))| *q < SHARP_QUALITY && at.elapsed() > SETTLE)
                .map(|(tile, _)| *tile)
                .take(SHARPEN_PER_FRAME)
                .collect();
            if idle && !blurry.is_empty() && quality < SHARP_QUALITY {
                for tile in &blurry {
                    sharpness.insert(*tile, (SHARP_QUALITY, Instant::now()));
                }
                screen::encode_tiles(&now, &blurry, SHARP_QUALITY)?
            } else {
                None
            }
        } else {
            let at = Instant::now();
            for tile in &changed {
                sharpness.insert(*tile, (quality, at));
            }
            let frame = screen::encode_tiles(&now, &changed, quality)?;
            if let Some(frame) = &frame {
                pace.frame_bytes = 0.8 * pace.frame_bytes + 0.2 * frame.len() as f64;
            }
            frame
        };
        if let Some(frame) = frame {
            if post(sender, HostMessage::Frame(frame)).is_err() {
                break;
            }
            sent += 1;
        }
        previous = Some(now);
    }
    Ok(())
}

/// Sends the pointer position and shape on their own, about 60 times a second, so the
/// pointer moves smoothly even when screen updates are slow.
fn cursor_loop(sender: &Sender) {
    let mut last = None;
    let mut shapes = HashSet::new();
    let mut shape = 0usize;
    while !SESSION_OVER.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(16));
        let Some((x, y, visible, handle)) = screen::cursor_state() else {
            continue;
        };
        if visible && handle != 0 && handle != shape {
            shape = handle;
            let id = handle as u32;
            let message = if shapes.contains(&id) {
                Some(HostMessage::CursorCached(id))
            } else {
                screen::cursor_image(handle).map(|image| {
                    shapes.insert(id);
                    HostMessage::CursorShape {
                        id,
                        width: image.width as u16,
                        height: image.height as u16,
                        hot_x: image.hot_x as u16,
                        hot_y: image.hot_y as u16,
                        bgra: image.bgra,
                    }
                })
            };
            if let Some(message) = message {
                if post(sender, message).is_err() {
                    return;
                }
            }
        }
        if last != Some((x, y, visible)) {
            last = Some((x, y, visible));
            if post(sender, HostMessage::Cursor { x, y, visible }).is_err() {
                return;
            }
        }
    }
}

/// Keys and buttons the remote side currently holds down, so none stay stuck.
#[derive(Default)]
struct Held {
    keys: HashSet<(u16, bool)>,
    buttons: HashSet<u8>,
}

impl Held {
    fn release(&mut self) {
        for (scan, extended) in self.keys.drain() {
            send_key(scan, extended, false);
        }
        for button in self.buttons.drain() {
            send_button(button, false);
        }
    }
}

/// Name meeting apps show for the camera.
pub const CAMERA_NAME: &str = "Vatt Camera";

/// The virtual camera. Once started it stays while Helm runs, so a meeting that has
/// chosen it never loses it between sessions.
static CAMERA: Mutex<Option<helm_camera::VirtualCamera>> = Mutex::new(None);

/// Start the camera if it is installed and not running yet.
pub fn start_camera() -> Result<()> {
    if !crate::camera::installed() {
        return Ok(());
    }
    let mut camera = CAMERA.lock().map_err(|_| anyhow!("poisoned"))?;
    if camera.is_none() {
        *camera = Some(helm_camera::VirtualCamera::start(CAMERA_NAME).map_err(|e| anyhow!("{e}"))?);
    }
    Ok(())
}

/// Sound in both directions for a session.
///
/// This computer's sound (everything it plays, e.g. the people in a meeting) goes to the
/// viewer. The viewer's microphone is played into a virtual audio cable, which a meeting
/// app here can use as its microphone.
struct Media {
    sender: Sender,
    sound: Option<helm_audio::SystemAudioCapture>,
    mic: Option<helm_audio::Player>,
    mic_unavailable: bool,
    camera_noted: bool,
}

impl Media {
    fn new(sender: Sender) -> Self {
        let mut media = Self {
            sender,
            sound: None,
            mic: None,
            mic_unavailable: false,
            camera_noted: false,
        };
        media.set_sound(true);
        if let Err(error) = start_camera() {
            media.camera_noted = true;
            media.notice(format!("The camera could not start: {error}"));
        }
        media
    }

    fn notice(&self, text: String) {
        let _ = post(&self.sender, HostMessage::Notice(text));
    }

    fn set_sound(&mut self, on: bool) {
        if !on {
            self.sound = None;
            return;
        }
        if self.sound.is_some() {
            return;
        }
        let sender = self.sender.clone();
        match helm_audio::SystemAudioCapture::start(Default::default(), move |packet| {
            let _ = post(&sender, HostMessage::Audio(packet));
        }) {
            Ok(capture) => self.sound = Some(capture),
            Err(error) => self.notice(format!(
                "Sound from the other computer is unavailable: {error:#}"
            )),
        }
    }

    fn mic(&mut self, packet: &[u8]) {
        if self.mic.is_none() && !self.mic_unavailable {
            self.mic_unavailable = true;
            match helm_audio::find_virtual_cable() {
                None => self.notice(
                    "Your microphone cannot reach meetings on the other computer: install the free \
                     VB-Cable (vb-audio.com/Cable) there, then choose \"CABLE Output\" as the \
                     microphone in the meeting app."
                        .into(),
                ),
                Some(cable) => match helm_audio::Player::start(
                    helm_audio::PlayerConfig {
                        output: helm_audio::Output::NameContains(cable.clone()),
                        // Speech into a meeting: keep the delay low. The meeting app
                        // buffers again on its own.
                        jitter: helm_audio::JitterConfig {
                            target_ms: 40,
                            max_target_ms: 100,
                            max_latency_ms: 160,
                        },
                    },
                    None,
                ) {
                    Ok(player) => {
                        self.mic = Some(player);
                        self.mic_unavailable = false;
                        self.notice(format!(
                            "Microphone connected. In the meeting on the other computer choose \
                             \"CABLE Output\" as the microphone ({cable})."
                        ));
                    }
                    Err(error) => self.notice(format!("Microphone unavailable: {error:#}")),
                },
            }
        }
        if let Some(player) = &self.mic {
            player.push(packet);
        }
    }

    fn camera(&mut self, picture: &[u8]) {
        let camera = CAMERA.lock().ok();
        match camera.as_ref().and_then(|c| c.as_ref()) {
            Some(camera) => {
                if let Ok(frame) = helm_camera::codec::decode(picture) {
                    camera.push_frame(frame.width, frame.height, &frame.data);
                }
            }
            None if !self.camera_noted => {
                self.camera_noted = true;
                self.notice(
                    "Your camera cannot reach meetings on the other computer yet: there, open Vatt \
                     and click \"Install Vatt Camera\" once (Windows 11), restart Vatt, then reconnect."
                        .into(),
                );
            }
            None => {}
        }
    }

    fn message(&mut self, message: ViewerMessage) {
        match message {
            ViewerMessage::WantSound(on) => self.set_sound(on),
            ViewerMessage::Mic(packet) => self.mic(&packet),
            ViewerMessage::Camera(picture) => self.camera(&picture),
            ViewerMessage::CameraOff => {
                // Black until the viewer turns it on again.
                if let Some(camera) = CAMERA.lock().ok().as_ref().and_then(|c| c.as_ref()) {
                    camera.push_frame(64, 36, &[0, 0, 0, 255].repeat(64 * 36));
                }
            }
            ViewerMessage::Input(_) => {}
        }
    }
}

fn input_loop(mut receiver: Receiver, drawn: &AtomicU64, mut media: Media) -> Result<()> {
    let mut held = Held::default();
    let result = loop {
        let message = match receiver
            .receive()
            .and_then(|(_, m)| ViewerMessage::decode(&m))
        {
            Ok(message) => message,
            Err(error) => break Err(error),
        };
        let input = match message {
            ViewerMessage::Input(input) => input,
            other => {
                media.message(other);
                continue;
            }
        };
        if SESSION_OVER.load(Ordering::SeqCst) {
            break Ok(());
        }
        // SAFETY: no preconditions.
        let now = unsafe { GetTickCount64() };
        if !matches!(input, Input::FrameDone | Input::Ping) {
            LAST_REMOTE_INPUT.store(now, Ordering::Relaxed);
        }
        let local_active =
            now.saturating_sub(LAST_LOCAL_INPUT.load(Ordering::SeqCst)) < LOCAL_PRIORITY_MS;
        match input {
            Input::FrameDone => {
                drawn.fetch_add(1, Ordering::SeqCst);
            }
            Input::Ping => {}
            Input::ReleaseAll => held.release(),
            // Releases are always honoured; everything else yields to the local person.
            Input::Key {
                scan,
                extended,
                down: false,
            } => {
                if held.keys.remove(&(scan, extended)) {
                    send_key(scan, extended, false);
                }
            }
            Input::Button {
                button,
                down: false,
            } => {
                if held.buttons.remove(&button) {
                    send_button(button, false);
                }
            }
            _ if local_active => held.release(),
            Input::Key {
                scan,
                extended,
                down: true,
            } => {
                held.keys.insert((scan, extended));
                send_key(scan, extended, true);
            }
            Input::Button { button, down: true } => {
                held.buttons.insert(button);
                send_button(button, true);
            }
            Input::Move { x, y } => {
                avoid_bar(x, y);
                send_mouse(
                    x.into(),
                    y.into(),
                    0,
                    MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK,
                );
            }
            Input::Wheel { delta, horizontal } => {
                let flag = if horizontal {
                    MOUSEEVENTF_HWHEEL
                } else {
                    MOUSEEVENTF_WHEEL
                };
                send_mouse(0, 0, i32::from(delta), flag);
            }
        }
    };
    held.release();
    result
}

fn send(input: INPUT) {
    // SAFETY: one fully initialised INPUT of the stated size.
    unsafe { SendInput(1, &input, std::mem::size_of::<INPUT>() as i32) };
}

fn send_mouse(dx: i32, dy: i32, data: i32, flags: u32) {
    send(INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx,
                dy,
                mouseData: data as u32,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    });
}

fn send_button(button: u8, down: bool) {
    let flag = match (button, down) {
        (0, true) => MOUSEEVENTF_LEFTDOWN,
        (0, false) => MOUSEEVENTF_LEFTUP,
        (1, true) => MOUSEEVENTF_RIGHTDOWN,
        (1, false) => MOUSEEVENTF_RIGHTUP,
        (_, true) => MOUSEEVENTF_MIDDLEDOWN,
        (_, false) => MOUSEEVENTF_MIDDLEUP,
    };
    send_mouse(0, 0, 0, flag);
}

fn send_key(scan: u16, extended: bool, down: bool) {
    let mut flags = KEYEVENTF_SCANCODE;
    if extended {
        flags |= KEYEVENTF_EXTENDEDKEY;
    }
    if !down {
        flags |= KEYEVENTF_KEYUP;
    }
    send(INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: 0,
                wScan: scan,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: 0,
            },
        },
    });
}

unsafe extern "system" fn mouse_hook(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 {
        let event = &*(lparam as *const MSLLHOOKSTRUCT);
        let injected = event.flags & LLMHF_INJECTED != 0;
        if !injected {
            LAST_LOCAL_INPUT.store(GetTickCount64(), Ordering::SeqCst);
        }
        if matches!(
            wparam as u32,
            WM_LBUTTONDOWN | WM_RBUTTONDOWN | WM_MBUTTONDOWN
        ) {
            LAST_PRESS_REMOTE.store(injected, Ordering::SeqCst);
        }
    }
    CallNextHookEx(ptr::null_mut(), code, wparam, lparam)
}

/// Keep the pill away from where the remote pointer is going. The viewer cannot see
/// the bar, so it must never sit under their clicks.
fn avoid_bar(x: u16, y: u16) {
    let bar = BAR.load(Ordering::SeqCst);
    if bar == 0 {
        return;
    }
    // SAFETY: plain window queries and moves; a stale handle just fails.
    unsafe {
        let left = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let top = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let width = GetSystemMetrics(SM_CXVIRTUALSCREEN).max(2);
        let height = GetSystemMetrics(SM_CYVIRTUALSCREEN).max(2);
        let px = left + i32::from(x) * (width - 1) / 65535;
        let py = top + i32::from(y) * (height - 1) / 65535;
        let mut rect = std::mem::zeroed();
        GetWindowRect(bar as HWND, &mut rect);
        let margin = 60;
        let near = px >= rect.left - margin
            && px <= rect.right + margin
            && py >= rect.top - margin
            && py <= rect.bottom + margin;
        if !near {
            return;
        }
        let bar_height = rect.bottom - rect.top;
        let screen_height = GetSystemMetrics(SM_CYSCREEN);
        // Jump to the other end of the screen.
        let new_top = if rect.top < screen_height / 2 {
            screen_height - bar_height - 70
        } else {
            6
        };
        SetWindowPos(
            bar as HWND,
            HWND_TOPMOST,
            rect.left,
            new_top,
            0,
            0,
            SWP_NOSIZE | SWP_NOACTIVATE,
        );
    }
}

unsafe extern "system" fn keyboard_hook(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 {
        let event = &*(lparam as *const KBDLLHOOKSTRUCT);
        if event.flags & LLKHF_INJECTED == 0 {
            LAST_LOCAL_INPUT.store(GetTickCount64(), Ordering::SeqCst);
        }
    }
    CallNextHookEx(ptr::null_mut(), code, wparam, lparam)
}

/// A quiet dark slate, as 0x00BBGGRR: noticeable without being alarming.
const BAR_BG: u32 = 0x0028_2420;
/// The small "live" dot, a clear red so it still reads as "something is active".
const BAR_DOT: u32 = 0x0033_43E5;
static BAR_BRUSH: AtomicIsize = AtomicIsize::new(0);
/// The dot control, so its text can be coloured differently from the label next to it.
static BAR_DOT_STATIC: AtomicIsize = AtomicIsize::new(0);

unsafe extern "system" fn indicator_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_COMMAND if wparam & 0xffff == BUTTON_ID => {
            // Only the person at this computer can press it.
            if !LAST_PRESS_REMOTE.load(Ordering::SeqCst) {
                SESSION_OVER.store(true, Ordering::SeqCst);
            }
            0
        }
        WM_CLOSE | WM_HOTKEY => {
            SESSION_OVER.store(true, Ordering::SeqCst);
            0
        }
        // Dragging anywhere except the button moves the bar.
        WM_NCHITTEST => {
            let hit = DefWindowProcW(window, message, wparam, lparam);
            if hit == HTCLIENT as LRESULT {
                HTCAPTION as LRESULT
            } else {
                hit
            }
        }
        WM_CTLCOLORSTATIC => {
            let is_dot = lparam == BAR_DOT_STATIC.load(Ordering::SeqCst);
            SetTextColor(wparam as HDC, if is_dot { BAR_DOT } else { 0x00FF_FFFF });
            SetBkMode(wparam as HDC, 1); // TRANSPARENT
            BAR_BRUSH.load(Ordering::SeqCst) as LRESULT
        }
        WM_TIMER => {
            if SESSION_OVER.load(Ordering::SeqCst) {
                DestroyWindow(window);
            } else {
                // Keep the bar on screen and on top.
                SetWindowPos(
                    window,
                    HWND_TOPMOST,
                    0,
                    0,
                    0,
                    0,
                    SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
                );
            }
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(window, message, wparam, lparam),
    }
}

/// A small floating "session active" control, with a Disconnect button. It is for the
/// person at this computer, so it is left out of the picture sent to the viewer. It stays
/// out of the way near a screen corner (see [`avoid_bar`]) and can be dragged anywhere.
/// Runs until the session is over, then closes the connection (which also stops the
/// capture and input threads).
fn indicator(stream: TcpStream, ready: mpsc::Sender<bool>, who: &str) {
    let class = wide("HelmIndicator");
    let title = wide(&format!("Vatt: remote session ACTIVE - {who}"));
    let dot_text = wide("\u{25CF}");
    let label_text = wide("Connected");
    let label = wide("Disconnect");
    let button = wide("BUTTON");
    let static_class = wide("STATIC");
    let face = wide("Segoe UI");
    // SAFETY: strings outlive the windows; hooks and GDI objects are released on this thread.
    unsafe {
        let dpi = GetDpiForSystem().max(96) as i32;
        let s = |v: i32| v * dpi / 96;
        let instance = GetModuleHandleW(ptr::null());
        if BAR_BRUSH.load(Ordering::SeqCst) == 0 {
            BAR_BRUSH.store(CreateSolidBrush(BAR_BG) as isize, Ordering::SeqCst);
        }
        let mut definition: WNDCLASSW = std::mem::zeroed();
        definition.lpfnWndProc = Some(indicator_proc);
        definition.hInstance = instance;
        definition.lpszClassName = class.as_ptr();
        definition.hbrBackground = BAR_BRUSH.load(Ordering::SeqCst) as _;
        definition.hCursor = LoadCursorW(ptr::null_mut(), IDC_ARROW);
        RegisterClassW(&definition);
        // A small pill in a top corner, not a bar across the screen.
        let (width, height, margin) = (s(220), s(40), s(16));
        let window = CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
            class.as_ptr(),
            title.as_ptr(),
            WS_POPUP | WS_VISIBLE,
            GetSystemMetrics(SM_CXSCREEN) - width - margin,
            margin,
            width,
            height,
            ptr::null_mut(),
            ptr::null_mut(),
            instance,
            ptr::null(),
        );
        if window.is_null() {
            let _ = ready.send(false);
            return;
        }
        // Capsule shape: fully rounded ends.
        SetWindowRgn(
            window,
            CreateRoundRectRgn(0, 0, width, height, height, height),
            1,
        );
        // 0x11 hides it from screen capture (Windows 10 2004+); 0x01 shows a black box instead.
        if SetWindowDisplayAffinity(window, 0x11) == 0 {
            SetWindowDisplayAffinity(window, 0x01);
        }
        let font = CreateFontW(
            -(9 * dpi / 72),
            0,
            0,
            0,
            600,
            0,
            0,
            0,
            1,
            0,
            0,
            5,
            0,
            face.as_ptr(),
        );
        let dot = CreateWindowExW(
            0,
            static_class.as_ptr(),
            dot_text.as_ptr(),
            WS_CHILD | WS_VISIBLE | 0x200, // SS_CENTERIMAGE
            s(16),
            0,
            s(18),
            height,
            window,
            ptr::null_mut(),
            instance,
            ptr::null(),
        );
        BAR_DOT_STATIC.store(dot as isize, Ordering::SeqCst);
        let name = CreateWindowExW(
            0,
            static_class.as_ptr(),
            label_text.as_ptr(),
            WS_CHILD | WS_VISIBLE | 0x200, // SS_CENTERIMAGE
            s(36),
            0,
            s(84),
            height,
            window,
            ptr::null_mut(),
            instance,
            ptr::null(),
        );
        let disconnect = CreateWindowExW(
            0,
            button.as_ptr(),
            label.as_ptr(),
            WS_CHILD | WS_VISIBLE,
            s(124),
            s(6),
            s(86),
            s(28),
            window,
            BUTTON_ID as _,
            instance,
            ptr::null(),
        );
        SendMessageW(dot, WM_SETFONT, font as WPARAM, 1);
        SendMessageW(name, WM_SETFONT, font as WPARAM, 1);
        SendMessageW(disconnect, WM_SETFONT, font as WPARAM, 1);
        SetTimer(window, TIMER_ID, 200, None);
        BAR.store(window as isize, Ordering::SeqCst);
        // If the shortcut is taken, the Disconnect button still works.
        RegisterHotKey(window, HOTKEY_ID, MOD_CONTROL | MOD_ALT, u32::from(VK_F12));
        let mouse = SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_hook), instance, 0);
        let keyboard = SetWindowsHookExW(WH_KEYBOARD_LL, Some(keyboard_hook), instance, 0);
        // Without the hooks local priority cannot be guaranteed.
        let hooked = !mouse.is_null() && !keyboard.is_null();
        let _ = ready.send(hooked);
        if !hooked {
            SESSION_OVER.store(true, Ordering::SeqCst);
        }
        let mut message: MSG = std::mem::zeroed();
        while GetMessageW(&mut message, ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
        BAR.store(0, Ordering::SeqCst);
        UnregisterHotKey(window, HOTKEY_ID);
        if !mouse.is_null() {
            UnhookWindowsHookEx(mouse);
        }
        if !keyboard.is_null() {
            UnhookWindowsHookEx(keyboard);
        }
        DeleteObject(font as _);
    }
    channel::close(&stream);
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;

    use super::*;

    fn lit_fraction(image: &screen::Image) -> f64 {
        let (mut lit, mut total) = (0u32, 0u32);
        for y in (0..image.height).step_by(16) {
            for x in (0..image.width).step_by(16) {
                let at = (y * image.width + x) * 4;
                total += 1;
                if u32::from(image.pixels[at])
                    + u32::from(image.pixels[at + 1])
                    + u32::from(image.pixels[at + 2])
                    > 15
                {
                    lit += 1;
                }
            }
        }
        f64::from(lit) / f64::from(total)
    }

    /// The indicator pill must be visible on this screen but absent from what the viewer receives.
    #[test]
    fn indicator_is_shown_locally_but_not_in_the_shared_picture() {
        if screen::capture(false).is_err() {
            eprintln!("screen not capturable here");
            return;
        }
        let before = lit_fraction(&screen::capture(false).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        SESSION_OVER.store(false, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel();
        let bar = thread::spawn(move || indicator(stream, tx, "test"));
        assert_eq!(rx.recv(), Ok(true));
        thread::sleep(Duration::from_millis(700));

        // SAFETY: plain window queries on a window we just created.
        let (x, y) = unsafe {
            let class = wide("HelmIndicator");
            let window = FindWindowW(class.as_ptr(), ptr::null());
            assert!(!window.is_null(), "indicator window must exist");
            assert!(IsWindowVisible(window) != 0, "indicator must be visible");
            let mut bar = std::mem::zeroed();
            GetWindowRect(window, &mut bar);
            // A point on the label (left part of the bar) must drag the window.
            let point = ((bar.top + 10) << 16) | ((bar.left + 10) & 0xffff);
            let hit = SendMessageW(window, WM_NCHITTEST, 0, point as LPARAM);
            assert_eq!(hit, HTCAPTION as LRESULT, "the bar must be draggable");

            // A press that came from the viewer must not disconnect; a local one must.
            let button = FindWindowExW(
                window,
                ptr::null_mut(),
                wide("BUTTON").as_ptr(),
                ptr::null(),
            );
            assert!(!button.is_null());
            LAST_PRESS_REMOTE.store(true, Ordering::SeqCst);
            SendMessageW(button, 0x00F5, 0, 0); // BM_CLICK
            assert!(
                !SESSION_OVER.load(Ordering::SeqCst),
                "a remote click disconnected"
            );

            // The remote pointer coming near the bar moves the bar away.
            let vx = GetSystemMetrics(SM_XVIRTUALSCREEN);
            let vy = GetSystemMetrics(SM_YVIRTUALSCREEN);
            let vw = GetSystemMetrics(SM_CXVIRTUALSCREEN);
            let vh = GetSystemMetrics(SM_CYVIRTUALSCREEN);
            let nx = ((bar.left + 20 - vx) as i64 * 65535 / i64::from(vw - 1)) as u16;
            let ny = ((bar.top + 10 - vy) as i64 * 65535 / i64::from(vh - 1)) as u16;
            avoid_bar(nx, ny);
            let mut moved = std::mem::zeroed();
            GetWindowRect(window, &mut moved);
            assert_ne!(
                moved.top, bar.top,
                "the bar must move away from the remote pointer"
            );

            LAST_PRESS_REMOTE.store(false, Ordering::SeqCst);
            SendMessageW(button, 0x00F5, 0, 0);
            assert!(
                SESSION_OVER.load(Ordering::SeqCst),
                "a local click must disconnect"
            );
            SESSION_OVER.store(false, Ordering::SeqCst);
            let mut rect = std::mem::zeroed();
            GetWindowRect(window, &mut rect);
            // Dead centre of the pill: inside the solid fill regardless of the rounded ends.
            (
                (rect.left + rect.right) / 2 - GetSystemMetrics(SM_XVIRTUALSCREEN),
                (rect.top + rect.bottom) / 2 - GetSystemMetrics(SM_YVIRTUALSCREEN),
            )
        };
        let shared = screen::capture(false).unwrap();
        let during = lit_fraction(&shared);
        eprintln!("lit before {before:.2}, with bar {during:.2}");
        let at = (y as usize * shared.width + x as usize) * 4;
        let (b, g, r) = (
            shared.pixels[at],
            shared.pixels[at + 1],
            shared.pixels[at + 2],
        );
        let is_bar = b.abs_diff(0x20) < 10 && g.abs_diff(0x24) < 10 && r.abs_diff(0x28) < 10;
        SESSION_OVER.store(true, Ordering::SeqCst);
        bar.join().unwrap();
        assert!(
            !is_bar,
            "the bar leaked into the shared picture ({r},{g},{b})"
        );
    }
}
