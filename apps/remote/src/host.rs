//! Sharing this computer: hub registration, consent, visible indicator, capture and input.
//!
//! The person at this computer always wins: a viewer needs their approval the first time
//! (after that the viewer's key is remembered and lets it back in with the password), the
//! main window shows every session while it runs, they can end them all at any moment with
//! the emergency hotkey, and remote input is ignored while they are using their own mouse
//! or keyboard.

use std::{
    collections::HashSet,
    fs,
    io::Write,
    net::TcpStream,
    path::{Path, PathBuf},
    ptr,
    sync::{
        atomic::{AtomicBool, AtomicIsize, AtomicU64, AtomicU8, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{anyhow, Context, Result};
use harbor_crypto::Identity;
use harbor_link::{
    channel::LinkStats,
    channel::{self, Lane, Receiver, Sender},
    client::{self, Incoming},
    input::Input,
    password,
    session::{self, HostMessage, ViewerMessage},
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, WPARAM},
    System::{LibraryLoader::GetModuleHandleW, SystemInformation::GetTickCount64},
    UI::{
        Input::KeyboardAndMouse::{
            GetAsyncKeyState, SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT,
            KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE, MOUSEEVENTF_ABSOLUTE,
            MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN,
            MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP,
            MOUSEEVENTF_VIRTUALDESK, MOUSEEVENTF_WHEEL, MOUSEINPUT,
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
/// Wrong passwords in a row before this computer stops answering for a while.
const MAX_FAILURES: u32 = 5;
/// How long new connections are refused after too many wrong passwords.
const LOCKOUT_MS: u64 = 60 * 1000;
/// Posted to the monitor window by the keyboard hook when the person at this computer
/// presses the emergency combination; the disconnect itself runs there, not in the hook,
/// which must return quickly.
const WM_EMERGENCY: u32 = WM_APP + 31;
/// How long a connected viewer may go without doing anything real (mouse, keyboard,
/// clipboard, a file...) before this computer disconnects it on its own. The keepalive
/// ping the viewer sends while otherwise idle does not count.
const IDLE_SESSION_TIMEOUT_MS: u64 = 20 * 60 * 1000;
/// A healthy viewer sends something at least every two seconds (its keepalive ping), so
/// this long with nothing at all from it means the network path toward this computer is
/// gone. Not ten: viewers of the previous release ping only every ten seconds, and they
/// must not be cut off while simply idle.
pub(crate) const VIEWER_SILENCE_LIMIT: Duration = Duration::from_secs(12);
/// How long screen data may wait for the viewer's acknowledgement, with nothing new
/// acknowledged at all, before the connection counts as stuck. A working connection
/// acknowledges every round trip (well under a second, even congested); this long with
/// nothing means TCP is resending into a path that stopped delivering, and ending the
/// connection lets the viewer reconnect on a fresh one instead of watching a frozen
/// picture. Not shorter: on lossy uplinks TCP's own resend waits (doubling each time)
/// often reach about 9.5 s and then recover by themselves -- measured most often on fresh
/// connections sending their first full screen. Cutting those off at 5 s turned each one
/// into a reconnect, which in turn started a fresh connection that stalled again.
const STUCK_LIMIT: Duration = Duration::from_secs(12);
/// After telling a viewer the session is over on purpose, how long to wait for it to hang
/// up before closing from this side anyway.
const GOODBYE_GRACE: Duration = Duration::from_secs(3);

static LAST_LOCAL_INPUT: AtomicU64 = AtomicU64::new(0);
/// Whether [`session_monitor`]'s hooks are installed; a session may only start once this
/// is true, since without them remote input could never be overridden locally.
static MONITOR_READY: AtomicBool = AtomicBool::new(false);

/// A connected viewer, so ending one session never touches the others.
struct SessionEntry {
    id: u64,
    over: Arc<AtomicBool>,
    /// Set when this computer ends the session on purpose, so the viewer is told
    /// ([`HostMessage::Ended`]) not to reconnect by itself.
    farewell: Arc<AtomicBool>,
    /// The viewer's key, so a reconnect from the same viewer can retire its dead session.
    viewer: [u8; 32],
    /// `None` only in tests that do not open a real connection.
    sender: Option<Sender>,
}

impl SessionEntry {
    /// End this session deliberately: tell the viewer first, then stop it. The capture
    /// loop flushes the message out before the connection closes.
    fn end_on_purpose(&self) {
        if let Some(sender) = &self.sender {
            let _ = post(sender, HostMessage::Ended);
        }
        self.farewell.store(true, Ordering::SeqCst);
        self.over.store(true, Ordering::SeqCst);
    }
}

static SESSIONS: Mutex<Vec<SessionEntry>> = Mutex::new(Vec::new());
static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);
/// Tick (ms) until which new connections are refused after too many wrong passwords.
static LOCKED_UNTIL: AtomicU64 = AtomicU64::new(0);
/// The hidden monitor window, so the hotkey can be re-registered on its thread.
static MONITOR_WINDOW: AtomicIsize = AtomicIsize::new(0);

fn now_ms() -> u64 {
    // SAFETY: no preconditions.
    unsafe { GetTickCount64() }
}

/// Which connected viewer may send mouse and keyboard input, chosen by the person at
/// this computer; `None` means nobody. Checked on every input message, so control can
/// be switched mid-session -- two viewers can never fight over the same pointer, because
/// only the one named here is ever allowed to move it.
static CONTROLLER: Mutex<Option<u64>> = Mutex::new(None);

/// Viewers whose session this computer ended on purpose (the emergency hotkey, the
/// Disconnect button, the idle limit). Until someone at such a viewer clicks Connect
/// again, that viewer is not let back in by an automatic reconnect: its goodbye may have
/// been lost on a stalled network, and it must not slip back in on its own.
static ENDED_ON_PURPOSE: Mutex<Vec<[u8; 32]>> = Mutex::new(Vec::new());

fn remember_deliberate_end(viewer: &[u8; 32]) {
    let mut ended = ENDED_ON_PURPOSE.lock().unwrap();
    if !ended.contains(viewer) {
        ended.push(*viewer);
    }
}

/// Whether a viewer connecting with `attempt` may proceed. A manual connect always may
/// (and lifts the block); an automatic reconnect may not after a deliberate end.
fn may_connect(viewer: &[u8; 32], attempt: channel::Attempt) -> bool {
    let mut ended = ENDED_ON_PURPOSE.lock().unwrap();
    match attempt {
        channel::Attempt::Manual => {
            ended.retain(|known| known != viewer);
            true
        }
        channel::Attempt::Automatic => !ended.contains(viewer),
    }
}

/// Ends every current session from outside this module.
pub fn request_disconnect() {
    for entry in SESSIONS.lock().unwrap().iter() {
        remember_deliberate_end(&entry.viewer);
        entry.end_on_purpose();
    }
}

/// A viewer reconnecting after its network dropped: its old session may still be waiting
/// out [`VIEWER_SILENCE_LIMIT`]. End it now, so the same viewer never has two sessions.
fn retire_sessions_of(viewer: &[u8; 32]) {
    for entry in SESSIONS.lock().unwrap().iter() {
        if entry.viewer == *viewer {
            entry.end_on_purpose();
        }
    }
}

/// The emergency hotkey (Ctrl+Shift+F12, pressed on this computer's own keyboard; see
/// [`EmergencyKeys`]): end every active session at once. Each session ending stops its
/// screen streaming and its remote mouse and keyboard, and closes its connection. This
/// computer keeps running and stays registered, but nothing reconnects on its own: each
/// viewer is told the session was ended on purpose, and one that tries to reconnect by
/// itself anyway (its goodbye lost on a bad network) is turned away. A viewer (authorized
/// or not) only comes back when someone there clicks Connect again. Nothing is shown on
/// screen afterwards.
pub fn emergency_disconnect() {
    request_disconnect();
    let _ = store::log_emergency();
}

/// Whether new connections are being refused after too many wrong passwords.
fn is_locked_out() -> bool {
    now_ms() < LOCKED_UNTIL.load(Ordering::SeqCst)
}

/// What the keyboard hook does with one key event.
#[derive(Debug, PartialEq, Eq)]
enum KeyAction {
    /// Let it through untouched: every key but the emergency combination.
    Pass,
    /// The emergency combination was just pressed: end every session, and keep the F12
    /// from reaching whatever program has focus.
    Fire,
    /// The rest of that F12 press (repeats and release): kept back as well.
    Swallow,
}

const VK_F12: u32 = 0x7B;

/// Recognises the emergency combination, Ctrl+Shift+F12, pressed on this computer's own
/// keyboard -- and nothing else.
///
/// Windows marks every key that software typed (including everything a viewer types,
/// which this computer injects with `SendInput`) as injected. Only events without that
/// mark move the state here, so the combination counts only when all three keys are
/// physically held: a viewer typing Ctrl+Shift+F12 just passes it to the program in
/// front, like any other key. No system-wide hotkey is registered, so no other
/// combination (Ctrl+O included) is ever taken away from other programs.
#[derive(Debug, Default)]
struct EmergencyKeys {
    left_ctrl: bool,
    right_ctrl: bool,
    left_shift: bool,
    right_shift: bool,
    alt: [bool; 2],
    win: [bool; 2],
    /// An F12 press that fired is being held back until it is released.
    holding_f12: bool,
}

impl EmergencyKeys {
    /// `os_agrees`: whether Windows itself reports Ctrl and Shift as down right now. A
    /// second opinion, so a release this hook never saw (the secure desktop of
    /// Ctrl+Alt+Del, for one) cannot leave a modifier stuck "down" here.
    fn on_key(
        &mut self,
        vk: u32,
        down: bool,
        injected: bool,
        os_agrees: impl Fn() -> bool,
    ) -> KeyAction {
        if injected {
            return KeyAction::Pass;
        }
        match vk {
            0xA2 => self.left_ctrl = down,
            0xA3 => self.right_ctrl = down,
            0xA0 => self.left_shift = down,
            0xA1 => self.right_shift = down,
            0xA4 => self.alt[0] = down,
            0xA5 => self.alt[1] = down,
            0x5B => self.win[0] = down,
            0x5C => self.win[1] = down,
            VK_F12 if down => {
                if self.holding_f12 {
                    return KeyAction::Swallow;
                }
                let combination = (self.left_ctrl || self.right_ctrl)
                    && (self.left_shift || self.right_shift)
                    && !self.alt.contains(&true)
                    && !self.win.contains(&true);
                if combination && os_agrees() {
                    self.holding_f12 = true;
                    return KeyAction::Fire;
                }
            }
            VK_F12 if self.holding_f12 => {
                self.holding_f12 = false;
                return KeyAction::Swallow;
            }
            _ => {}
        }
        KeyAction::Pass
    }
}

static EMERGENCY_KEYS: Mutex<EmergencyKeys> = Mutex::new(EmergencyKeys {
    left_ctrl: false,
    right_ctrl: false,
    left_shift: false,
    right_shift: false,
    alt: [false; 2],
    win: [false; 2],
    holding_f12: false,
});

/// Send clipboard text just copied at this computer to every connected viewer.
fn broadcast_clipboard(text: String) {
    let message = HostMessage::Clipboard(text);
    for entry in SESSIONS.lock().unwrap().iter() {
        if let Some(sender) = &entry.sender {
            let _ = post(sender, message.clone());
        }
    }
}

static FAILURES: AtomicU64 = AtomicU64::new(0);

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Start the background thread that keeps this computer reachable.
pub fn start(shared: Arc<Shared>) {
    // Runs for as long as the program does: local-input tracking and the emergency
    // hotkey are not tied to any one session, since several can be active at once.
    let (ready_tx, ready_rx) = mpsc::channel();
    thread::spawn(move || session_monitor(ready_tx));
    let _ = ready_rx.recv();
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
        // Not answering at all is the point: after too many wrong passwords, nobody gets
        // through until the short lockout passes.
        if is_locked_out() {
            return;
        }
        let Ok(stream) = client::accept(&hub, &incoming.ticket) else {
            return;
        };
        // Lets Windows itself notice if this connection's network path dies while quiet.
        let _ = crate::net::keepalive(&stream);
        let outcome = handle(&shared, stream, &identity, id, &incoming);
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
    let (sender, receiver, viewer_key, attempt) = match channel::host_handshake_attempt(
        stream, identity, &psk,
    ) {
        Ok(channel) => channel,
        Err(_) => {
            let failures = FAILURES.fetch_add(1, Ordering::SeqCst) + 1;
            if failures >= u64::from(MAX_FAILURES) {
                // The password itself never changes on its own; guessing is simply made
                // too slow to be worth it.
                FAILURES.store(0, Ordering::SeqCst);
                LOCKED_UNTIL.store(now_ms() + LOCKOUT_MS, Ordering::SeqCst);
                shared.update(|v| {
                    v.notice = format!(
                        "{MAX_FAILURES} wrong passwords in a row from {}: connections are refused for {} seconds.",
                        incoming.viewer_ip_text(),
                        LOCKOUT_MS / 1000
                    );
                });
            }
            // Slows down guessing.
            thread::sleep(Duration::from_secs(1));
            return Err(anyhow!("a connection with the wrong password was refused"));
        }
    };
    FAILURES.store(0, Ordering::SeqCst);
    // A viewer reconnecting by itself after this computer ended its session on purpose:
    // tell it (again) that the session is over, so it stops trying. Quietly, like the
    // emergency disconnect itself; clicking Connect over there still works.
    if !may_connect(&viewer_key, attempt) {
        let _ = post(&sender, HostMessage::Ended);
        flush(&sender);
        // Let the viewer hang up first (it does as soon as the goodbye arrives); closing
        // from here with its data unread would reset the connection and could lose the
        // goodbye on the way.
        let mut receiver = receiver;
        let _ = receiver.set_idle_timeout(Some(GOODBYE_GRACE));
        while receiver.receive().is_ok() {}
        channel::close(&watcher);
        return Ok(());
    }
    let peer = incoming.viewer_ip_text();
    // The password alone is not enough: a viewer this computer has never approved is asked
    // about, and approving it once remembers its key so it is not asked about again.
    if !store::is_trusted(&viewer_key) {
        if !ask_consent(&peer) {
            let _ = post(&sender, HostMessage::Answer(false));
            flush(&sender);
            channel::close(&watcher);
            let _ = store::log_declined(&peer);
            return Err(anyhow!("you declined a connection from {peer}"));
        }
        if let Err(error) = store::trust_viewer(viewer_key, &peer) {
            shared.update(|v| v.notice = format!("Could not remember this viewer: {error:#}"));
        }
    }
    shared.update(|v| v.notice.clear());
    // Without this, a session whose network silently vanished waits forever: the screen
    // freezes and the viewer's mouse and keyboard stop. The limit must go on the socket
    // the receiver reads -- set on a cloned handle, Windows ignores it.
    receiver.set_idle_timeout(Some(VIEWER_SILENCE_LIMIT))?;
    let started = Instant::now();
    let outcome = session(sender, receiver, watcher, viewer_key);
    let _ = store::log_session(&peer, started.elapsed().as_secs() / 60);
    outcome
}

fn ask_consent(peer: &str) -> bool {
    let text = wide(&format!(
        "Someone connecting from {peer} knows your password and wants to see your screen and control your mouse and keyboard.\n\n\
         Only allow this if you are expecting it.\n\n\
         If you allow it, this viewer is remembered and can connect again with the password without asking you. \
         You can remove it any time under \u{201C}Approved viewers\u{201D} in the Sky Bridge window.\n\nAllow?"
    ));
    let title = wide("Sky Bridge: remote access request");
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

/// Refuse a file offer bigger than this outright, before even asking.
const MAX_INCOMING_FILE: u64 = 500 * 1024 * 1024;

/// A file being written to disk as its chunks arrive.
struct IncomingFile {
    file: fs::File,
    expected: u64,
    written: u64,
}

fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    format!("{size:.1} {}", UNITS[unit])
}

fn ask_file_consent(name: &str, size: u64) -> bool {
    let text = wide(&format!(
        "The connected viewer wants to save a file here:\n\n{name} ({})\n\n\
         Only allow this if you are expecting it.\n\nAllow?",
        human_size(size)
    ));
    let title = wide("Sky Bridge: incoming file");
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

/// Where incoming files land: a clearly named folder under this user's own Downloads.
fn incoming_files_dir() -> Result<PathBuf> {
    let profile = std::env::var("USERPROFILE").context("no user profile folder")?;
    Ok(PathBuf::from(profile)
        .join("Downloads")
        .join("Sky Bridge received files"))
}

/// `name` with any path parts stripped, so a file can only ever land inside the
/// destination folder, never above it.
fn safe_file_name(name: &str) -> String {
    Path::new(name)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("received_file")
        .to_string()
}

/// `dir/name`, or `dir/name (2)`, `dir/name (3)`... if that is already taken.
fn unique_path(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    if !path.exists() {
        return path;
    }
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(name);
    let ext = Path::new(name).extension().and_then(|e| e.to_str());
    for n in 2.. {
        let candidate = match ext {
            Some(ext) => dir.join(format!("{stem} ({n}).{ext}")),
            None => dir.join(format!("{stem} ({n})")),
        };
        if !candidate.exists() {
            return candidate;
        }
    }
    unreachable!()
}

fn create_incoming_file(name: &str) -> Result<fs::File> {
    let dir = incoming_files_dir()?;
    fs::create_dir_all(&dir).context("cannot create the destination folder")?;
    let path = unique_path(&dir, &safe_file_name(name));
    fs::File::create(&path).context("cannot create the file")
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

fn session(sender: Sender, receiver: Receiver, stream: TcpStream, viewer: [u8; 32]) -> Result<()> {
    // 1 ms timer resolution for the session, so the short capture tick is real
    // (Windows otherwise rounds sleeps up to about 16 ms).
    // SAFETY: paired with timeEndPeriod below.
    unsafe { windows_sys::Win32::Media::timeBeginPeriod(1) };
    let result = session_inner(sender, receiver, stream, viewer);
    // SAFETY: matches the call above.
    unsafe { windows_sys::Win32::Media::timeEndPeriod(1) };
    result
}

fn session_inner(
    sender: Sender,
    receiver: Receiver,
    stream: TcpStream,
    viewer: [u8; 32],
) -> Result<()> {
    // No local-priority guard, no session: without it a remote click could never be
    // overridden by the person actually sitting at this computer.
    if !MONITOR_READY.load(Ordering::SeqCst) {
        channel::close(&stream);
        return Err(anyhow!(
            "could not watch this computer's own mouse and keyboard"
        ));
    }
    let id = NEXT_SESSION_ID.fetch_add(1, Ordering::SeqCst);
    let over = Arc::new(AtomicBool::new(false));
    let farewell = Arc::new(AtomicBool::new(false));
    retire_sessions_of(&viewer);
    SESSIONS.lock().unwrap().push(SessionEntry {
        id,
        over: over.clone(),
        farewell: farewell.clone(),
        viewer,
        sender: Some(sender.clone()),
    });
    // The newest connection always takes the mouse and keyboard. Whoever just typed the
    // password and clicked Connect expects to be in control; in particular, after a
    // network drop the dead session lingers here for a while, and the reconnect must not
    // sit watching with its input ignored until that corpse times out.
    *CONTROLLER.lock().unwrap() = Some(id);
    let result = session_body(&sender, receiver, &stream, &over, &farewell, id, &viewer);
    over.store(true, Ordering::SeqCst);
    SESSIONS.lock().unwrap().retain(|entry| entry.id != id);
    // Someone has to be handed control when the person holding it leaves, otherwise it
    // is lost forever; the newest remaining viewer, if any, is the best default.
    let mut controller = CONTROLLER.lock().unwrap();
    if *controller == Some(id) {
        *controller = SESSIONS.lock().unwrap().last().map(|entry| entry.id);
    }
    drop(controller);
    result
}

fn session_body(
    sender: &Sender,
    mut receiver: Receiver,
    stream: &TcpStream,
    over: &Arc<AtomicBool>,
    farewell: &Arc<AtomicBool>,
    id: u64,
    viewer: &[u8; 32],
) -> Result<()> {
    post(sender, HostMessage::Answer(true))?;
    let monitor_list = screen::monitors();
    post(
        sender,
        HostMessage::Monitors(
            monitor_list
                .iter()
                .map(|m| (m.width as u16, m.height as u16))
                .collect(),
        ),
    )?;
    // The viewer never sends screen data on Bulk, only (optionally) a file's bytes;
    // camera pictures on Media are bounded too.
    receiver.set_limit(Lane::Bulk, session::MAX_FILE_CHUNK);
    receiver.set_limit(Lane::Media, 1024 * 1024);
    let drawn = Arc::new(AtomicU64::new(0));
    let input_drawn = drawn.clone();
    let input_stream = stream.try_clone()?;
    let input_sender = sender.clone();
    let input_over = over.clone();
    let input_farewell = farewell.clone();
    // Which of this viewer's monitors to capture: a per-session choice, since each
    // viewer has its own capture loop and may want to look at a different one.
    let monitor_choice = Arc::new(AtomicU8::new(0));
    let input_monitor_choice = monitor_choice.clone();
    // When this viewer last did something real (not just the keepalive ping), so an
    // idle connection can end itself; see `IDLE_SESSION_TIMEOUT_MS`.
    // SAFETY: no preconditions.
    let activity = Arc::new(AtomicU64::new(unsafe { GetTickCount64() }));
    let input_activity = activity.clone();
    let input = thread::spawn(move || {
        let result = input_loop(
            receiver,
            &input_drawn,
            Media::new(input_sender),
            &input_over,
            id,
            &input_monitor_choice,
            &input_activity,
        );
        input_over.store(true, Ordering::SeqCst);
        // On a deliberate end the capture loop is still flushing the goodbye; it closes
        // the connection itself once that is out.
        if !input_farewell.load(Ordering::SeqCst) {
            channel::close(&input_stream);
        }
        result
    });
    let cursor_sender = sender.clone();
    let cursor_over = over.clone();
    let cursor = thread::spawn(move || cursor_loop(&cursor_sender, &cursor_over));

    let result = capture_loop(
        sender,
        &drawn,
        over,
        farewell,
        viewer,
        &monitor_list,
        &monitor_choice,
        &activity,
    );
    over.store(true, Ordering::SeqCst);
    if matches!(result, Ok(CaptureEnd::Stuck)) {
        // A polite close would wait behind the stuck data; a reset reaches the hub at
        // once, so the viewer learns now and reconnects on a fresh connection.
        let _ = crate::net::reset_on_close(stream);
    } else if farewell.load(Ordering::SeqCst) {
        // Let the viewer hang up first. Closing from this side while the goodbye is still
        // in flight lets the hub reset the viewer's connection, which throws the goodbye
        // away -- and a viewer that never got it reconnects by itself. The viewer closes
        // as soon as the goodbye arrives, which ends the input thread here.
        let waiting = Instant::now();
        while !input.is_finished() && waiting.elapsed() < GOODBYE_GRACE {
            thread::sleep(Duration::from_millis(20));
        }
    }
    sender.shutdown();
    channel::close(stream);
    let _ = input.join();
    let _ = cursor.join();
    result.map(|_| ())
}

/// Screen quality steps, best first: JPEG quality and scale (percent of full size).
///
/// The size stays 100% at every step: changing the resolution mid-session made the
/// picture visibly jump between soft and sharp, and text upscaled from a smaller capture
/// never reads well. Only the JPEG quality adapts, which the eye reads as mild softness
/// in moving areas, and the sharpening below repaints anything that goes still at
/// quality 95 and full resolution, so the screen is crisp whenever it matters.
const LEVELS: [(u8, usize); 8] = [
    (85, 100),
    (76, 100),
    (67, 100),
    (58, 100),
    (50, 100),
    (43, 100),
    (36, 100),
    (28, 100),
];

/// Quality used to resend parts of the screen that stopped changing.
const SHARP_QUALITY: u8 = 95;
/// How long a part must stay still before it is resent sharply.
const SETTLE: Duration = Duration::from_millis(250);
/// Tiles resent per update, so sharpening never crowds out real changes.
const SHARPEN_PER_FRAME: usize = 48;
/// Rough size of one sharp (quality 95) tile, for budgeting a sharpening burst.
const SHARP_TILE_BYTES: f64 = 16_000.0;
/// At most this much link time is spent on one sharpening burst. The next real change
/// has to wait for it, so on a slow link it must stay small: a 48-tile burst at full
/// quality is several hundred KB, which on a slow connection blocked the viewer's
/// clicks and typing from showing for minutes.
const SHARPEN_BUDGET_SECONDS: f64 = 0.25;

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

    /// Returns `Some(new level)` when it should change. `moving` says whether the screen
    /// changed in the last moment.
    ///
    /// Quality only ever drops while the screen is actually moving and the link is behind,
    /// and climbs back whenever the link shows headroom. The drop and rise thresholds
    /// leave a gap between them, so the level does not flap between sharp and soft.
    fn decide(&mut self, stats: LinkStats, moving: bool) -> Option<usize> {
        let now = Instant::now();
        if now.duration_since(self.checked) < Duration::from_millis(150) {
            return None;
        }
        self.checked = now;
        let since = now.duration_since(self.changed);
        if stats.bandwidth <= 0.0 {
            return None;
        }
        // Seconds of screen data not yet delivered, and seconds one update takes.
        let backlog = (stats.queued_bulk as f64 + stats.in_flight as f64) / stats.bandwidth;
        let per_frame = self.frame_bytes / stats.bandwidth;
        let last = LEVELS.len() - 1;
        let next = if moving && (backlog > 1.5 || per_frame > 0.8) && self.level < last {
            // A long way behind: drop two steps at once to catch up fast.
            (self.level + 2).min(last)
        } else if moving
            && (backlog > 0.5 || per_frame > 0.25)
            && self.level < last
            && since > Duration::from_millis(250)
        {
            self.level + 1
        } else if backlog < 0.1
            && per_frame < 0.1
            && self.level > 0
            && since > Duration::from_millis(1500)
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

/// Why [`capture_loop`] stopped.
#[derive(Debug, PartialEq, Eq)]
enum CaptureEnd {
    /// The session is over (or ended itself after the idle limit).
    Over,
    /// The connection stopped delivering ([`STUCK_LIMIT`]): drop it, so the viewer
    /// reconnects on a fresh one.
    Stuck,
}

#[allow(clippy::too_many_arguments)]
fn capture_loop(
    sender: &Sender,
    drawn: &AtomicU64,
    over: &AtomicBool,
    farewell: &AtomicBool,
    viewer: &[u8; 32],
    monitors: &[screen::Monitor],
    choice: &AtomicU8,
    activity: &AtomicU64,
) -> Result<CaptureEnd> {
    let mut previous: Option<screen::Image> = None;
    let mut sent = 0u64;
    let mut pace = Pace::new();
    let mut reported = Instant::now();
    // When tiles last actually changed, so the pace knows moving from still.
    let mut last_change = Instant::now();
    // Quality each tile was last sent at, and when it last changed.
    let mut sharpness: std::collections::HashMap<(usize, usize), (u8, Instant)> =
        std::collections::HashMap::new();
    while !over.load(Ordering::SeqCst) {
        // SAFETY: no preconditions.
        let now = unsafe { GetTickCount64() };
        if now.saturating_sub(activity.load(Ordering::Relaxed)) > IDLE_SESSION_TIMEOUT_MS {
            let _ = post(
                sender,
                HostMessage::Notice("Disconnected: no activity for a while.".into()),
            );
            // Deliberate, so the viewer must not reconnect by itself -- and is not let
            // back in if it tries anyway because the goodbye got lost.
            let _ = post(sender, HostMessage::Ended);
            remember_deliberate_end(viewer);
            farewell.store(true, Ordering::SeqCst);
            break;
        }
        let busy = now.saturating_sub(LAST_REMOTE_INPUT.load(Ordering::Relaxed)) < BUSY_FOR_MS;
        thread::sleep(if busy { BUSY_TICK } else { IDLE_TICK });
        let stats = sender.stats();
        if stats.ack_wait >= STUCK_LIMIT {
            return Ok(CaptureEnd::Stuck);
        }
        let moving = last_change.elapsed() < Duration::from_millis(500);
        // A level change needs no repaint of its own: tiles that keep changing pick up
        // the new quality by themselves, and the sharpening repaints whatever goes still.
        // Not forcing a full-screen resend here is what keeps quality changes invisible.
        let _ = pace.decide(stats, moving);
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
        // 0 = the whole desktop; otherwise a specific monitor, 1-indexed to match the
        // order the viewer was told about in `HostMessage::Monitors`.
        let region = match usize::from(choice.load(Ordering::Relaxed)) {
            0 => None,
            n => monitors.get(n - 1).copied(),
        };
        let Ok(full) = screen::capture(false, region) else {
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
        // A different size (a fresh connection, or the viewer switching monitors) means
        // every stale sharpening entry is for tiles that may not even exist any more.
        if previous
            .as_ref()
            .is_none_or(|p| p.width != now.width || p.height != now.height)
        {
            sharpness.clear();
        }
        let changed = screen::changed_tiles(previous.as_ref(), &now);
        if !changed.is_empty() {
            last_change = Instant::now();
        }
        let frame = if changed.is_empty() {
            // Nothing moved: while the link is idle, resend blurry parts sharply.
            let idle = stats.queued_bulk == 0
                && (stats.bandwidth <= 0.0 || stats.in_flight as f64 / stats.bandwidth < 0.05);
            // Only as many sharp tiles as the link carries in a quarter second, so the
            // next real change never waits long behind a sharpening burst.
            let budget = if stats.bandwidth > 0.0 {
                ((stats.bandwidth * SHARPEN_BUDGET_SECONDS / SHARP_TILE_BYTES) as usize)
                    .clamp(1, SHARPEN_PER_FRAME)
            } else {
                4
            };
            let blurry: Vec<(usize, usize)> = sharpness
                .iter()
                .filter(|(_, (q, at))| *q < SHARP_QUALITY && at.elapsed() > SETTLE)
                .map(|(tile, _)| *tile)
                .take(budget)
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
            // While the screen is moving, never put a picture on the wire that would take
            // long to arrive: if this one would, drop a quality step and re-encode the
            // same changed area smaller instead. `previous` is kept on purpose, so only
            // what changed is resent; forcing a whole-screen repaint here turned every
            // small change on a slow link into a full-screen frame that took minutes.
            if moving
                && stats.bandwidth > 0.0
                && frame.len() as f64 / stats.bandwidth > 0.8
                && pace.level + 1 < LEVELS.len()
            {
                pace.level += 1;
                pace.changed = Instant::now();
                continue;
            }
            if post(sender, HostMessage::Frame(frame)).is_err() {
                break;
            }
            sent += 1;
        }
        previous = Some(now);
    }
    if farewell.load(Ordering::SeqCst) {
        // The goodbye was queued by whoever ended the session; let it leave before the
        // connection closes.
        flush(sender);
    }
    Ok(CaptureEnd::Over)
}

/// Sends the pointer position and shape on their own, about 60 times a second, so the
/// pointer moves smoothly even when screen updates are slow.
fn cursor_loop(sender: &Sender, over: &AtomicBool) {
    let mut last = None;
    let mut shapes = HashSet::new();
    let mut shape = 0usize;
    while !over.load(Ordering::SeqCst) {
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
}

impl Media {
    fn new(sender: Sender) -> Self {
        let mut media = Self {
            sender,
            sound: None,
            mic: None,
            mic_unavailable: false,
        };
        media.set_sound(true);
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

    fn message(&mut self, message: ViewerMessage) {
        match message {
            ViewerMessage::WantSound(on) => self.set_sound(on),
            ViewerMessage::Mic(packet) => self.mic(&packet),
            // Intercepted in `input_loop` before it reaches here.
            ViewerMessage::Input(_)
            | ViewerMessage::Clipboard(_)
            | ViewerMessage::SelectMonitor(_)
            | ViewerMessage::FileOffer { .. }
            | ViewerMessage::FileChunk(_)
            | ViewerMessage::FileDone => {}
        }
    }
}

fn input_loop(
    mut receiver: Receiver,
    drawn: &AtomicU64,
    mut media: Media,
    over: &AtomicBool,
    id: u64,
    monitor_choice: &AtomicU8,
    activity: &AtomicU64,
) -> Result<()> {
    let mut held = Held::default();
    let mut incoming_file: Option<IncomingFile> = None;
    let result = loop {
        let message = match receiver
            .receive()
            .and_then(|(_, m)| ViewerMessage::decode(&m))
        {
            Ok(message) => message,
            Err(error) => break Err(error),
        };
        // Anything but the keepalive ping and frame acknowledgements counts as the
        // viewer actually doing something.
        if !matches!(
            message,
            ViewerMessage::Input(Input::Ping | Input::FrameDone)
        ) {
            // SAFETY: no preconditions.
            activity.store(unsafe { GetTickCount64() }, Ordering::Relaxed);
        }
        let input = match message {
            ViewerMessage::Input(input) => input,
            // Treated like input: only the viewer in control may change what is on the
            // clipboard here, or save a file here at all.
            ViewerMessage::Clipboard(text) => {
                if *CONTROLLER.lock().unwrap() == Some(id) {
                    crate::clipboard::write_text(&text);
                }
                continue;
            }
            // Only affects this viewer's own picture, so no control check is needed.
            ViewerMessage::SelectMonitor(choice) => {
                monitor_choice.store(choice, Ordering::Relaxed);
                continue;
            }
            ViewerMessage::FileOffer { name, size } => {
                let allowed = *CONTROLLER.lock().unwrap() == Some(id)
                    && size <= MAX_INCOMING_FILE
                    && ask_file_consent(&name, size);
                incoming_file = allowed
                    .then(|| create_incoming_file(&name))
                    .and_then(Result::ok)
                    .map(|file| IncomingFile {
                        file,
                        expected: size,
                        written: 0,
                    });
                let _ = post(
                    &media.sender,
                    HostMessage::FileAnswer(incoming_file.is_some()),
                );
                continue;
            }
            ViewerMessage::FileChunk(bytes) => {
                if let Some(incoming) = incoming_file.as_mut() {
                    if incoming.file.write_all(&bytes).is_ok() {
                        incoming.written += bytes.len() as u64;
                    } else {
                        incoming_file = None;
                    }
                }
                continue;
            }
            ViewerMessage::FileDone => {
                if let Some(incoming) = incoming_file.take() {
                    let ok = incoming.written == incoming.expected;
                    let _ = post(&media.sender, HostMessage::FileResult(ok));
                }
                continue;
            }
            other => {
                media.message(other);
                continue;
            }
        };
        // Once the session is over nothing more is acted on, but reading goes on until the
        // viewer hangs up (or this side closes), so a goodbye is never cut off.
        if over.load(Ordering::SeqCst) {
            held.release();
            continue;
        }
        if matches!(input, Input::FrameDone) {
            drawn.fetch_add(1, Ordering::SeqCst);
            continue;
        }
        // View-only unless the person at this computer gave this viewer control; checked
        // on every message, since control can be switched mid-session.
        if *CONTROLLER.lock().unwrap() != Some(id) {
            held.release();
            continue;
        }
        // SAFETY: no preconditions.
        let now = unsafe { GetTickCount64() };
        if !matches!(input, Input::Ping) {
            LAST_REMOTE_INPUT.store(now, Ordering::Relaxed);
        }
        let local_active =
            now.saturating_sub(LAST_LOCAL_INPUT.load(Ordering::SeqCst)) < LOCAL_PRIORITY_MS;
        match input {
            Input::FrameDone => unreachable!(),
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
    }
    CallNextHookEx(ptr::null_mut(), code, wparam, lparam)
}

unsafe extern "system" fn keyboard_hook(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    if code >= 0 {
        let event = &*(lparam as *const KBDLLHOOKSTRUCT);
        let injected = event.flags & LLKHF_INJECTED != 0;
        if !injected {
            LAST_LOCAL_INPUT.store(GetTickCount64(), Ordering::SeqCst);
        }
        let down = matches!(wparam as u32, WM_KEYDOWN | WM_SYSKEYDOWN);
        // High bit set: the key is down right now, as far as Windows is concerned.
        let os_agrees = || GetAsyncKeyState(0x11) < 0 && GetAsyncKeyState(0x10) < 0;
        let action = EMERGENCY_KEYS.lock().map_or(KeyAction::Pass, |mut keys| {
            keys.on_key(event.vkCode, down, injected, os_agrees)
        });
        match action {
            KeyAction::Pass => {}
            KeyAction::Fire => {
                PostMessageW(
                    MONITOR_WINDOW.load(Ordering::SeqCst) as HWND,
                    WM_EMERGENCY,
                    0,
                    0,
                );
                return 1;
            }
            KeyAction::Swallow => return 1,
        }
    }
    CallNextHookEx(ptr::null_mut(), code, wparam, lparam)
}

/// Watches this computer's own mouse and keyboard, for the whole time Sky Bridge runs, so
/// remote input can be overridden the moment a local person touches either one, and
/// listens for Ctrl+Shift+F12 on the real keyboard as a way to end every current session
/// without touching the main window. It has no window of its own: the main window is the visible part of a
/// session (see [`crate::ui`]), and its own "A remote session is active" status, shown
/// there as soon as anyone connects, is the identifiable indicator; the Disconnect
/// control there is how it is ended by hand. Not tied to any one session: several
/// viewers can be connected at once, and this keeps running for all of them.
fn session_monitor(ready: mpsc::Sender<bool>) {
    let class = wide("SkyBridgeSessionMonitor");
    // SAFETY: the class name outlives the window, which in turn outlives the program.
    unsafe {
        let instance = GetModuleHandleW(ptr::null());
        let mut definition: WNDCLASSW = std::mem::zeroed();
        definition.lpfnWndProc = Some(monitor_proc);
        definition.hInstance = instance;
        definition.lpszClassName = class.as_ptr();
        RegisterClassW(&definition);
        // HWND_MESSAGE: never shown, never shows up in a screen share or Alt+Tab.
        let window = CreateWindowExW(
            0,
            class.as_ptr(),
            ptr::null(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            ptr::null_mut(),
            instance,
            ptr::null(),
        );
        if window.is_null() {
            let _ = ready.send(false);
            return;
        }
        MONITOR_WINDOW.store(window as isize, Ordering::SeqCst);
        crate::clipboard::watch(window);
        let mouse = SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_hook), instance, 0);
        let keyboard = SetWindowsHookExW(WH_KEYBOARD_LL, Some(keyboard_hook), instance, 0);
        // Without the hooks local priority cannot be guaranteed, so no session may start.
        let hooked = !mouse.is_null() && !keyboard.is_null();
        MONITOR_READY.store(hooked, Ordering::SeqCst);
        let _ = ready.send(hooked);
        let mut message: MSG = std::mem::zeroed();
        while GetMessageW(&mut message, ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
}

unsafe extern "system" fn monitor_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_EMERGENCY => {
            emergency_disconnect();
            0
        }
        WM_CLIPBOARDUPDATE => {
            if let Some(text) = crate::clipboard::changed_locally() {
                broadcast_clipboard(text);
            }
            0
        }
        _ => DefWindowProcW(window, message, wparam, lparam),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `SESSIONS` and `CONTROLLER` are process-wide, so the tests that fill them must not
    /// run at the same time.
    static SHARED_STATE: Mutex<()> = Mutex::new(());

    fn exclusive() -> std::sync::MutexGuard<'static, ()> {
        SHARED_STATE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Installs cleanly, and keeps running for the program's whole life (it is no longer
    /// tied to any one session, since several can be active at once).
    #[test]
    fn session_monitor_installs_hooks() {
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || session_monitor(tx));
        assert_eq!(rx.recv(), Ok(true), "the hooks must install");
        assert!(MONITOR_READY.load(Ordering::SeqCst));
    }

    fn entry(id: u64, over: &Arc<AtomicBool>) -> SessionEntry {
        keyed_entry(id, over, [0; 32])
    }

    fn keyed_entry(id: u64, over: &Arc<AtomicBool>, viewer: [u8; 32]) -> SessionEntry {
        SessionEntry {
            id,
            over: over.clone(),
            farewell: Arc::new(AtomicBool::new(false)),
            viewer,
            sender: None,
        }
    }

    /// The Disconnect button and the hotkey both end every connected viewer, not just one.
    #[test]
    fn request_disconnect_flips_every_registered_session() {
        let _guard = exclusive();
        let (a, b) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        SESSIONS
            .lock()
            .unwrap()
            .extend([entry(1, &a), entry(2, &b)]);
        request_disconnect();
        assert!(a.load(Ordering::SeqCst));
        assert!(b.load(Ordering::SeqCst));
        SESSIONS.lock().unwrap().clear();
    }

    /// Deliberate ends (the hotkey, Disconnect) are marked as such, so the viewer is told
    /// not to reconnect by itself.
    #[test]
    fn deliberate_disconnects_tell_the_viewer_not_to_reconnect() {
        let _guard = exclusive();
        let over = Arc::new(AtomicBool::new(false));
        let session = entry(1, &over);
        let farewell = session.farewell.clone();
        SESSIONS.lock().unwrap().push(session);
        request_disconnect();
        assert!(over.load(Ordering::SeqCst));
        assert!(farewell.load(Ordering::SeqCst));
        SESSIONS.lock().unwrap().clear();
    }

    /// A viewer reconnecting after a network drop retires its own dead session at once,
    /// so it never has two sessions; other viewers are untouched.
    #[test]
    fn a_reconnecting_viewer_replaces_only_its_own_old_session() {
        let _guard = exclusive();
        let (mine, theirs) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        SESSIONS.lock().unwrap().extend([
            keyed_entry(1, &mine, [1; 32]),
            keyed_entry(2, &theirs, [2; 32]),
        ]);
        retire_sessions_of(&[1; 32]);
        assert!(mine.load(Ordering::SeqCst));
        assert!(!theirs.load(Ordering::SeqCst));
        SESSIONS.lock().unwrap().clear();
    }

    /// The goodbye really reaches the viewer before the connection closes, which is what
    /// stops it from reconnecting after the emergency hotkey.
    #[test]
    fn the_goodbye_arrives_before_the_connection_closes() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let host = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            channel::host_handshake(stream, &Identity::generate(), &[3; 32]).unwrap()
        });
        let (_viewer_tx, mut viewer_rx) = channel::viewer_handshake(
            TcpStream::connect(address).unwrap(),
            &Identity::generate(),
            &[3; 32],
        )
        .unwrap();
        let (sender, _host_rx, _) = host.join().unwrap();
        let over = Arc::new(AtomicBool::new(false));
        let mut session = entry(9, &over);
        session.sender = Some(sender.clone());
        session.end_on_purpose();
        // What the capture loop and session_body do on the way out.
        flush(&sender);
        sender.shutdown();
        let (_, data) = viewer_rx.receive().unwrap();
        assert_eq!(HostMessage::decode(&data).unwrap(), HostMessage::Ended);
    }

    /// The whole deliberate-end path of a real session: the viewer gets the goodbye, and
    /// the connection is closed even if the viewer never hangs up by itself.
    #[test]
    fn a_deliberate_end_reaches_the_viewer_and_closes_the_connection() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let host = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let watcher = stream.try_clone().unwrap();
            let (sender, receiver, _) =
                channel::host_handshake(stream, &Identity::generate(), &[3; 32]).unwrap();
            (sender, receiver, watcher)
        });
        let (viewer_tx, mut viewer_rx) = channel::viewer_handshake(
            TcpStream::connect(address).unwrap(),
            &Identity::generate(),
            &[3; 32],
        )
        .unwrap();
        let (sender, receiver, watcher) = host.join().unwrap();
        let over = Arc::new(AtomicBool::new(false));
        let farewell = Arc::new(AtomicBool::new(false));
        let (o, f, s) = (over.clone(), farewell.clone(), sender.clone());
        let session =
            thread::spawn(move || session_body(&s, receiver, &watcher, &o, &f, 77, &[0; 32]));
        // A viewer that keeps talking (pings) and never hangs up on its own.
        let pinging = viewer_tx.clone();
        thread::spawn(move || loop {
            let ping = ViewerMessage::Input(Input::Ping);
            if pinging.send(ping.lane(), ping.encode()).is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(100));
        });
        thread::sleep(Duration::from_millis(800));
        let mut session_entry = entry(77, &over);
        session_entry.farewell = farewell.clone();
        session_entry.sender = Some(sender);
        let ended_at = Instant::now();
        session_entry.end_on_purpose();
        let mut got_goodbye = false;
        let closed = loop {
            match viewer_rx.receive() {
                Ok((_, data)) => {
                    if HostMessage::decode(&data).ok() == Some(HostMessage::Ended) {
                        got_goodbye = true;
                    }
                }
                Err(_) => break ended_at.elapsed(),
            }
            assert!(
                ended_at.elapsed() < Duration::from_secs(10),
                "connection never closed"
            );
        };
        assert!(got_goodbye, "the viewer must get the goodbye");
        assert!(
            closed < GOODBYE_GRACE + Duration::from_secs(2),
            "{closed:?}"
        );
        session.join().unwrap().unwrap();
    }

    /// The emergency message ends every active session (the keyboard hook posts it when
    /// the combination is pressed on the real keyboard; see the tests below).
    #[test]
    fn the_emergency_ends_every_session() {
        let _guard = exclusive();
        let flag = Arc::new(AtomicBool::new(false));
        SESSIONS.lock().unwrap().push(entry(1, &flag));
        // SAFETY: for WM_EMERGENCY, monitor_proc only calls emergency_disconnect(); it
        // does not touch `window` or `lparam`.
        unsafe { monitor_proc(ptr::null_mut(), WM_EMERGENCY, 0, 0) };
        assert!(
            flag.load(Ordering::SeqCst),
            "the hotkey must end every session"
        );
        SESSIONS.lock().unwrap().clear();
        ENDED_ON_PURPOSE.lock().unwrap().clear();
    }

    const CTRL: u32 = 0xA2;
    const RIGHT_CTRL: u32 = 0xA3;
    const SHIFT: u32 = 0xA0;
    const RIGHT_SHIFT: u32 = 0xA1;
    const ALT: u32 = 0xA4;
    const KEY_O: u32 = 0x4F;

    /// Feeds key events (vk, down, injected) to a fresh detector, Windows agreeing that
    /// Ctrl and Shift are down; returns what it said about each.
    fn keys(events: &[(u32, bool, bool)]) -> Vec<KeyAction> {
        let mut detector = EmergencyKeys::default();
        events
            .iter()
            .map(|&(vk, down, injected)| detector.on_key(vk, down, injected, || true))
            .collect()
    }

    #[test]
    fn ctrl_shift_f12_on_the_real_keyboard_fires_once_per_press() {
        use KeyAction::*;
        let actions = keys(&[
            (CTRL, true, false),
            (SHIFT, true, false),
            (VK_F12, true, false),
            (VK_F12, true, false), // auto-repeat while held
            (VK_F12, false, false),
            (VK_F12, true, false), // a second press fires again
            (VK_F12, false, false),
        ]);
        assert_eq!(actions, [Pass, Pass, Fire, Swallow, Swallow, Fire, Swallow]);
        // Right-hand Ctrl and Shift count the same.
        let actions = keys(&[
            (RIGHT_CTRL, true, false),
            (RIGHT_SHIFT, true, false),
            (VK_F12, true, false),
        ]);
        assert_eq!(actions[2], Fire);
    }

    /// Anything typed by software -- in particular everything a viewer types, which this
    /// computer injects -- never fires it, in any mix with real keys, and passes through.
    #[test]
    fn injected_keys_never_fire_the_emergency() {
        use KeyAction::*;
        let all_injected = keys(&[
            (CTRL, true, true),
            (SHIFT, true, true),
            (VK_F12, true, true),
        ]);
        assert_eq!(all_injected, [Pass, Pass, Pass]);
        let injected_f12 = keys(&[
            (CTRL, true, false),
            (SHIFT, true, false),
            (VK_F12, true, true),
        ]);
        assert_eq!(injected_f12[2], Pass);
        let injected_modifiers = keys(&[
            (CTRL, true, true),
            (SHIFT, true, true),
            (VK_F12, true, false),
        ]);
        assert_eq!(injected_modifiers[2], Pass);
    }

    /// Ctrl+O and every other combination are left alone: only the exact combination
    /// fires, and nothing else is ever held back.
    #[test]
    fn only_the_exact_combination_fires() {
        use KeyAction::*;
        assert_eq!(
            keys(&[(CTRL, true, false), (KEY_O, true, false)]),
            [Pass, Pass]
        );
        assert_eq!(
            keys(&[
                (CTRL, true, false),
                (SHIFT, true, false),
                (KEY_O, true, false)
            ]),
            [Pass, Pass, Pass]
        );
        assert_eq!(keys(&[(CTRL, true, false), (VK_F12, true, false)])[1], Pass);
        assert_eq!(
            keys(&[(SHIFT, true, false), (VK_F12, true, false)])[1],
            Pass
        );
        assert_eq!(
            keys(&[(VK_F12, true, false), (VK_F12, false, false)]),
            [Pass, Pass]
        );
        assert_eq!(
            keys(&[
                (CTRL, true, false),
                (SHIFT, true, false),
                (ALT, true, false),
                (VK_F12, true, false)
            ])[3],
            Pass
        );
        // Released modifiers no longer count.
        assert_eq!(
            keys(&[
                (CTRL, true, false),
                (SHIFT, true, false),
                (SHIFT, false, false),
                (VK_F12, true, false)
            ])[3],
            Pass
        );
    }

    /// A modifier whose release the hook never saw (the secure desktop of Ctrl+Alt+Del,
    /// say) cannot make a plain F12 fire: Windows' own view must agree.
    #[test]
    fn a_missed_release_cannot_fire_it() {
        let mut detector = EmergencyKeys::default();
        detector.on_key(CTRL, true, false, || false);
        detector.on_key(SHIFT, true, false, || false);
        assert_eq!(
            detector.on_key(VK_F12, true, false, || false),
            KeyAction::Pass
        );
    }

    /// The real hook, as Windows calls it: an injected Ctrl+Shift+F12 is passed on to the
    /// next hook (to the program in front) and ends nothing.
    #[test]
    fn the_hook_passes_injected_ctrl_shift_f12_on() {
        let _guard = exclusive();
        let flag = Arc::new(AtomicBool::new(false));
        SESSIONS.lock().unwrap().push(entry(5, &flag));
        for vk in [CTRL, SHIFT, VK_F12] {
            let event = KBDLLHOOKSTRUCT {
                vkCode: vk,
                scanCode: 0,
                flags: LLKHF_INJECTED,
                time: 0,
                dwExtraInfo: 0,
            };
            // SAFETY: a valid KBDLLHOOKSTRUCT for the duration of the call.
            let result =
                unsafe { keyboard_hook(0, WM_KEYDOWN as WPARAM, ptr::from_ref(&event) as LPARAM) };
            assert_ne!(result, 1, "an injected key must never be held back");
        }
        assert!(!flag.load(Ordering::SeqCst));
        SESSIONS.lock().unwrap().clear();
    }

    /// After a deliberate end, a viewer reconnecting by itself is turned away until someone
    /// there connects by hand; other viewers, and ordinary reconnects after a network
    /// drop, are not affected.
    #[test]
    fn automatic_reconnects_are_refused_after_a_deliberate_end() {
        use channel::Attempt::*;
        let _guard = exclusive();
        ENDED_ON_PURPOSE.lock().unwrap().clear();
        let (one, two) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        // A network drop: the viewer's old session is retired, not ended on purpose.
        SESSIONS.lock().unwrap().push(keyed_entry(1, &one, [1; 32]));
        retire_sessions_of(&[1; 32]);
        assert!(may_connect(&[1; 32], Automatic));
        SESSIONS.lock().unwrap().clear();
        // The emergency hotkey (or Disconnect): automatic reconnects stop.
        SESSIONS.lock().unwrap().push(keyed_entry(2, &two, [2; 32]));
        request_disconnect();
        SESSIONS.lock().unwrap().clear();
        assert!(!may_connect(&[2; 32], Automatic));
        assert!(!may_connect(&[2; 32], Automatic), "and keeps stopping them");
        assert!(
            may_connect(&[3; 32], Automatic),
            "other viewers are unaffected"
        );
        // Clicking Connect there is let in, and lifts the block.
        assert!(may_connect(&[2; 32], Manual));
        assert!(may_connect(&[2; 32], Automatic));
        ENDED_ON_PURPOSE.lock().unwrap().clear();
    }

    /// A real session whose viewer stops acknowledging (its network path went dead): the
    /// host gives up after about STUCK_LIMIT, and the viewer's side is reset straight away
    /// rather than closed politely behind the stuck data.
    #[test]
    fn a_stuck_connection_is_dropped_after_the_limit() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let host = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let watcher = stream.try_clone().unwrap();
            let (sender, receiver, _) =
                channel::host_handshake(stream, &Identity::generate(), &[3; 32]).unwrap();
            (sender, receiver, watcher)
        });
        let (viewer_tx, viewer_rx) = channel::viewer_handshake(
            TcpStream::connect(address).unwrap(),
            &Identity::generate(),
            &[3; 32],
        )
        .unwrap();
        let (sender, receiver, watcher) = host.join().unwrap();
        let over = Arc::new(AtomicBool::new(false));
        let farewell = Arc::new(AtomicBool::new(false));
        let (o, f, s) = (over.clone(), farewell.clone(), sender.clone());
        let started = Instant::now();
        let session =
            thread::spawn(move || session_body(&s, receiver, &watcher, &o, &f, 78, &[0; 32]));
        // The viewer keeps pinging (so the host's silence limit is not what ends it) but
        // reads nothing, so it acknowledges none of the screen.
        thread::spawn(move || loop {
            let ping = ViewerMessage::Input(Input::Ping);
            if viewer_tx.send(ping.lane(), ping.encode()).is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(200));
        });
        session.join().unwrap().unwrap();
        let took = started.elapsed();
        assert!(took >= STUCK_LIMIT, "{took:?}");
        assert!(took < STUCK_LIMIT + Duration::from_secs(3), "{took:?}");
        assert!(
            !farewell.load(Ordering::SeqCst),
            "not a deliberate end: no goodbye"
        );
        drop(viewer_rx);
    }

    /// Too many wrong passwords never change the password; they only make this computer
    /// stop answering for a while.
    #[test]
    fn lockout_is_temporary() {
        assert!(!is_locked_out());
        LOCKED_UNTIL.store(now_ms() + 50, Ordering::SeqCst);
        assert!(is_locked_out());
        thread::sleep(Duration::from_millis(80));
        assert!(!is_locked_out());
    }

    /// Broadcasting never panics when a registered session has no sender (as in these
    /// tests); in production every real session always has one.
    #[test]
    fn broadcast_clipboard_skips_senderless_sessions() {
        let _guard = exclusive();
        let over = Arc::new(AtomicBool::new(false));
        SESSIONS.lock().unwrap().push(entry(20, &over));
        broadcast_clipboard("copied".into());
        SESSIONS.lock().unwrap().clear();
    }

    fn link(bandwidth: f64, queued_bulk: usize) -> LinkStats {
        LinkStats {
            bandwidth,
            queued_bulk,
            ..Default::default()
        }
    }

    /// Rewinds the pace's cooldowns so a test does not have to sleep through them.
    fn ready(pace: &mut Pace) {
        pace.checked -= Duration::from_secs(5);
        pace.changed -= Duration::from_secs(5);
    }

    /// The picture is never resized by the ladder: every step keeps full resolution, so
    /// the viewer never sees the screen jump between sizes.
    #[test]
    fn levels_never_change_the_resolution() {
        assert!(LEVELS.iter().all(|&(_, percent)| percent == 100));
    }

    /// Quality only drops while the screen is actually moving: a slow link alone must not
    /// blur a screen nobody is changing.
    #[test]
    fn pace_drops_only_while_moving() {
        let mut pace = Pace::new();
        pace.frame_bytes = 100_000.0; // a second per frame on this link
        ready(&mut pace);
        assert_eq!(pace.decide(link(100_000.0, 0), false), None);
        ready(&mut pace);
        let dropped = pace.decide(link(100_000.0, 0), true);
        assert!(dropped.is_some_and(|level| level > 0), "{dropped:?}");
    }

    /// With headroom on the link, quality climbs back towards the top step by step.
    #[test]
    fn pace_recovers_quality_with_headroom() {
        let mut pace = Pace::new();
        pace.level = 3;
        pace.frame_bytes = 10_000.0;
        ready(&mut pace);
        assert_eq!(pace.decide(link(1_000_000.0, 0), false), Some(2));
    }

    /// Far behind, the pace falls fast but never past the last step.
    #[test]
    fn pace_heavy_drop_stays_in_range() {
        let mut pace = Pace::new();
        pace.level = LEVELS.len() - 2;
        pace.frame_bytes = 500_000.0;
        ready(&mut pace);
        assert_eq!(
            pace.decide(link(100_000.0, 400_000), true),
            Some(LEVELS.len() - 1)
        );
    }
}
