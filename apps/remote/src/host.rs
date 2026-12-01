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
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc,
    },
    thread,
    time::Duration,
};

use anyhow::{anyhow, Result};
use harbor_crypto::Identity;
use harbor_link::{
    channel::{self, Receiver, Sender},
    client::{self, Incoming},
    input::{Input, MAX_INPUT_MESSAGE},
    password,
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, WPARAM},
    System::{LibraryLoader::GetModuleHandleW, SystemInformation::GetTickCount64},
    UI::{
        Input::KeyboardAndMouse::{
            RegisterHotKey, SendInput, UnregisterHotKey, INPUT, INPUT_0, INPUT_KEYBOARD,
            INPUT_MOUSE, KEYBDINPUT, KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_SCANCODE,
            MOD_ALT, MOD_CONTROL, MOUSEEVENTF_ABSOLUTE, MOUSEEVENTF_HWHEEL, MOUSEEVENTF_LEFTDOWN,
            MOUSEEVENTF_LEFTUP, MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_MIDDLEUP, MOUSEEVENTF_MOVE,
            MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_RIGHTUP, MOUSEEVENTF_WHEEL, MOUSEINPUT, VK_F12,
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
const FRAMES_IN_FLIGHT: u64 = 2;
/// Wrong passwords in a row before a new password is generated.
const MAX_FAILURES: u32 = 5;
const BUTTON_ID: usize = 1;
const TIMER_ID: usize = 1;
const HOTKEY_ID: i32 = 1;

static LAST_LOCAL_INPUT: AtomicU64 = AtomicU64::new(0);
static SESSION_OVER: AtomicBool = AtomicBool::new(false);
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
    if !ask_consent(&peer) {
        let _ = sender.send(b"N");
        channel::close(&watcher);
        return Err(anyhow!("you declined a connection from {peer}"));
    }
    shared.update(|v| v.notice.clear());
    session(sender, receiver, watcher, &peer)
}

fn ask_consent(peer: &str) -> bool {
    let text = wide(&format!(
        "Someone connecting from {peer} wants to see your screen and control your mouse and keyboard.\n\n\
         Only allow this if you are expecting it.\n\nAllow?"
    ));
    let title = wide("Harbor: remote access request");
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

fn session(sender: Sender, receiver: Receiver, stream: TcpStream, peer: &str) -> Result<()> {
    SESSION_OVER.store(false, Ordering::SeqCst);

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

    sender.send(b"Y")?;
    let drawn = Arc::new(AtomicU64::new(0));
    let input_drawn = drawn.clone();
    let input_stream = stream.try_clone()?;
    let input = thread::spawn(move || {
        let result = input_loop(receiver, &input_drawn);
        SESSION_OVER.store(true, Ordering::SeqCst);
        channel::close(&input_stream);
        result
    });

    let result = capture_loop(&sender, &drawn);
    SESSION_OVER.store(true, Ordering::SeqCst);
    channel::close(&stream);
    let _ = input.join();
    let _ = indicator.join();
    result
}

fn capture_loop(sender: &Sender, drawn: &AtomicU64) -> Result<()> {
    let mut previous: Option<screen::Image> = None;
    let mut sent = 0u64;
    while !SESSION_OVER.load(Ordering::SeqCst) {
        thread::sleep(Duration::from_millis(33));
        if sent.saturating_sub(drawn.load(Ordering::SeqCst)) >= FRAMES_IN_FLIGHT {
            continue;
        }
        let Ok(now) = screen::capture() else {
            continue;
        };
        if let Some(frame) = screen::encode_changes(previous.as_ref(), &now)? {
            if sender.send(&frame).is_err() {
                break;
            }
            sent += 1;
            previous = Some(now);
        }
    }
    Ok(())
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

fn input_loop(mut receiver: Receiver, drawn: &AtomicU64) -> Result<()> {
    let mut held = Held::default();
    let result = loop {
        let input = match receiver
            .receive(MAX_INPUT_MESSAGE)
            .and_then(|m| Input::decode(&m))
        {
            Ok(input) => input,
            Err(error) => break Err(error),
        };
        if SESSION_OVER.load(Ordering::SeqCst) {
            break Ok(());
        }
        // SAFETY: no preconditions.
        let now = unsafe { GetTickCount64() };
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
                send_mouse(
                    x.into(),
                    y.into(),
                    0,
                    MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE,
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
        if event.flags & LLMHF_INJECTED == 0 {
            LAST_LOCAL_INPUT.store(GetTickCount64(), Ordering::SeqCst);
        }
    }
    CallNextHookEx(ptr::null_mut(), code, wparam, lparam)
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

unsafe extern "system" fn indicator_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_COMMAND if wparam & 0xffff == BUTTON_ID => {
            SESSION_OVER.store(true, Ordering::SeqCst);
            0
        }
        WM_CLOSE | WM_HOTKEY => {
            SESSION_OVER.store(true, Ordering::SeqCst);
            0
        }
        WM_TIMER => {
            if SESSION_OVER.load(Ordering::SeqCst) {
                DestroyWindow(window);
            } else {
                // Keep the indicator on screen and on top.
                SetWindowPos(
                    window,
                    HWND_TOPMOST,
                    20,
                    20,
                    0,
                    0,
                    SWP_NOSIZE | SWP_NOACTIVATE | SWP_SHOWWINDOW,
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

/// The on-screen "session active" window. Runs until the session is over, then closes
/// the connection (which also stops the capture and input threads).
fn indicator(stream: TcpStream, ready: mpsc::Sender<bool>, who: &str) {
    let class = wide("HarborIndicator");
    let title = wide(&format!("Harbor: remote session ACTIVE - {who}"));
    let label = wide("Disconnect now  (Ctrl+Alt+F12)");
    let button = wide("BUTTON");
    // SAFETY: strings outlive the window, hooks are removed on this same thread.
    unsafe {
        let instance = GetModuleHandleW(ptr::null());
        let mut definition: WNDCLASSW = std::mem::zeroed();
        definition.lpfnWndProc = Some(indicator_proc);
        definition.hInstance = instance;
        definition.lpszClassName = class.as_ptr();
        definition.hbrBackground = 6 as _; // COLOR_WINDOW + 1
        definition.hCursor = LoadCursorW(ptr::null_mut(), IDC_ARROW);
        RegisterClassW(&definition);
        let window = CreateWindowExW(
            WS_EX_TOPMOST,
            class.as_ptr(),
            title.as_ptr(),
            WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
            20,
            20,
            460,
            110,
            ptr::null_mut(),
            ptr::null_mut(),
            instance,
            ptr::null(),
        );
        if window.is_null() {
            let _ = ready.send(false);
            return;
        }
        CreateWindowExW(
            0,
            button.as_ptr(),
            label.as_ptr(),
            WS_CHILD | WS_VISIBLE,
            20,
            14,
            400,
            40,
            window,
            BUTTON_ID as _,
            instance,
            ptr::null(),
        );
        SetTimer(window, TIMER_ID, 200, None);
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
        UnregisterHotKey(window, HOTKEY_ID);
        if !mouse.is_null() {
            UnhookWindowsHookEx(mouse);
        }
        if !keyboard.is_null() {
            UnhookWindowsHookEx(keyboard);
        }
    }
    channel::close(&stream);
}
