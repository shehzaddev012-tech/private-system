//! Connecting to a shared computer: show its screen, forward mouse and keyboard.
//!
//! Runs as a separate process started by the main window (`skybridge.exe view <server> <id>`,
//! password on stdin) so the window can come and go without touching the host side. Progress
//! and failures are reported to the parent as lines on stdout.

use std::{
    fs,
    io::{BufRead, Read, Write},
    path::PathBuf,
    ptr,
    sync::{
        atomic::{AtomicBool, AtomicIsize, AtomicU32, AtomicU64, AtomicU8, AtomicUsize, Ordering},
        mpsc, Mutex, OnceLock,
    },
    thread,
    time::Duration,
};

use anyhow::{anyhow, ensure, Context, Result};
use harbor_link::{
    channel, client,
    input::Input,
    password, proto,
    session::{HostMessage, ViewerMessage},
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM},
    Graphics::Gdi::*,
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Controls::{DRAWITEMSTRUCT, ODS_SELECTED},
        HiDpi::GetDpiForWindow,
        Input::KeyboardAndMouse::{
            GetKeyState, ReleaseCapture, SetCapture, SetFocus, VK_CONTROL, VK_MENU, VK_RETURN,
        },
        Shell::{DragAcceptFiles, DragFinish, DragQueryFileW, HDROP},
        WindowsAndMessaging::*,
    },
};

use crate::{
    clipboard,
    screen::{self, Image},
    store,
};

const WM_FRAME: u32 = WM_APP + 1;
const WM_ENDED: u32 = WM_APP + 2;
// Not exported by the Win32_UI_WindowsAndMessaging feature of windows-sys.
const KILL_FOCUS: u32 = 0x0008;
/// Idle sessions send a message this often so the hub does not drop them.
const KEEPALIVE: Duration = Duration::from_secs(10);

static SCREEN: Mutex<Option<Image>> = Mutex::new(None);
static OUTGOING: OnceLock<mpsc::Sender<ViewerMessage>> = OnceLock::new();
/// Remote pointer: x << 17 | y << 1 | visible.
static REMOTE_CURSOR: AtomicU64 = AtomicU64::new(0);
/// Last position this viewer asked for: x << 16 | y.
static LAST_SENT: AtomicU32 = AtomicU32::new(u32::MAX);
/// Pointer shapes received: (id, cursor handle, hot x, hot y).
static CURSORS: Mutex<Vec<(u32, isize, i32, i32)>> = Mutex::new(Vec::new());
/// Index into CURSORS of the current shape, or usize::MAX.
static CURRENT_CURSOR: AtomicUsize = AtomicUsize::new(usize::MAX);
static STATUS: Mutex<String> = Mutex::new(String::new());
/// Latest message from the other computer and when it came; shown for a while.
static NOTICE: Mutex<Option<(String, std::time::Instant)>> = Mutex::new(None);
const NOTICE_FOR: Duration = Duration::from_secs(20);
static SOUND_ON: AtomicBool = AtomicBool::new(true);
/// The microphone, once started, and the echo-canceller half it needs.
const ID_FULLSCREEN: usize = 204;
static FULLSCREEN: AtomicBool = AtomicBool::new(false);
static TOOLBAR_SHOWN: AtomicBool = AtomicBool::new(true);
static FULL_BUTTON: AtomicIsize = AtomicIsize::new(0);
/// Whether full screen was considered for the first picture yet.
static FIRST_PICTURE: AtomicBool = AtomicBool::new(true);
/// (sound button, status text) child windows of the control strip.
static TOOLBAR: OnceLock<(isize, isize)> = OnceLock::new();
/// A clean dark control strip, so the viewer looks like one piece of software.
const TB_BG: u32 = 0x0023_1E1B;
const TB_BORDER: u32 = 0x0048_3F3A;
const TB_TEXT: u32 = 0x00FF_FFFF;
const TB_MUTED: u32 = 0x00B2_AAA6;
const TB_ACCENT: u32 = 0x00ED_6F2F;
static TB_BRUSH: OnceLock<isize> = OnceLock::new();
const WM_STATUS: u32 = WM_APP + 3;
const WM_CURSOR_MOVED: u32 = WM_APP + 4;
const WM_MONITORS: u32 = WM_APP + 5;
const ID_SOUND: usize = 201;
const ID_MONITOR: usize = 205;
/// How many monitors the host told us about; the "Monitor" button is hidden until this
/// is more than one.
static MONITOR_COUNT: AtomicU8 = AtomicU8::new(0);
/// 0 = all monitors combined, else that one, 1-indexed.
static MONITOR_CHOICE: AtomicU8 = AtomicU8::new(0);
static MONITOR_BUTTON: AtomicIsize = AtomicIsize::new(0);
/// Height of the control strip above the picture, in 96-dpi pixels.
const TOOLBAR_HEIGHT: i32 = 34;

/// Reply from the host about the one file transfer that may be in progress at a time.
enum FileEvent {
    Answer(bool),
    Result(bool),
}
/// Set while a file is being offered or sent; the receiver thread forwards the host's
/// replies here so the sending thread does not have to poll.
static FILE_EVENTS: Mutex<Option<mpsc::Sender<FileEvent>>> = Mutex::new(None);
/// A clone of the real link sender, so the file-sending thread can watch how much of
/// its own data is still queued and pace itself without crowding out input.
static LINK_SENDER: OnceLock<channel::Sender> = OnceLock::new();
/// A file is already being sent; a second drop is ignored until it finishes.
static FILE_SENDING: AtomicBool = AtomicBool::new(false);
/// Refuse to even offer a file bigger than this.
const MAX_OUTGOING_FILE: u64 = 500 * 1024 * 1024;
/// Bytes read and sent per `ViewerMessage::FileChunk`.
const FILE_CHUNK_SIZE: usize = 64 * 1024;
/// Stop queueing more chunks once this many bytes of this transfer are still unsent, so
/// a large file never crowds out mouse and keyboard input on the same connection.
const FILE_BACKLOG_LIMIT: usize = 512 * 1024;

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn forward(input: Input) {
    if let Input::Move { x, y } = input {
        LAST_SENT.store(u32::from(x) << 16 | u32::from(y), Ordering::Relaxed);
    }
    send_message(ViewerMessage::Input(input));
}

fn send_message(message: ViewerMessage) {
    if let Some(queue) = OUTGOING.get() {
        let _ = queue.send(message);
    }
}

fn set_status(text: String) {
    if let Ok(mut status) = STATUS.lock() {
        *status = text;
    }
}

fn report(kind: &str, text: &str) {
    let mut out = std::io::stdout();
    let _ = writeln!(out, "{kind} {}", text.replace(char::from(10), " "));
    let _ = out.flush();
}

/// Entry point of the viewer process. Returns the exit code.
pub fn run_child(hub: &str, id_text: &str) -> i32 {
    match run(hub, id_text) {
        Ok(()) => 0,
        Err(error) => {
            report("error", &format!("{error:#}"));
            1
        }
    }
}

fn run(hub: &str, id_text: &str) -> Result<()> {
    let id = proto::parse_id(id_text).ok_or_else(|| anyhow!("the ID must be 9 digits"))?;
    let mut typed = String::new();
    std::io::stdin().lock().read_line(&mut typed)?;
    let secret = password::normalize(&typed)
        .ok_or_else(|| anyhow!("the password must be 12 letters and numbers"))?;

    report("status", "Contacting the server...");
    let psk = password::psk(id, &secret)?;
    let stream = client::view(hub, id)?;
    let closer = stream.try_clone()?;
    report("status", "Securing the connection...");
    // This computer's own key: once the other person has approved it, they are not asked
    // about it again.
    let identity = store::identity().context("cannot read this computer's key")?;
    let (sender, mut receiver) =
        channel::viewer_handshake(stream, &identity, &psk).map_err(|error| {
            // The host hangs up without a reason when the password is wrong.
            if error.to_string().contains("already in a session") {
                error
            } else {
                error.context("could not connect (wrong password?)")
            }
        })?;
    report("status", "Waiting for the other person to click Allow...");
    let (_, answer) = receiver.receive().context(
        "could not connect: the password is wrong, the other person closed the connection, or that computer is not accepting connections right now",
    )?;
    ensure!(
        HostMessage::decode(&answer).map_err(|_| anyhow!(
            "the other computer runs an older version of Sky Bridge: install the latest on both computers"
        ))? == HostMessage::Answer(true),
        "the other person declined the connection"
    );
    receiver.set_limit(channel::Lane::Media, 0);
    // Pointer images can be up to 128x128.
    receiver.set_limit(channel::Lane::Control, 256 * 1024);
    report("connected", "");

    let title = format!("Sky Bridge - {}", proto::format_id(id));
    let window = create_window(&title)?;
    // Full size: the remote screen is shown as large, and so as sharp, as possible.
    // SAFETY: a window this thread just created.
    unsafe { ShowWindow(window, SW_MAXIMIZE) };
    let (queue, outgoing) = mpsc::channel::<ViewerMessage>();
    OUTGOING
        .set(queue)
        .map_err(|_| anyhow!("viewer already running"))?;
    let _ = LINK_SENDER.set(sender.clone());

    thread::spawn(move || loop {
        let first = match outgoing.recv_timeout(KEEPALIVE) {
            Ok(input) => input,
            Err(mpsc::RecvTimeoutError::Timeout) => ViewerMessage::Input(Input::Ping),
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        };
        let mut batch = vec![first];
        batch.extend(outgoing.try_iter());
        for (index, message) in batch.iter().enumerate() {
            // Only the latest of consecutive mouse positions matters.
            let is_move = |m: Option<&ViewerMessage>| {
                matches!(m, Some(ViewerMessage::Input(Input::Move { .. })))
            };
            let stale = is_move(Some(message)) && is_move(batch.get(index + 1));
            if !stale && sender.send(message.lane(), message.encode()).is_err() {
                return;
            }
        }
    });

    // Play the other computer's sound on our speakers.
    let speakers = match helm_audio::Player::start(Default::default(), None) {
        Ok(player) => Some(player),
        Err(error) => {
            set_status(format!("No sound: {error:#}"));
            None
        }
    };

    let target = window as usize;
    thread::spawn(move || {
        let mut image = Image::default();
        let post = |message: u32| {
            // SAFETY: posting to a window handle is thread-safe; a stale handle fails.
            unsafe { PostMessageW(target as HWND, message, 0, 0) };
        };
        while let Ok((_, data)) = receiver.receive() {
            let Ok(message) = HostMessage::decode(&data) else {
                break;
            };
            match message {
                HostMessage::Frame(frame) => {
                    if screen::apply(&mut image, &frame).is_err() {
                        break;
                    }
                    if let Ok(mut shared) = SCREEN.lock() {
                        *shared = Some(image.clone());
                    }
                    post(WM_FRAME);
                    forward(Input::FrameDone);
                }
                HostMessage::Cursor { x, y, visible } => {
                    let packed = u64::from(x) << 17 | u64::from(y) << 1 | u64::from(visible);
                    REMOTE_CURSOR.store(packed, Ordering::Relaxed);
                    post(WM_CURSOR_MOVED);
                }
                HostMessage::CursorShape {
                    id,
                    width,
                    height,
                    hot_x,
                    hot_y,
                    bgra,
                } => {
                    // SAFETY: the pixel buffer matches the stated size (checked on decode).
                    let handle = unsafe {
                        make_cursor(
                            width.into(),
                            height.into(),
                            hot_x.into(),
                            hot_y.into(),
                            &bgra,
                        )
                    };
                    if handle != 0 {
                        if let Ok(mut cursors) = CURSORS.lock() {
                            cursors.push((id, handle, hot_x.into(), hot_y.into()));
                            CURRENT_CURSOR.store(cursors.len() - 1, Ordering::Relaxed);
                        }
                        post(WM_CURSOR_MOVED);
                    }
                }
                HostMessage::CursorCached(id) => {
                    if let Some(index) = CURSORS
                        .lock()
                        .ok()
                        .and_then(|c| c.iter().rposition(|(known, ..)| *known == id))
                    {
                        CURRENT_CURSOR.store(index, Ordering::Relaxed);
                        post(WM_CURSOR_MOVED);
                    }
                }
                HostMessage::Stats {
                    kbps,
                    rtt_ms,
                    level,
                } => {
                    let speed = if kbps >= 1000 {
                        format!("{:.1} Mbit/s", f64::from(kbps) / 1000.0)
                    } else {
                        format!("{kbps} kbit/s")
                    };
                    let mut line = format!(
                        "{speed}   ·   {rtt_ms} ms   ·   picture quality {}/8",
                        8 - u32::from(level).min(8)
                    );
                    if let Some((notice, at)) = NOTICE.lock().ok().and_then(|n| n.clone()) {
                        if at.elapsed() < NOTICE_FOR {
                            line = format!("{notice}   ({line})");
                        }
                    }
                    set_status(line);
                    post(WM_STATUS);
                }
                HostMessage::Notice(text) => {
                    if let Ok(mut notice) = NOTICE.lock() {
                        *notice = Some((text.clone(), std::time::Instant::now()));
                    }
                    set_status(text);
                    post(WM_STATUS);
                }
                HostMessage::Audio(packet) => {
                    if let (Some(player), true) = (&speakers, SOUND_ON.load(Ordering::Relaxed)) {
                        player.push(&packet);
                    }
                }
                HostMessage::Clipboard(text) => clipboard::write_text(&text),
                HostMessage::Monitors(list) => {
                    MONITOR_COUNT.store(list.len().min(255) as u8, Ordering::Relaxed);
                    post(WM_MONITORS);
                }
                HostMessage::FileAnswer(ok) => {
                    if let Some(tx) = FILE_EVENTS.lock().unwrap().as_ref() {
                        let _ = tx.send(FileEvent::Answer(ok));
                    }
                }
                HostMessage::FileResult(ok) => {
                    if let Some(tx) = FILE_EVENTS.lock().unwrap().as_ref() {
                        let _ = tx.send(FileEvent::Result(ok));
                    }
                }
                HostMessage::Answer(_) => {}
            }
        }
        // SAFETY: as above.
        unsafe { PostMessageW(target as HWND, WM_ENDED, 0, 0) };
    });

    // SAFETY: standard message loop on the thread that created the window.
    unsafe {
        let mut message: MSG = std::mem::zeroed();
        while GetMessageW(&mut message, ptr::null_mut(), 0, 0) > 0 {
            DispatchMessageW(&message);
        }
    }
    channel::close(&closer);
    let _ = hub;
    Ok(())
}

fn create_window(title_text: &str) -> Result<HWND> {
    let class = wide("SkyBridgeViewer");
    let title = wide(title_text);
    // SAFETY: the class name and title are NUL-terminated and outlive the calls.
    unsafe {
        let instance = GetModuleHandleW(ptr::null());
        let mut definition: WNDCLASSW = std::mem::zeroed();
        definition.lpfnWndProc = Some(window_proc);
        definition.hInstance = instance;
        definition.lpszClassName = class.as_ptr();
        definition.hCursor = LoadCursorW(ptr::null_mut(), IDC_ARROW);
        RegisterClassW(&definition);
        let window = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            1280,
            760,
            ptr::null_mut(),
            ptr::null_mut(),
            instance,
            ptr::null(),
        );
        ensure!(!window.is_null(), "could not open the viewer window");
        clipboard::watch(window);
        // Drop a file onto the window to send it to the host.
        DragAcceptFiles(window, 1);
        Ok(window)
    }
}

/// Where the remote screen is drawn inside the window: scaled to fit, centred.
fn fit(client_w: i32, client_h: i32, image_w: i32, image_h: i32) -> (i32, i32, i32, i32) {
    if image_w <= 0 || image_h <= 0 || client_w <= 0 || client_h <= 0 {
        return (0, 0, 0, 0);
    }
    let (w, h) = if image_w <= client_w && image_h <= client_h {
        // It fits: show it at exactly 1x (or 2x, 3x...), so every remote pixel lands on
        // whole screen pixels and nothing is smeared.
        let times = (client_w / image_w).min(client_h / image_h).max(1);
        (image_w * times, image_h * times)
    } else {
        let scale = (f64::from(client_w) / f64::from(image_w))
            .min(f64::from(client_h) / f64::from(image_h));
        (
            (f64::from(image_w) * scale) as i32,
            (f64::from(image_h) * scale) as i32,
        )
    };
    ((client_w - w) / 2, (client_h - h) / 2, w, h)
}

/// Window coordinates to the 0..=65535 range of the remote screen.
fn to_remote(x: i32, y: i32, area: (i32, i32, i32, i32)) -> Option<Input> {
    let (left, top, w, h) = area;
    if w <= 1 || h <= 1 {
        return None;
    }
    let scale = |v: i32, size: i32| {
        ((i64::from(v.clamp(0, size - 1)) * 65535) / i64::from(size - 1)) as u16
    };
    Some(Input::Move {
        x: scale(x - left, w),
        y: scale(y - top, h),
    })
}

/// # Safety
/// `window` must be a valid window handle.
unsafe fn image_area(window: HWND) -> (i32, i32, i32, i32) {
    let mut client: RECT = std::mem::zeroed();
    GetClientRect(window, &mut client);
    let (w, h) = SCREEN
        .lock()
        .ok()
        .and_then(|s| s.as_ref().map(|i| (i.width as i32, i.height as i32)))
        .unwrap_or((0, 0));
    let bar = toolbar_height(window);
    let (left, top, width, height) = fit(client.right, (client.bottom - bar).max(0), w, h);
    (left, top + bar, width, height)
}

/// # Safety
/// `window` must be a valid window handle.
unsafe fn toolbar_height(window: HWND) -> i32 {
    if FULLSCREEN.load(Ordering::Relaxed) {
        return 0;
    }
    bar_pixels(window)
}

/// # Safety
/// `window` must be a valid window handle.
unsafe fn bar_pixels(window: HWND) -> i32 {
    TOOLBAR_HEIGHT * GetDpiForWindow(window).max(96) as i32 / 96
}

/// Show or hide the toolbar controls.
fn show_toolbar(show: bool) {
    if TOOLBAR_SHOWN.swap(show, Ordering::Relaxed) == show {
        return;
    }
    if let Some((sound, status)) = TOOLBAR.get() {
        for control in [*sound, *status, FULL_BUTTON.load(Ordering::Relaxed)] {
            // SAFETY: child windows of the viewer.
            unsafe { ShowWindow(control as HWND, if show { SW_SHOW } else { SW_HIDE }) };
        }
        let monitor = MONITOR_BUTTON.load(Ordering::Relaxed);
        if monitor != 0 && MONITOR_COUNT.load(Ordering::Relaxed) > 1 {
            // SAFETY: as above.
            unsafe { ShowWindow(monitor as HWND, if show { SW_SHOW } else { SW_HIDE }) };
        }
    }
}

/// Switch between a normal window and borderless full screen on the current monitor.
///
/// # Safety
/// `window` must be the viewer window, on its own thread.
unsafe fn toggle_fullscreen(window: HWND) {
    let entering = !FULLSCREEN.load(Ordering::Relaxed);
    if entering {
        let monitor = MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST);
        let mut info: MONITORINFO = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
        if GetMonitorInfoW(monitor, &mut info) == 0 {
            return;
        }
        FULLSCREEN.store(true, Ordering::Relaxed);
        SetWindowLongPtrW(
            window,
            GWL_STYLE,
            (WS_POPUP | WS_VISIBLE | WS_CLIPCHILDREN) as isize,
        );
        let r = info.rcMonitor;
        SetWindowPos(
            window,
            HWND_TOP,
            r.left,
            r.top,
            r.right - r.left,
            r.bottom - r.top,
            SWP_FRAMECHANGED,
        );
        show_toolbar(false);
        set_status(
            "Full screen, 1:1. Mouse to the top edge shows this bar; Ctrl+Alt+Enter leaves full screen."
                .into(),
        );
    } else {
        FULLSCREEN.store(false, Ordering::Relaxed);
        SetWindowLongPtrW(
            window,
            GWL_STYLE,
            (WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN) as isize,
        );
        SetWindowPos(
            window,
            HWND_TOP,
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE | SWP_FRAMECHANGED,
        );
        ShowWindow(window, SW_MAXIMIZE);
        show_toolbar(true);
    }
    let button = FULL_BUTTON.load(Ordering::Relaxed);
    if button != 0 {
        let text = wide(if entering {
            "Exit full screen"
        } else {
            "Full screen"
        });
        SetWindowTextW(button as HWND, text.as_ptr());
    }
    PostMessageW(window, WM_STATUS, 0, 0);
    InvalidateRect(window, ptr::null(), 0);
}

/// Build a pointer from straight-alpha BGRA pixels. Returns the handle or 0.
///
/// # Safety
/// `bgra` must hold `width * height * 4` bytes.
unsafe fn make_cursor(width: i32, height: i32, hot_x: u32, hot_y: u32, bgra: &[u8]) -> isize {
    let mut info: BITMAPINFO = std::mem::zeroed();
    info.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
    info.bmiHeader.biWidth = width;
    info.bmiHeader.biHeight = -height;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    let mut bits = ptr::null_mut();
    let color = CreateDIBSection(
        ptr::null_mut(),
        &info,
        DIB_RGB_COLORS,
        &mut bits,
        ptr::null_mut(),
        0,
    );
    if color.is_null() || bits.is_null() {
        return 0;
    }
    ptr::copy_nonoverlapping(bgra.as_ptr(), bits.cast::<u8>(), bgra.len());
    let mask_bits = vec![0u8; (width as usize).div_ceil(16) * 2 * height as usize];
    let mask = CreateBitmap(width, height, 1, 1, mask_bits.as_ptr().cast());
    let icon = ICONINFO {
        fIcon: 0,
        xHotspot: hot_x,
        yHotspot: hot_y,
        hbmMask: mask,
        hbmColor: color,
    };
    let cursor = CreateIconIndirect(&icon);
    DeleteObject(color);
    DeleteObject(mask);
    cursor as isize
}

/// The current remote pointer shape: (handle, hot x, hot y).
fn current_cursor() -> Option<(isize, i32, i32)> {
    let index = CURRENT_CURSOR.load(Ordering::Relaxed);
    CURSORS
        .lock()
        .ok()
        .and_then(|c| c.get(index).map(|(_, h, x, y)| (*h, *x, *y)))
}

/// # Safety
/// Must be called while handling WM_PAINT for `window`.
unsafe fn paint(window: HWND) {
    let mut paint: PAINTSTRUCT = std::mem::zeroed();
    let dc = BeginPaint(window, &mut paint);
    let (left, top, w, h) = image_area(window);
    let mut client: RECT = std::mem::zeroed();
    GetClientRect(window, &mut client);
    // Black borders only around the picture, so it does not flicker.
    let black = GetStockObject(BLACK_BRUSH);
    let rect = |left, top, right, bottom| RECT {
        left,
        top,
        right,
        bottom,
    };
    let bar = toolbar_height(window);
    FillRect(
        dc,
        &rect(0, 0, client.right, bar),
        *TB_BRUSH.get_or_init(|| CreateSolidBrush(TB_BG) as isize) as HBRUSH,
    );
    for border in [
        rect(0, bar, client.right, top),
        rect(0, top + h, client.right, client.bottom),
        rect(0, top, left, top + h),
        rect(left + w, top, client.right, top + h),
    ] {
        FillRect(dc, &border, black as _);
    }
    if let Ok(shared) = SCREEN.lock() {
        if let Some(image) = shared.as_ref() {
            let mut info: BITMAPINFO = std::mem::zeroed();
            info.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
            info.bmiHeader.biWidth = image.width as i32;
            info.bmiHeader.biHeight = -(image.height as i32);
            info.bmiHeader.biPlanes = 1;
            info.bmiHeader.biBitCount = 32;
            info.bmiHeader.biCompression = BI_RGB;
            // Shrinking averages pixels; 1:1 and whole-number enlargement copy them exactly.
            SetStretchBltMode(
                dc,
                if w < image.width as i32 {
                    HALFTONE
                } else {
                    COLORONCOLOR
                },
            );
            let mut origin = POINT { x: 0, y: 0 };
            SetBrushOrgEx(dc, 0, 0, &mut origin);
            StretchDIBits(
                dc,
                left,
                top,
                w,
                h,
                0,
                0,
                image.width as i32,
                image.height as i32,
                image.pixels.as_ptr().cast(),
                &info,
                DIB_RGB_COLORS,
                SRCCOPY,
            );
        }
    }
    // When the person at the other computer moves their pointer, show it where it is.
    let packed = REMOTE_CURSOR.load(Ordering::Relaxed);
    let (rx, ry, visible) = (
        (packed >> 17) as i32 & 0xffff,
        (packed >> 1) as i32 & 0xffff,
        packed & 1 == 1,
    );
    let sent = LAST_SENT.load(Ordering::Relaxed);
    let (sx, sy) = ((sent >> 16) as i32, (sent & 0xffff) as i32);
    let theirs = sent == u32::MAX || (rx - sx).abs() > 600 || (ry - sy).abs() > 600;
    if let (true, true, Some((handle, hot_x, hot_y))) = (visible, theirs, current_cursor()) {
        let px = left + rx * w / 65535 - hot_x;
        let py = top + ry * h / 65535 - hot_y;
        DrawIconEx(dc, px, py, handle as _, 0, 0, 0, ptr::null_mut(), DI_NORMAL);
    }
    EndPaint(window, &paint);
}

/// Shown the same way a `Notice` from the host would be: merged into the status line
/// for a while.
fn show_file_status(text: String) {
    if let Ok(mut notice) = NOTICE.lock() {
        *notice = Some((text.clone(), std::time::Instant::now()));
    }
    set_status(text);
    if let Some((_, status)) = TOOLBAR.get() {
        // SAFETY: a child window of the viewer, posted to from any thread.
        unsafe { PostMessageW(*status as HWND, WM_STATUS, 0, 0) };
    }
}

/// Send `path` to the host, asking first. Runs on its own thread; `send_message` and
/// `LINK_SENDER` are used directly since nothing here needs the main message loop.
fn send_file(path: PathBuf) {
    if FILE_SENDING.swap(true, Ordering::SeqCst) {
        show_file_status("Already sending a file: wait for it to finish first.".into());
        return;
    }
    thread::spawn(move || {
        let result = send_file_inner(&path);
        FILE_SENDING.store(false, Ordering::SeqCst);
        *FILE_EVENTS.lock().unwrap() = None;
        if let Err(error) = result {
            show_file_status(format!("Could not send the file: {error:#}"));
        }
    });
}

fn send_file_inner(path: &std::path::Path) -> Result<()> {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| anyhow!("not a file"))?;
    let size = fs::metadata(path).context("cannot read the file")?.len();
    ensure!(
        size <= MAX_OUTGOING_FILE,
        "that file is larger than the {} limit",
        MAX_OUTGOING_FILE / (1024 * 1024)
    );
    let (events_tx, events_rx) = mpsc::channel();
    *FILE_EVENTS.lock().unwrap() = Some(events_tx);

    show_file_status(format!("Asking to send {name}..."));
    send_message(ViewerMessage::FileOffer {
        name: name.clone(),
        size,
    });
    match events_rx.recv_timeout(Duration::from_secs(30)) {
        Ok(FileEvent::Answer(true)) => {}
        Ok(FileEvent::Answer(false)) => {
            show_file_status(format!("{name}: the other person declined."));
            return Ok(());
        }
        _ => {
            show_file_status(format!("{name}: no answer from the other computer."));
            return Ok(());
        }
    }

    let sender = LINK_SENDER.get().ok_or_else(|| anyhow!("not connected"))?;
    let mut file = fs::File::open(path).context("cannot open the file")?;
    let mut buffer = vec![0u8; FILE_CHUNK_SIZE];
    let mut sent = 0u64;
    let mut last_shown = std::time::Instant::now();
    loop {
        let read = file.read(&mut buffer).context("cannot read the file")?;
        if read == 0 {
            break;
        }
        while sender.stats().queued_bulk > FILE_BACKLOG_LIMIT {
            thread::sleep(Duration::from_millis(20));
        }
        send_message(ViewerMessage::FileChunk(buffer[..read].to_vec()));
        sent += read as u64;
        if last_shown.elapsed() > Duration::from_millis(250) {
            last_shown = std::time::Instant::now();
            show_file_status(format!("Sending {name}: {}%", sent * 100 / size.max(1)));
        }
    }
    send_message(ViewerMessage::FileDone);

    match events_rx.recv_timeout(Duration::from_secs(120)) {
        Ok(FileEvent::Result(true)) => show_file_status(format!("{name}: sent.")),
        Ok(FileEvent::Result(false)) => {
            show_file_status(format!("{name}: the other computer could not save it."))
        }
        _ => show_file_status(format!("{name}: no confirmation from the other computer.")),
    }
    Ok(())
}

/// # Safety
/// `window` must be valid.
unsafe fn over_picture(window: HWND) -> bool {
    let mut at = POINT { x: 0, y: 0 };
    GetCursorPos(&mut at);
    ScreenToClient(window, &mut at);
    at.y >= toolbar_height(window)
}

/// # Safety
/// Called while handling WM_CREATE.
unsafe fn create_toolbar(window: HWND) {
    let instance = GetModuleHandleW(ptr::null());
    let s = |v: i32| v * GetDpiForWindow(window).max(96) as i32 / 96;
    let face = wide("Segoe UI");
    let font = CreateFontW(
        -(9 * GetDpiForWindow(window).max(96) as i32 / 72),
        0,
        0,
        0,
        400,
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
    let button = |text: &str, id: usize, x: i32, w: i32| {
        let (class, text) = (wide("BUTTON"), wide(text));
        // BS_OWNERDRAW (0x0B): drawn flat and dark in WM_DRAWITEM, not the beveled default.
        let control = CreateWindowExW(
            0,
            class.as_ptr(),
            text.as_ptr(),
            WS_CHILD | WS_VISIBLE | 0x0000_000B,
            s(x),
            s(6),
            s(w),
            s(22),
            window,
            id as _,
            instance,
            ptr::null(),
        );
        SendMessageW(control, WM_SETFONT, font as WPARAM, 1);
        control as isize
    };
    let sound = button("Sound on", ID_SOUND, 10, 92);
    let full = button("Full screen", ID_FULLSCREEN, 110, 100);
    FULL_BUTTON.store(full, Ordering::Relaxed);
    // Hidden until the host says there is more than one monitor to choose from.
    let monitor = button("All monitors", ID_MONITOR, 218, 104);
    MONITOR_BUTTON.store(monitor, Ordering::Relaxed);
    ShowWindow(monitor as HWND, SW_HIDE);
    // Status text: right-aligned and muted, repositioned to the window edge on resize.
    let (class, text) = (wide("STATIC"), wide("Connecting..."));
    let status = CreateWindowExW(
        0,
        class.as_ptr(),
        text.as_ptr(),
        WS_CHILD | WS_VISIBLE | 0x0000_0200 | 0x0000_0002, // SS_CENTERIMAGE | SS_RIGHT
        s(332),
        s(5),
        s(640),
        s(24),
        window,
        ptr::null_mut(),
        instance,
        ptr::null(),
    ) as isize;
    let _ = TOOLBAR.set((sound, status));
    reposition_status(window);
}

/// Keep the status text stretched to the right edge, after the buttons.
unsafe fn reposition_status(window: HWND) {
    let Some((_, status)) = TOOLBAR.get() else {
        return;
    };
    let s = |v: i32| v * GetDpiForWindow(window).max(96) as i32 / 96;
    let mut client: RECT = std::mem::zeroed();
    GetClientRect(window, &mut client);
    let left = s(330);
    let width = (client.right - left - s(12)).max(s(80));
    MoveWindow(*status as HWND, left, s(5), width, s(24), 1);
}

/// Paints one flat, dark toolbar button, so the strip reads as one clean control.
///
/// # Safety
/// `dis` must point at a valid `DRAWITEMSTRUCT` for an owner-drawn button on the strip.
unsafe fn draw_tool_button(dis: &DRAWITEMSTRUCT) {
    let hdc = dis.hDC;
    let rect = dis.rcItem;
    let pressed = dis.itemState & ODS_SELECTED != 0;
    let is_sound = dis.CtlID as usize == ID_SOUND;
    let sound_on = SOUND_ON.load(Ordering::Relaxed);
    // The active Sound button glows with the accent so its state is obvious.
    let (fill, border) = if pressed {
        (TB_ACCENT, TB_ACCENT)
    } else if is_sound && sound_on {
        (0x0033_2A20, TB_ACCENT)
    } else {
        (TB_BG, TB_BORDER)
    };
    let brush = CreateSolidBrush(fill);
    let pen = CreatePen(PS_SOLID, 1, border);
    let old_brush = SelectObject(hdc, brush as _);
    let old_pen = SelectObject(hdc, pen as _);
    RoundRect(hdc, rect.left, rect.top, rect.right, rect.bottom, 8, 8);
    SelectObject(hdc, old_brush);
    SelectObject(hdc, old_pen);
    DeleteObject(brush as _);
    DeleteObject(pen as _);
    SetBkMode(hdc, 1); // TRANSPARENT
    SetTextColor(hdc, TB_TEXT);
    let mut text = [0u16; 64];
    let len = GetWindowTextW(dis.hwndItem, text.as_mut_ptr(), text.len() as i32);
    let mut r = rect;
    DrawTextW(
        hdc,
        text.as_ptr(),
        len,
        &mut r,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );
}

unsafe extern "system" fn window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let x = i32::from(lparam as u16 as i16);
    let y = i32::from((lparam >> 16) as u16 as i16);
    match message {
        WM_PAINT => paint(window),
        // Over the picture our own pointer takes the remote pointer's shape, so there is
        // exactly one pointer and it moves without any delay.
        WM_SETCURSOR if (lparam & 0xffff) as u32 == 1 && over_picture(window) => {
            match current_cursor() {
                Some((handle, ..)) => SetCursor(handle as _),
                None => SetCursor(LoadCursorW(ptr::null_mut(), IDC_ARROW)),
            };
            return 1;
        }
        WM_CREATE => create_toolbar(window),
        WM_DRAWITEM => {
            draw_tool_button(&*(lparam as *const DRAWITEMSTRUCT));
            return 1;
        }
        // The status text sits on the dark strip, not a grey box.
        WM_CTLCOLORSTATIC => {
            let hdc = wparam as HDC;
            SetTextColor(hdc, TB_MUTED);
            SetBkColor(hdc, TB_BG);
            SetBkMode(hdc, 1); // TRANSPARENT
            return *TB_BRUSH.get_or_init(|| CreateSolidBrush(TB_BG) as isize) as LRESULT;
        }
        WM_COMMAND if wparam & 0xffff == ID_SOUND => {
            let on = !SOUND_ON.load(Ordering::Relaxed);
            SOUND_ON.store(on, Ordering::Relaxed);
            send_message(ViewerMessage::WantSound(on));
            if let Some((button, _)) = TOOLBAR.get() {
                let text = wide(if on { "Sound on" } else { "Sound off" });
                SetWindowTextW(*button as HWND, text.as_ptr());
                InvalidateRect(*button as HWND, ptr::null(), 1);
            }
            // Keys must keep going to the remote computer, not to the button.
            SetFocus(window);
        }
        WM_STATUS => {
            if let (Some((_, status)), Ok(text)) = (TOOLBAR.get(), STATUS.lock()) {
                let text = wide(&text);
                SetWindowTextW(*status as HWND, text.as_ptr());
            }
        }
        WM_CURSOR_MOVED => {
            InvalidateRect(window, ptr::null(), 0);
        }
        WM_CLIPBOARDUPDATE => {
            if let Some(text) = clipboard::changed_locally() {
                send_message(ViewerMessage::Clipboard(text));
            }
        }
        WM_DROPFILES => {
            let drop = wparam as HDROP;
            let mut buffer = [0u16; 260];
            let len = DragQueryFileW(drop, 0, buffer.as_mut_ptr(), buffer.len() as u32);
            DragFinish(drop);
            if len > 0 {
                send_file(PathBuf::from(String::from_utf16_lossy(
                    &buffer[..len as usize],
                )));
            }
        }
        WM_MONITORS => {
            let button = MONITOR_BUTTON.load(Ordering::Relaxed);
            if button != 0 {
                let show = MONITOR_COUNT.load(Ordering::Relaxed) > 1;
                ShowWindow(button as HWND, if show { SW_SHOW } else { SW_HIDE });
            }
        }
        WM_COMMAND if wparam & 0xffff == ID_MONITOR => {
            let count = MONITOR_COUNT.load(Ordering::Relaxed);
            if count > 0 {
                let next = (MONITOR_CHOICE.load(Ordering::Relaxed) + 1) % (count + 1);
                MONITOR_CHOICE.store(next, Ordering::Relaxed);
                send_message(ViewerMessage::SelectMonitor(next));
                let label = if next == 0 {
                    "Monitor: All".to_string()
                } else {
                    format!("Monitor: {next}")
                };
                let button = MONITOR_BUTTON.load(Ordering::Relaxed);
                if button != 0 {
                    let text = wide(&label);
                    SetWindowTextW(button as HWND, text.as_ptr());
                }
            }
            SetFocus(window);
        }
        WM_ERASEBKGND => return 1,
        WM_FRAME | WM_SIZE => {
            if message == WM_FRAME && FIRST_PICTURE.swap(false, Ordering::Relaxed) {
                // Same size as this monitor: full screen shows it pixel for pixel.
                let size = SCREEN
                    .lock()
                    .ok()
                    .and_then(|s| s.as_ref().map(|i| (i.width as i32, i.height as i32)));
                let monitor = MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST);
                let mut info: MONITORINFO = std::mem::zeroed();
                info.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
                if GetMonitorInfoW(monitor, &mut info) != 0 {
                    let r = info.rcMonitor;
                    if size == Some((r.right - r.left, r.bottom - r.top)) {
                        toggle_fullscreen(window);
                    }
                }
            }
            if message == WM_SIZE {
                reposition_status(window);
            }
            InvalidateRect(window, ptr::null(), 0);
        }
        WM_COMMAND if wparam & 0xffff == ID_FULLSCREEN => {
            toggle_fullscreen(window);
            SetFocus(window);
        }
        WM_ENDED => {
            let text = wide("The session has ended.");
            let title = wide("Sky Bridge");
            MessageBoxW(
                window,
                text.as_ptr(),
                title.as_ptr(),
                MB_OK | MB_ICONINFORMATION,
            );
            DestroyWindow(window);
        }
        WM_MOUSEMOVE => {
            if FULLSCREEN.load(Ordering::Relaxed) {
                if y <= 2 {
                    show_toolbar(true);
                } else if y > bar_pixels(window) * 2 {
                    show_toolbar(false);
                }
            }
            if let Some(input) = to_remote(x, y, image_area(window)) {
                forward(input);
            }
        }
        WM_LBUTTONDOWN | WM_LBUTTONUP | WM_LBUTTONDBLCLK | WM_RBUTTONDOWN | WM_RBUTTONUP
        | WM_MBUTTONDOWN | WM_MBUTTONUP => {
            let (button, down) = match message {
                WM_LBUTTONDOWN | WM_LBUTTONDBLCLK => (0, true),
                WM_LBUTTONUP => (0, false),
                WM_RBUTTONDOWN => (1, true),
                WM_RBUTTONUP => (1, false),
                WM_MBUTTONDOWN => (2, true),
                _ => (2, false),
            };
            if down {
                SetCapture(window);
            } else {
                ReleaseCapture();
            }
            if let Some(position) = to_remote(x, y, image_area(window)) {
                forward(position);
                forward(Input::Button { button, down });
            }
        }
        WM_MOUSEWHEEL | WM_MOUSEHWHEEL => {
            forward(Input::Wheel {
                delta: (wparam >> 16) as u16 as i16,
                horizontal: message == WM_MOUSEHWHEEL,
            });
        }
        // Includes Alt combinations; they are sent to the remote side, not handled here.
        WM_KEYDOWN | WM_SYSKEYDOWN
            if wparam == usize::from(VK_RETURN)
                && GetKeyState(i32::from(VK_CONTROL)) < 0
                && GetKeyState(i32::from(VK_MENU)) < 0 =>
        {
            toggle_fullscreen(window);
        }
        WM_KEYDOWN | WM_KEYUP | WM_SYSKEYDOWN | WM_SYSKEYUP => {
            let scan = ((lparam >> 16) & 0xff) as u16;
            if scan != 0 {
                forward(Input::Key {
                    scan,
                    extended: lparam & (1 << 24) != 0,
                    down: message == WM_KEYDOWN || message == WM_SYSKEYDOWN,
                });
            }
        }
        KILL_FOCUS => forward(Input::ReleaseAll),
        WM_DESTROY => PostQuitMessage(0),
        _ => return DefWindowProcW(window, message, wparam, lparam),
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picture_is_letterboxed_and_mouse_maps_to_its_corners() {
        let area = fit(1000, 1000, 1920, 1080);
        assert_eq!(area, (0, 219, 1000, 562));
        assert_eq!(to_remote(0, 219, area), Some(Input::Move { x: 0, y: 0 }));
        assert_eq!(
            to_remote(999, 780, area),
            Some(Input::Move { x: 65535, y: 65535 })
        );
        assert_eq!(to_remote(-50, 0, area), Some(Input::Move { x: 0, y: 0 }));
        assert_eq!(to_remote(1, 1, (0, 0, 0, 0)), None);
    }

    #[test]
    fn pictures_that_fit_are_shown_pixel_for_pixel() {
        // Same size: exactly 1:1, no resampling at all.
        assert_eq!(fit(1920, 1080, 1920, 1080), (0, 0, 1920, 1080));
        // Smaller than the window: centred at 1x, never stretched by an odd factor.
        assert_eq!(fit(1920, 1000, 1366, 768), (277, 116, 1366, 768));
        // Twice as large still fits: whole 2x.
        assert_eq!(fit(3840, 2160, 1600, 900), (320, 180, 3200, 1800));
    }
}
