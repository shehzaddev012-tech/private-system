//! Connecting to a shared computer: show its screen, forward mouse and keyboard.
//!
//! Runs as a separate process started by the main window (`harbor.exe view <server> <id>`,
//! password on stdin) so the window can come and go without touching the host side. Progress
//! and failures are reported to the parent as lines on stdout.

use std::{
    io::{BufRead, Write},
    ptr,
    sync::{mpsc, Mutex, OnceLock},
    thread,
    time::Duration,
};

use anyhow::{anyhow, ensure, Context, Result};
use harbor_link::{
    channel::{self, MAX_FRAME_MESSAGE},
    client,
    input::Input,
    password, proto,
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM},
    Graphics::Gdi::*,
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        Input::KeyboardAndMouse::{ReleaseCapture, SetCapture},
        WindowsAndMessaging::*,
    },
};

use crate::screen::{self, Image};

const WM_FRAME: u32 = WM_APP + 1;
const WM_ENDED: u32 = WM_APP + 2;
// Not exported by the Win32_UI_WindowsAndMessaging feature of windows-sys.
const KILL_FOCUS: u32 = 0x0008;
/// Idle sessions send a message this often so the hub does not drop them.
const KEEPALIVE: Duration = Duration::from_secs(10);

static SCREEN: Mutex<Option<Image>> = Mutex::new(None);
static OUTGOING: OnceLock<mpsc::Sender<Input>> = OnceLock::new();

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn forward(input: Input) {
    if let Some(queue) = OUTGOING.get() {
        let _ = queue.send(input);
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
    let (sender, mut receiver) = channel::viewer_handshake(stream, &psk).map_err(|error| {
        // The host hangs up without a reason when the password is wrong.
        if error.to_string().contains("already in a session") {
            error
        } else {
            error.context("could not connect (wrong password?)")
        }
    })?;
    report("status", "Waiting for the other person to click Allow...");
    let answer = receiver.receive(1).context(
        "could not connect: the password is wrong, or the other person closed the connection",
    )?;
    ensure!(answer == b"Y", "the other person declined the connection");
    report("connected", "");

    let title = format!("Harbor - {}", proto::format_id(id));
    let window = create_window(&title)?;
    let (queue, outgoing) = mpsc::channel::<Input>();
    OUTGOING
        .set(queue)
        .map_err(|_| anyhow!("viewer already running"))?;

    thread::spawn(move || loop {
        let first = match outgoing.recv_timeout(KEEPALIVE) {
            Ok(input) => input,
            Err(mpsc::RecvTimeoutError::Timeout) => Input::Ping,
            Err(mpsc::RecvTimeoutError::Disconnected) => return,
        };
        let mut batch = vec![first];
        batch.extend(outgoing.try_iter());
        for (index, input) in batch.iter().enumerate() {
            // Only the latest of consecutive mouse positions matters.
            let stale = matches!(input, Input::Move { .. })
                && matches!(batch.get(index + 1), Some(Input::Move { .. }));
            if !stale && sender.send(&input.encode()).is_err() {
                return;
            }
        }
    });

    let target = window as usize;
    thread::spawn(move || {
        let mut image = Image::default();
        while let Ok(frame) = receiver.receive(MAX_FRAME_MESSAGE) {
            if screen::apply(&mut image, &frame).is_err() {
                break;
            }
            if let Ok(mut shared) = SCREEN.lock() {
                *shared = Some(image.clone());
            }
            // SAFETY: posting to a window handle is thread-safe; a stale handle fails.
            unsafe { PostMessageW(target as HWND, WM_FRAME, 0, 0) };
            forward(Input::FrameDone);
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
    let class = wide("HarborViewer");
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
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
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
        Ok(window)
    }
}

/// Where the remote screen is drawn inside the window: scaled to fit, centred.
fn fit(client_w: i32, client_h: i32, image_w: i32, image_h: i32) -> (i32, i32, i32, i32) {
    if image_w <= 0 || image_h <= 0 {
        return (0, 0, 0, 0);
    }
    let scale =
        (f64::from(client_w) / f64::from(image_w)).min(f64::from(client_h) / f64::from(image_h));
    let w = (f64::from(image_w) * scale) as i32;
    let h = (f64::from(image_h) * scale) as i32;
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
    fit(client.right, client.bottom, w, h)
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
    for border in [
        rect(0, 0, client.right, top),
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
            SetStretchBltMode(dc, HALFTONE);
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
    EndPaint(window, &paint);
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
        WM_ERASEBKGND => return 1,
        WM_FRAME | WM_SIZE => {
            InvalidateRect(window, ptr::null(), 0);
        }
        WM_ENDED => {
            let text = wide("The session has ended.");
            let title = wide("Harbor");
            MessageBoxW(
                window,
                text.as_ptr(),
                title.as_ptr(),
                MB_OK | MB_ICONINFORMATION,
            );
            DestroyWindow(window);
        }
        WM_MOUSEMOVE => {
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
}
