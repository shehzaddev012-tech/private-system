//! A small window for signing in to a Sky Bridge account. Opened from the tray menu;
//! separate from the main window since it is only needed occasionally.
//!
//! Flow: sign in, then either add this computer to the account, or pick one of the
//! account's other devices from the list and connect to it -- no device IDs or codes to
//! type, matching how other remote-desktop apps guide this.

use std::{
    ptr,
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex, OnceLock,
    },
    thread,
};

use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM},
    System::LibraryLoader::GetModuleHandleW,
    UI::{
        HiDpi::{AdjustWindowRectExForDpi, GetDpiForSystem, GetDpiForWindow},
        Input::KeyboardAndMouse::EnableWindow,
        WindowsAndMessaging::*,
    },
};

use harbor_proto::api::DeviceDto;

use crate::{account, store};

// Not exported by the Win32_UI_WindowsAndMessaging feature of windows-sys.
const ES_AUTOHSCROLL: u32 = 0x80;
const ES_PASSWORD: u32 = 0x20;
const WS_TABSTOP_BIT: u32 = 0x1_0000;
const COLOR_WINDOW: u32 = 5;
const LBS_NOTIFY: u32 = 0x0001;
const LB_ADDSTRING: u32 = 0x0180;
const LB_RESETCONTENT: u32 = 0x0184;
const LB_GETCURSEL: u32 = 0x0188;
const LBN_DBLCLK: u16 = 2;

const ID_SERVER: usize = 301;
const ID_EMAIL: usize = 302;
const ID_PASSWORD: usize = 303;
const ID_CODE: usize = 304;
const ID_GO: usize = 305;
const ID_SIGN_OUT: usize = 306;
const ID_ENROLL: usize = 307;
const ID_REFRESH_DEVICES: usize = 308;
const ID_DEVICE_LIST: usize = 309;
const ID_CONNECT: usize = 310;
const WM_SIGNIN_DONE: u32 = WM_APP + 1;
const WM_ENROLL_DONE: u32 = WM_APP + 2;
const WM_LIST_DONE: u32 = WM_APP + 3;
const WM_CONNECT_DONE: u32 = WM_APP + 4;

struct Controls {
    window: isize,
    server: isize,
    email: isize,
    password: isize,
    code_label: isize,
    code: isize,
    go: isize,
    sign_out: isize,
    enroll: isize,
    refresh_devices: isize,
    device_list: isize,
    connect: isize,
    status: isize,
}

static CONTROLS: OnceLock<Controls> = OnceLock::new();
/// Set once sign-in needs the authenticator code, so the next click sends it.
static AWAITING_CODE: AtomicBool = AtomicBool::new(false);
static RESULT_TEXT: Mutex<String> = Mutex::new(String::new());
static BUSY: AtomicBool = AtomicBool::new(false);
/// The devices from the last successful refresh, in the order shown in the list box, so
/// Connect can look one up by the selected row.
static DEVICES: Mutex<Vec<DeviceDto>> = Mutex::new(Vec::new());

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn set_text(control: isize, text: &str) {
    let text = wide(text);
    // SAFETY: a live child window; the text outlives the call.
    unsafe { SetWindowTextW(control as HWND, text.as_ptr()) };
}

fn get_text(control: isize) -> String {
    let mut buffer = [0u16; 256];
    // SAFETY: the buffer length is passed along.
    let length = unsafe { GetWindowTextW(control as HWND, buffer.as_mut_ptr(), 256) };
    String::from_utf16_lossy(&buffer[..usize::try_from(length).unwrap_or(0)])
}

/// Open the sign-in window, or bring the existing one to the front.
pub fn open() {
    if let Some(controls) = CONTROLS.get() {
        // SAFETY: a window this module created earlier.
        unsafe {
            ShowWindow(controls.window as HWND, SW_SHOW);
            SetForegroundWindow(controls.window as HWND);
        }
        return;
    }
    thread::spawn(run);
}

fn run() {
    // SAFETY: plain window creation with NUL-terminated strings that outlive the calls.
    unsafe {
        let instance = GetModuleHandleW(ptr::null());
        let class = wide("SkyBridgeSignIn");
        let mut definition: WNDCLASSW = std::mem::zeroed();
        definition.lpfnWndProc = Some(window_proc);
        definition.hInstance = instance;
        definition.lpszClassName = class.as_ptr();
        definition.hCursor = LoadCursorW(ptr::null_mut(), IDC_ARROW);
        definition.hbrBackground = (COLOR_WINDOW + 1) as _;
        RegisterClassW(&definition);
        let title = wide("Sign in to Sky Bridge");
        let style = WS_OVERLAPPEDWINDOW & !WS_MAXIMIZEBOX & !WS_THICKFRAME;
        let window = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            style,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            100,
            100,
            ptr::null_mut(),
            ptr::null_mut(),
            instance,
            ptr::null(),
        );
        if window.is_null() {
            return;
        }
        // Size the window so the client area -- where `build` places every control by
        // fixed pixel coordinates -- is exactly big enough, regardless of the title
        // bar and border thickness this DPI and theme actually draw.
        let dpi = match GetDpiForWindow(window) {
            0 => GetDpiForSystem().max(96),
            value => value,
        };
        let mut outer = RECT {
            left: 0,
            top: 0,
            right: 360,
            bottom: 560,
        };
        AdjustWindowRectExForDpi(&mut outer, style, 0, 0, dpi);
        let width = outer.right - outer.left;
        let height = outer.bottom - outer.top;
        let x = (GetSystemMetrics(SM_CXSCREEN) - width) / 2;
        let y = ((GetSystemMetrics(SM_CYSCREEN) - height) / 2).max(0);
        SetWindowPos(window, ptr::null_mut(), x, y, width, height, SWP_NOZORDER);
        ShowWindow(window, SW_SHOW);
        let mut message: MSG = std::mem::zeroed();
        while GetMessageW(&mut message, ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
}

/// # Safety
/// Called only while handling `WM_CREATE` for `window`.
unsafe fn build(window: HWND) {
    let instance = GetModuleHandleW(ptr::null());
    let make = |class: &str, text: &str, style: u32, id: usize, x: i32, y: i32, w: i32, h: i32| {
        let (class, text) = (wide(class), wide(text));
        CreateWindowExW(
            0,
            class.as_ptr(),
            text.as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            x,
            y,
            w,
            h,
            window,
            id as _,
            instance,
            ptr::null(),
        ) as isize
    };
    make(
        "STATIC",
        "Account server (https://...)",
        0,
        0,
        12,
        10,
        320,
        16,
    );
    let server = make(
        "EDIT",
        &store::control_url(),
        ES_AUTOHSCROLL | WS_TABSTOP_BIT,
        ID_SERVER,
        12,
        28,
        320,
        24,
    );
    make("STATIC", "Email", 0, 0, 12, 60, 320, 16);
    let email = make(
        "EDIT",
        "",
        ES_AUTOHSCROLL | WS_TABSTOP_BIT,
        ID_EMAIL,
        12,
        78,
        320,
        24,
    );
    make("STATIC", "Password", 0, 0, 12, 110, 320, 16);
    let password = make(
        "EDIT",
        "",
        ES_AUTOHSCROLL | ES_PASSWORD | WS_TABSTOP_BIT,
        ID_PASSWORD,
        12,
        128,
        320,
        24,
    );
    let code_label = make("STATIC", "Authenticator code", 0, 0, 12, 110, 320, 16);
    let code = make(
        "EDIT",
        "",
        ES_AUTOHSCROLL | WS_TABSTOP_BIT,
        ID_CODE,
        12,
        128,
        320,
        24,
    );
    ShowWindow(code_label as HWND, SW_HIDE);
    ShowWindow(code as HWND, SW_HIDE);
    let go = make("BUTTON", "Sign in", WS_TABSTOP_BIT, ID_GO, 12, 165, 110, 28);
    let sign_out = make(
        "BUTTON",
        "Sign out",
        WS_TABSTOP_BIT,
        ID_SIGN_OUT,
        130,
        165,
        110,
        28,
    );

    // "This computer" -- make it reachable through the account.
    make("STATIC", "This computer", 0, 0, 12, 206, 320, 16);
    let enroll = make(
        "BUTTON",
        "Add this computer to my account",
        WS_TABSTOP_BIT,
        ID_ENROLL,
        12,
        224,
        320,
        28,
    );

    // "Connect to another computer" -- pick one of the account's devices and connect.
    make(
        "STATIC",
        "Connect to another computer",
        0,
        0,
        12,
        264,
        320,
        16,
    );
    let device_list = make(
        "LISTBOX",
        "",
        LBS_NOTIFY | WS_TABSTOP_BIT | WS_VSCROLL | WS_BORDER,
        ID_DEVICE_LIST,
        12,
        282,
        320,
        130,
    );
    let refresh_devices = make(
        "BUTTON",
        "Refresh",
        WS_TABSTOP_BIT,
        ID_REFRESH_DEVICES,
        12,
        418,
        100,
        28,
    );
    let connect = make(
        "BUTTON",
        "Connect",
        WS_TABSTOP_BIT,
        ID_CONNECT,
        120,
        418,
        212,
        28,
    );
    let status = make("STATIC", "", 0, 0, 12, 454, 320, 90);
    for control in [sign_out, enroll, refresh_devices, device_list, connect] {
        ShowWindow(control as HWND, SW_HIDE);
    }
    let mut status_text = String::new();
    if let Some(session) = store::account_session() {
        set_text(email, &session.email);
        status_text = format!("Signed in as {}.", session.email);
        for control in [sign_out, enroll, refresh_devices, device_list, connect] {
            ShowWindow(control as HWND, SW_SHOW);
        }
    }
    if let Some((_, fingerprint)) = store::device_enrollment() {
        status_text.push_str(&format!("\nThis computer is enrolled ({fingerprint})."));
    }
    set_text(status, &status_text);
    let _ = CONTROLS.set(Controls {
        window: window as isize,
        server,
        email,
        password,
        code_label,
        code,
        go,
        sign_out,
        enroll,
        refresh_devices,
        device_list,
        connect,
        status,
    });
    if store::account_session().is_some() {
        refresh_devices_async();
    }
}

fn start_sign_in() {
    if BUSY.swap(true, Ordering::SeqCst) {
        return;
    }
    let Some(controls) = CONTROLS.get() else {
        return;
    };
    let base = get_text(controls.server);
    let email = get_text(controls.email);
    let password = get_text(controls.password);
    let code = get_text(controls.code);
    let _ = store::save_control_url(&base);
    set_text(controls.status, "Signing in...");
    // SAFETY: a live child window.
    unsafe { EnableWindow(controls.go as HWND, 0) };
    let window = controls.window;
    thread::spawn(move || {
        let code = AWAITING_CODE
            .load(Ordering::SeqCst)
            .then_some(code.as_str());
        let outcome = account::sign_in(&base, &email, &password, code);
        let text = match outcome {
            Ok(_) => {
                AWAITING_CODE.store(false, Ordering::SeqCst);
                format!("Signed in as {email}.")
            }
            Err(error) if error.to_string() == account::NEEDS_TOTP => {
                AWAITING_CODE.store(true, Ordering::SeqCst);
                "Enter the 6-digit code from your authenticator app.".to_string()
            }
            Err(error) => format!("{error:#}"),
        };
        *RESULT_TEXT.lock().unwrap() = text;
        // SAFETY: posting to a window handle is thread-safe; a stale handle fails harmlessly.
        unsafe { PostMessageW(window as HWND, WM_SIGNIN_DONE, 0, 0) };
    });
}

/// Fills the list box with the account's devices, newest first.
fn fill_device_list(devices: &[DeviceDto]) {
    let Some(controls) = CONTROLS.get() else {
        return;
    };
    // SAFETY: a live child window; each string outlives its own call.
    unsafe {
        SendMessageW(controls.device_list as HWND, LB_RESETCONTENT, 0, 0);
        for device in devices {
            let line = wide(&format!(
                "{} — {}",
                device.name,
                if device.online { "online" } else { "offline" }
            ));
            SendMessageW(
                controls.device_list as HWND,
                LB_ADDSTRING,
                0,
                line.as_ptr() as isize,
            );
        }
    }
}

/// Loads the account's devices in the background and fills the list box when done.
fn refresh_devices_async() {
    let Some(controls) = CONTROLS.get() else {
        return;
    };
    // SAFETY: a live child window.
    unsafe { EnableWindow(controls.refresh_devices as HWND, 0) };
    set_text(controls.status, "Loading devices...");
    let base = get_text(controls.server);
    let window = controls.window;
    thread::spawn(move || {
        let text = match account::list_devices(&base) {
            Ok(devices) => {
                let text = if devices.is_empty() {
                    "No other devices yet. Enroll one from its own Sky Bridge, then Refresh \
                     here."
                        .to_string()
                } else {
                    "Pick a device below, then Connect.".to_string()
                };
                *DEVICES.lock().unwrap() = devices;
                text
            }
            Err(error) => format!("{error:#}"),
        };
        *RESULT_TEXT.lock().unwrap() = text;
        // SAFETY: posting to a window handle is thread-safe; a stale handle fails harmlessly.
        unsafe { PostMessageW(window as HWND, WM_LIST_DONE, 0, 0) };
    });
}

/// Connects to whichever device is selected in the list box, if any.
fn start_connect() {
    let Some(controls) = CONTROLS.get() else {
        return;
    };
    // SAFETY: a live child window.
    let selected = unsafe { SendMessageW(controls.device_list as HWND, LB_GETCURSEL, 0, 0) };
    let device = usize::try_from(selected)
        .ok()
        .and_then(|i| DEVICES.lock().unwrap().get(i).cloned());
    let Some(device) = device else {
        set_text(controls.status, "Pick a device from the list first.");
        return;
    };
    // SAFETY: a live child window.
    unsafe { EnableWindow(controls.connect as HWND, 0) };
    set_text(
        controls.status,
        &format!("Asking {} to connect...", device.name),
    );
    let base = get_text(controls.server);
    let window = controls.window;
    thread::spawn(move || {
        let text = match account::request_session(&base, &device.id) {
            Ok(response) if response.accepted => match (response.hub_id, response.hub_password) {
                (Some(id), Some(secret)) => {
                    crate::ui::connect_via_account(id, secret);
                    "Connecting...".to_string()
                }
                _ => "The device accepted but did not send connection details.".to_string(),
            },
            Ok(_) => "The device declined the connection.".to_string(),
            Err(error) => format!("{error:#}"),
        };
        *RESULT_TEXT.lock().unwrap() = text;
        // SAFETY: posting to a window handle is thread-safe; a stale handle fails harmlessly.
        unsafe { PostMessageW(window as HWND, WM_CONNECT_DONE, 0, 0) };
    });
}

unsafe extern "system" fn window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_CREATE => build(window),
        WM_COMMAND if wparam & 0xffff == ID_GO => start_sign_in(),
        WM_SIGNIN_DONE => {
            BUSY.store(false, Ordering::SeqCst);
            if let Some(controls) = CONTROLS.get() {
                set_text(controls.status, &RESULT_TEXT.lock().unwrap());
                EnableWindow(controls.go as HWND, 1);
                let awaiting = AWAITING_CODE.load(Ordering::SeqCst);
                ShowWindow(
                    controls.password as HWND,
                    if awaiting { SW_HIDE } else { SW_SHOW },
                );
                ShowWindow(
                    controls.code_label as HWND,
                    if awaiting { SW_SHOW } else { SW_HIDE },
                );
                ShowWindow(
                    controls.code as HWND,
                    if awaiting { SW_SHOW } else { SW_HIDE },
                );
                if !awaiting && store::account_session().is_some() {
                    for control in [
                        controls.sign_out,
                        controls.enroll,
                        controls.refresh_devices,
                        controls.device_list,
                        controls.connect,
                    ] {
                        ShowWindow(control as HWND, SW_SHOW);
                    }
                    refresh_devices_async();
                }
            }
        }
        WM_COMMAND if wparam & 0xffff == ID_SIGN_OUT => {
            let _ = store::forget_account_session();
            if let Some(controls) = CONTROLS.get() {
                set_text(controls.password, "");
                set_text(controls.status, "Signed out.");
                SendMessageW(controls.device_list as HWND, LB_RESETCONTENT, 0, 0);
                *DEVICES.lock().unwrap() = Vec::new();
                for control in [
                    controls.sign_out,
                    controls.enroll,
                    controls.refresh_devices,
                    controls.device_list,
                    controls.connect,
                ] {
                    ShowWindow(control as HWND, SW_HIDE);
                }
            }
        }
        WM_COMMAND if wparam & 0xffff == ID_ENROLL => {
            if let Some(controls) = CONTROLS.get() {
                EnableWindow(controls.enroll as HWND, 0);
                set_text(controls.status, "Adding this computer...");
                let base = get_text(controls.server);
                let window = controls.window;
                thread::spawn(move || {
                    let text = match account::enroll_this_device(&base) {
                        Ok(fingerprint) => {
                            format!("This computer is now enrolled ({fingerprint}).")
                        }
                        Err(error) => format!("{error:#}"),
                    };
                    *RESULT_TEXT.lock().unwrap() = text;
                    // SAFETY: posting to a window handle is thread-safe; a stale handle
                    // fails harmlessly.
                    unsafe { PostMessageW(window as HWND, WM_ENROLL_DONE, 0, 0) };
                });
            }
        }
        WM_ENROLL_DONE => {
            if let Some(controls) = CONTROLS.get() {
                set_text(controls.status, &RESULT_TEXT.lock().unwrap());
                EnableWindow(controls.enroll as HWND, 1);
            }
        }
        WM_COMMAND if wparam & 0xffff == ID_REFRESH_DEVICES => refresh_devices_async(),
        WM_LIST_DONE => {
            if let Some(controls) = CONTROLS.get() {
                fill_device_list(&DEVICES.lock().unwrap());
                set_text(controls.status, &RESULT_TEXT.lock().unwrap());
                EnableWindow(controls.refresh_devices as HWND, 1);
            }
        }
        WM_COMMAND if wparam & 0xffff == ID_CONNECT => start_connect(),
        // Double-clicking a device in the list connects to it directly.
        WM_COMMAND if wparam & 0xffff == ID_DEVICE_LIST && (wparam >> 16) as u16 == LBN_DBLCLK => {
            start_connect()
        }
        WM_CONNECT_DONE => {
            if let Some(controls) = CONTROLS.get() {
                set_text(controls.status, &RESULT_TEXT.lock().unwrap());
                EnableWindow(controls.connect as HWND, 1);
            }
        }
        WM_CLOSE => {
            ShowWindow(window, SW_HIDE);
        }
        WM_DESTROY => PostQuitMessage(0),
        _ => return DefWindowProcW(window, message, wparam, lparam),
    }
    0
}
