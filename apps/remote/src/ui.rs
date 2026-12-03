//! The main window: your ID and password, a box to connect to someone else, and a tray icon
//! so the computer stays reachable after the window is closed.

use std::{
    io::{BufRead, BufReader, Write},
    os::windows::process::CommandExt,
    process::{Command, Stdio},
    ptr,
    sync::{Arc, OnceLock},
    thread,
};

use harbor_link::{password, proto};
use windows_sys::Win32::{
    Foundation::{
        GetLastError, GlobalFree, ERROR_ALREADY_EXISTS, HANDLE, HWND, LPARAM, LRESULT, POINT, RECT,
        WPARAM,
    },
    Graphics::Gdi::*,
    System::{
        DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData},
        LibraryLoader::GetModuleHandleW,
        Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE},
        Threading::CreateMutexW,
    },
    UI::{
        HiDpi::{AdjustWindowRectExForDpi, GetDpiForSystem, GetDpiForWindow},
        Input::KeyboardAndMouse::{EnableWindow, SetFocus},
        Shell::{
            Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NOTIFYICONDATAW,
        },
        WindowsAndMessaging::*,
    },
};

use crate::{
    host,
    state::{Link, Shared, View, WM_REFRESH},
    store,
};

const ID_COPY_ID: usize = 101;
const ID_COPY_PW: usize = 102;
const ID_NEW_PW: usize = 103;
const ID_REMOTE_ID: usize = 110;
const ID_REMOTE_PW: usize = 111;
const ID_CONNECT: usize = 112;
const ID_HUB: usize = 120;
const ID_SAVE_HUB: usize = 121;
const ID_AUTOSTART: usize = 130;
const ID_CAMERA: usize = 140;
const ID_SHOW_PW: usize = 141;
const EM_SETPASSWORDCHAR: u32 = 0xCC;
/// Segoe MDL2 Assets glyphs: an eye, and a crossed-out eye.
const EYE: &str = "\u{E890}";
const EYE_OFF: &str = "\u{ED1A}";
/// The dot Windows shows in password boxes.
const PASSWORD_DOT: usize = 0x25CF;
const ID_UNATTENDED: usize = 131;
const BM_GETCHECK: u32 = 0xF0;
const BM_SETCHECK: u32 = 0xF1;
const BS_AUTOCHECKBOX: u32 = 3;
const MENU_OPEN: usize = 201;
const MENU_EXIT: usize = 202;
const WM_TRAY: u32 = WM_APP + 20;
const EM_SETLIMITTEXT: u32 = 0xC5;

// Window and control style bits that windows-sys types differently per module.
const BS_DEFPUSHBUTTON: u32 = 1;
const BS_GROUPBOX: u32 = 7;
const ES_AUTOHSCROLL: u32 = 0x80;
const ES_PASSWORD: u32 = 0x20;
const SS_CENTERIMAGE: u32 = 0x200;
const WS_TABSTOP_BIT: u32 = 0x1_0000;
const WS_EX_CLIENTEDGE_BIT: u32 = 0x200;

const BLUE: u32 = 0x00E8_7315; // RGB(21,115,232) as 0x00BBGGRR
const GREEN: u32 = 0x0032_7D2E;
const RED: u32 = 0x002F_2FC6;
const GREY: u32 = 0x0060_6060;
const DARK: u32 = 0x0020_2020;

struct Ui {
    shared: Arc<Shared>,
    id_value: isize,
    pw_value: isize,
    status: isize,
    viewer_status: isize,
    remote_id: isize,
    remote_pw: isize,
    show_pw: isize,
    connect: isize,
    hub: isize,
    autostart: isize,
    unattended: isize,
    camera: isize,
    labels: Vec<isize>,
}

static UI: OnceLock<Ui> = OnceLock::new();

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn set_text(control: isize, text: &str) {
    let text = wide(text);
    // SAFETY: `control` is a live child window and `text` is NUL-terminated.
    unsafe { SetWindowTextW(control as HWND, text.as_ptr()) };
}

fn get_text(control: isize) -> String {
    let mut buffer = [0u16; 256];
    // SAFETY: the buffer length is passed along.
    let length = unsafe { GetWindowTextW(control as HWND, buffer.as_mut_ptr(), 256) };
    String::from_utf16_lossy(&buffer[..usize::try_from(length).unwrap_or(0)])
}

/// Runs the program's window. Returns the process exit code.
pub fn run() -> i32 {
    // SAFETY: plain Win32 calls with NUL-terminated strings that outlive them.
    unsafe {
        let name = wide("Local\\HelmRemoteDesktopMain");
        CreateMutexW(ptr::null(), 0, name.as_ptr());
        if GetLastError() == ERROR_ALREADY_EXISTS {
            // Already running: bring that window to the front instead.
            let class = wide("HelmMain");
            let other = FindWindowW(class.as_ptr(), ptr::null());
            if !other.is_null() {
                ShowWindow(other, SW_SHOW);
                SetForegroundWindow(other);
            }
            return 0;
        }
    }

    let password = match store::password() {
        Ok(password) => password,
        Err(error) => {
            message(&format!("Vatt cannot store its settings: {error:#}"));
            return 1;
        }
    };
    let shared = Arc::new(Shared::new(
        password,
        store::hub(),
        store::unattended(),
        store::autostart(),
    ));

    // SAFETY: standard window creation on this thread; every string outlives its call.
    unsafe {
        let instance = GetModuleHandleW(ptr::null());
        let class = wide("HelmMain");
        let mut definition: WNDCLASSW = std::mem::zeroed();
        definition.lpfnWndProc = Some(window_proc);
        definition.hInstance = instance;
        definition.lpszClassName = class.as_ptr();
        definition.hbrBackground = 6 as _; // COLOR_WINDOW + 1
        definition.hCursor = LoadCursorW(ptr::null_mut(), IDC_ARROW);
        definition.hIcon = LoadIconW(instance, 1 as _);
        RegisterClassW(&definition);

        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
        let title = wide("Vatt Remote Desktop");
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
            message("Vatt could not open its window.");
            return 1;
        }
        let dpi = match GetDpiForWindow(window) {
            0 => GetDpiForSystem().max(96),
            value => value,
        } as i32;
        let ui = build(window, instance, dpi, shared.clone());
        let _ = UI.set(ui);

        let mut outer = RECT {
            left: 0,
            top: 0,
            right: s(dpi, 780),
            bottom: s(dpi, 384),
        };
        AdjustWindowRectExForDpi(&mut outer, style, 0, 0, dpi as u32);
        let width = outer.right - outer.left;
        let height = outer.bottom - outer.top;
        let x = (GetSystemMetrics(SM_CXSCREEN) - width) / 2;
        let y = ((GetSystemMetrics(SM_CYSCREEN) - height) / 2).max(0);
        SetWindowPos(window, ptr::null_mut(), x, y, width, height, SWP_NOZORDER);

        shared.attach(window);
        add_tray(window, instance);
        refresh();
        // Started by Windows at sign-in: stay in the tray.
        if !std::env::args().any(|a| a == "--tray") {
            ShowWindow(window, SW_SHOW);
        }
        host::start(shared);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
            if IsDialogMessageW(window, &msg) == 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }
    0
}

fn message(text: &str) {
    let text = wide(text);
    let title = wide("Vatt");
    // SAFETY: NUL-terminated strings that outlive the call.
    unsafe {
        MessageBoxW(
            ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_OK | MB_ICONERROR,
        );
    }
}

fn s(dpi: i32, value: i32) -> i32 {
    value * dpi / 96
}

/// # Safety
/// Must be called on the window's thread with a valid window.
unsafe fn font(dpi: i32, points: i32, bold: bool, face: &str) -> isize {
    let face = wide(face);
    CreateFontW(
        -(points * dpi / 72),
        0,
        0,
        0,
        if bold { 700 } else { 400 },
        0,
        0,
        0,
        1,
        0,
        0,
        5,
        0,
        face.as_ptr(),
    ) as isize
}

struct Maker {
    parent: HWND,
    instance: *mut std::ffi::c_void,
    dpi: i32,
}

impl Maker {
    /// # Safety
    /// `self.parent` must be a valid window.
    #[allow(clippy::too_many_arguments)]
    unsafe fn make(
        &self,
        class: &str,
        text: &str,
        style: u32,
        ex: u32,
        id: usize,
        rect: (i32, i32, i32, i32),
        font: isize,
    ) -> isize {
        let class = wide(class);
        let text = wide(text);
        let (x, y, w, h) = rect;
        let control = CreateWindowExW(
            ex,
            class.as_ptr(),
            text.as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            s(self.dpi, x),
            s(self.dpi, y),
            s(self.dpi, w),
            s(self.dpi, h),
            self.parent,
            id as _,
            self.instance,
            ptr::null(),
        );
        SendMessageW(control, WM_SETFONT, font as WPARAM, 1);
        control as isize
    }
}

/// # Safety
/// `window` must be a valid, just-created window on this thread.
unsafe fn build(
    window: HWND,
    instance: *mut std::ffi::c_void,
    dpi: i32,
    shared: Arc<Shared>,
) -> Ui {
    let normal = font(dpi, 10, false, "Segoe UI");
    let small = font(dpi, 9, false, "Segoe UI");
    let big = font(dpi, 24, true, "Segoe UI");
    let mono = font(dpi, 15, true, "Consolas");
    let bold = font(dpi, 10, true, "Segoe UI");
    let m = Maker {
        parent: window,
        instance,
        dpi,
    };
    let tab = WS_TABSTOP_BIT;
    let mut labels = Vec::new();

    // Left: share this computer.
    m.make(
        "BUTTON",
        "Allow remote access to this computer",
        BS_GROUPBOX,
        0,
        0,
        (12, 8, 378, 326),
        bold,
    );
    labels.push(m.make("STATIC", "Your ID", 0, 0, 0, (28, 32, 200, 16), small));
    let id_value = m.make(
        "STATIC",
        "...",
        SS_CENTERIMAGE,
        0,
        0,
        (28, 48, 240, 44),
        big,
    );
    m.make(
        "BUTTON",
        "Copy",
        tab,
        0,
        ID_COPY_ID,
        (280, 54, 94, 32),
        normal,
    );
    labels.push(m.make("STATIC", "Password", 0, 0, 0, (28, 100, 150, 16), small));
    m.make(
        "BUTTON",
        "New password",
        tab,
        0,
        ID_NEW_PW,
        (254, 96, 120, 24),
        small,
    );
    let pw_value = m.make(
        "STATIC",
        "...",
        SS_CENTERIMAGE,
        0,
        0,
        (28, 122, 240, 34),
        mono,
    );
    m.make(
        "BUTTON",
        "Copy",
        tab,
        0,
        ID_COPY_PW,
        (280, 123, 94, 32),
        normal,
    );
    let status = m.make("STATIC", "", 0, 0, 0, (28, 164, 346, 52), small);
    let autostart = m.make(
        "BUTTON",
        "Start Vatt when Windows starts",
        BS_AUTOCHECKBOX | tab,
        0,
        ID_AUTOSTART,
        (28, 224, 346, 22),
        normal,
    );
    let unattended = m.make(
        "BUTTON",
        "Allow connections without asking me first",
        BS_AUTOCHECKBOX | tab,
        0,
        ID_UNATTENDED,
        (28, 248, 346, 22),
        normal,
    );
    labels.push(m.make(
        "STATIC",
        "Off by default. When on, anyone with your ID and password can connect without you clicking Yes. The red session bar is always shown.",
        0,
        0,
        0,
        (28, 274, 346, 50),
        small,
    ));

    // Right: control another computer.
    m.make(
        "BUTTON",
        "Control a remote computer",
        BS_GROUPBOX,
        0,
        0,
        (398, 8, 370, 326),
        bold,
    );
    labels.push(m.make("STATIC", "Remote ID", 0, 0, 0, (414, 32, 200, 16), small));
    let remote_id = m.make(
        "EDIT",
        "",
        ES_AUTOHSCROLL | tab,
        WS_EX_CLIENTEDGE_BIT,
        ID_REMOTE_ID,
        (414, 50, 338, 28),
        normal,
    );
    labels.push(m.make("STATIC", "Password", 0, 0, 0, (414, 92, 200, 16), small));
    let remote_pw = m.make(
        "EDIT",
        "",
        ES_AUTOHSCROLL | ES_PASSWORD | tab,
        WS_EX_CLIENTEDGE_BIT,
        ID_REMOTE_PW,
        (414, 110, 300, 28),
        normal,
    );
    // Eye button: show or hide what was typed in the password box.
    let icons = font(dpi, 11, false, "Segoe MDL2 Assets");
    let show_pw = m.make("BUTTON", EYE, tab, 0, ID_SHOW_PW, (718, 110, 34, 28), icons);
    let connect = m.make(
        "BUTTON",
        "Connect",
        BS_DEFPUSHBUTTON | tab,
        0,
        ID_CONNECT,
        (414, 152, 140, 36),
        bold,
    );
    let viewer_status = m.make("STATIC", "", 0, 0, 0, (414, 200, 338, 66), small);
    labels.push(m.make(
        "STATIC",
        "Ask the other person for the ID and password shown in their Vatt window.",
        0,
        0,
        0,
        (414, 280, 338, 40),
        small,
    ));

    // Footer: the server.
    labels.push(m.make("STATIC", "Server", 0, 0, 0, (12, 350, 52, 18), small));
    let hub = m.make(
        "EDIT",
        "",
        ES_AUTOHSCROLL | tab,
        WS_EX_CLIENTEDGE_BIT,
        ID_HUB,
        (66, 344, 402, 28),
        normal,
    );
    m.make(
        "BUTTON",
        "Save",
        tab,
        0,
        ID_SAVE_HUB,
        (476, 343, 90, 30),
        normal,
    );

    let camera = m.make(
        "BUTTON",
        "Install Vatt Camera",
        tab,
        0,
        ID_CAMERA,
        (576, 343, 192, 30),
        normal,
    );

    SendMessageW(remote_id as HWND, EM_SETLIMITTEXT, 15, 0);
    SendMessageW(remote_pw as HWND, EM_SETLIMITTEXT, 20, 0);
    set_text(hub, &shared.snapshot().hub);

    Ui {
        shared,
        id_value,
        pw_value,
        status,
        viewer_status,
        remote_id,
        remote_pw,
        show_pw,
        connect,
        hub,
        autostart,
        unattended,
        camera,
        labels,
    }
}

fn status_text(view: &View) -> String {
    let mut text = match &view.link {
        Link::Connecting => "Connecting to the server...".to_string(),
        Link::Online if view.in_session => "A remote session is active on this computer.".to_string(),
        Link::Online if view.unattended => "Ready. Connections with this ID and password are allowed without asking.".to_string(),
        Link::Online => "Ready. Others can connect with this ID and password, and you will be asked to allow each one.".to_string(),
        Link::Offline(reason) => format!("Not connected: {reason}. Retrying..."),
    };
    if !view.notice.is_empty() {
        text.push_str("\r\n");
        text.push_str(&view.notice);
    }
    text
}

fn set_check(control: isize, on: bool) {
    // SAFETY: a live child window.
    unsafe { SendMessageW(control as HWND, BM_SETCHECK, usize::from(on), 0) };
}

fn is_checked(control: isize) -> bool {
    // SAFETY: a live child window.
    unsafe { SendMessageW(control as HWND, BM_GETCHECK, 0, 0) == 1 }
}

fn refresh() {
    let Some(ui) = UI.get() else { return };
    let view = ui.shared.snapshot();
    set_text(
        ui.id_value,
        &view.id.map_or_else(|| "...".to_string(), proto::format_id),
    );
    set_text(ui.pw_value, &password::display(&view.password));
    set_text(ui.status, &status_text(&view));
    set_text(ui.viewer_status, &view.viewer);
    set_check(ui.autostart, view.autostart);
    let (camera_text, camera_enabled) = if !crate::camera::available() {
        ("Camera not included", false)
    } else if !crate::camera::supported() {
        ("Camera needs Windows 11", false)
    } else if crate::camera::installed() && crate::camera::up_to_date() {
        ("Vatt Camera installed", false)
    } else if crate::camera::installed() {
        ("Update Vatt Camera", true)
    } else {
        ("Install Vatt Camera", true)
    };
    set_text(ui.camera, camera_text);
    // SAFETY: a live child window.
    unsafe { EnableWindow(ui.camera as HWND, i32::from(camera_enabled)) };
    set_check(ui.unattended, view.unattended);
    // SAFETY: valid child windows of the main window.
    unsafe {
        EnableWindow(ui.connect as HWND, i32::from(!view.viewer_running));
        // Repaint the coloured statics.
        for control in [ui.status, ui.viewer_status, ui.id_value] {
            InvalidateRect(control as HWND, ptr::null(), 1);
        }
    }
}

/// # Safety
/// `window` must be valid.
unsafe fn copy_text(window: HWND, text: &str) {
    if OpenClipboard(window) == 0 {
        return;
    }
    EmptyClipboard();
    let data = wide(text);
    let bytes = data.len() * 2;
    let memory = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if !memory.is_null() {
        let target = GlobalLock(memory).cast::<u16>();
        if !target.is_null() {
            ptr::copy_nonoverlapping(data.as_ptr(), target, data.len());
            GlobalUnlock(memory);
            // 13 = CF_UNICODETEXT. The clipboard owns the memory once this succeeds.
            if SetClipboardData(13, memory as HANDLE).is_null() {
                GlobalFree(memory);
            }
        } else {
            GlobalFree(memory);
        }
    }
    CloseClipboard();
}

fn start_viewer(shared: Arc<Shared>, hub: String, id: String, secret: String) {
    shared.update(|v| {
        v.viewer_running = true;
        v.viewer_failed = false;
        v.viewer = "Starting...".into();
    });
    thread::spawn(move || {
        let outcome = run_viewer(&shared, &hub, &id, &secret);
        shared.update(|v| {
            v.viewer_running = false;
            match outcome {
                Ok(true) => v.viewer = "Disconnected.".into(),
                Ok(false) => {}
                Err(error) => {
                    v.viewer = format!("{error:#}");
                    v.viewer_failed = true;
                }
            }
        });
    });
}

/// Runs the viewer process. `Ok(true)` if a session happened, `Ok(false)` if it reported
/// its own failure.
fn run_viewer(shared: &Shared, hub: &str, id: &str, secret: &str) -> anyhow::Result<bool> {
    let mut child = Command::new(std::env::current_exe()?)
        .args(["view", hub, id])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, "{secret}")?;
    }
    let mut connected = false;
    let mut failed = false;
    if let Some(stdout) = child.stdout.take() {
        for line in BufReader::new(stdout).lines().map_while(Result::ok) {
            let (kind, text) = line.split_once(' ').unwrap_or((line.as_str(), ""));
            let text = text.trim().to_string();
            match kind {
                "status" => shared.update(|v| v.viewer = text),
                "connected" => {
                    connected = true;
                    shared.update(|v| {
                        v.viewer = "Connected. Close the remote window to disconnect.".into();
                    });
                }
                "error" => {
                    failed = true;
                    shared.update(|v| {
                        v.viewer = text;
                        v.viewer_failed = true;
                    });
                }
                _ => {}
            }
        }
    }
    let status = child.wait()?;
    if !failed && !connected && !status.success() {
        anyhow::bail!("the connection window closed unexpectedly");
    }
    Ok(connected)
}

/// # Safety
/// `window` must be valid.
unsafe fn on_command(window: HWND, id: usize) {
    let Some(ui) = UI.get() else { return };
    let view = ui.shared.snapshot();
    match id {
        ID_SHOW_PW => {
            // Typed characters are visible while the password character is 0.
            let hidden = SendMessageW(ui.remote_pw as HWND, 0x00D2, 0, 0) != 0; // EM_GETPASSWORDCHAR
            let dot = if hidden { 0 } else { PASSWORD_DOT };
            SendMessageW(ui.remote_pw as HWND, EM_SETPASSWORDCHAR, dot, 0);
            set_text(ui.show_pw, if hidden { EYE_OFF } else { EYE });
            InvalidateRect(ui.remote_pw as HWND, ptr::null(), 1);
            SetFocus(ui.remote_pw as HWND);
        }
        ID_COPY_ID => {
            if let Some(id) = view.id {
                copy_text(window, &id.to_string());
            }
        }
        ID_COPY_PW => copy_text(window, &password::display(&view.password)),
        ID_NEW_PW => match store::new_password() {
            Ok(fresh) => ui.shared.update(|v| {
                v.password = fresh;
                v.notice = "New password created. The old one no longer works.".into();
            }),
            Err(error) => ui
                .shared
                .update(|v| v.notice = format!("Could not change the password: {error:#}")),
        },
        ID_CAMERA => {
            let shared = ui.shared.clone();
            shared.update(|v| {
                v.notice = "Installing the camera (Windows will ask for permission)...".into()
            });
            std::thread::spawn(move || {
                let outcome = crate::camera::run_elevated("install-camera");
                shared.update(|v| {
                    v.notice = match outcome {
                        Ok(()) => "Camera installed. Restart Vatt; a connected viewer's camera then appears as \"Vatt Camera\" in meeting apps here.".into(),
                        Err(error) => format!("The camera was not installed: {error:#}"),
                    }
                });
            });
        }
        ID_AUTOSTART => {
            let want = is_checked(ui.autostart);
            match store::set_autostart(want) {
                Ok(()) => ui.shared.update(|v| v.autostart = want),
                Err(error) => ui.shared.update(|v| {
                    v.autostart = !want;
                    v.notice = format!("{error:#}");
                }),
            }
        }
        ID_UNATTENDED => {
            let want = is_checked(ui.unattended);
            if want {
                let text = wide(
                    "Anyone who has your ID and password will be able to see and control this computer without you clicking Yes.\n\n\
                     A red bar with a Disconnect button is always shown while someone is connected.\n\nTurn this on?",
                );
                let title = wide("Vatt: allow connections without asking");
                let answer = MessageBoxW(
                    window,
                    text.as_ptr(),
                    title.as_ptr(),
                    MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2,
                );
                if answer != IDYES {
                    ui.shared.update(|v| v.unattended = false);
                    return;
                }
            }
            match store::set_unattended(want) {
                Ok(()) => ui.shared.update(|v| v.unattended = want),
                Err(error) => ui.shared.update(|v| {
                    v.unattended = !want;
                    v.notice = format!("{error:#}");
                }),
            }
        }
        ID_SAVE_HUB => {
            let address = get_text(ui.hub).trim().to_string();
            match store::save_hub(&address) {
                Ok(()) => ui.shared.update(|v| {
                    v.hub = address;
                    v.notice.clear();
                }),
                Err(error) => ui.shared.update(|v| v.notice = format!("{error:#}")),
            }
        }
        ID_CONNECT => {
            let (typed_id, typed_pw) = (get_text(ui.remote_id), get_text(ui.remote_pw));
            let fail = |text: &str| {
                ui.shared.update(|v| {
                    v.viewer = text.to_string();
                    v.viewer_failed = true;
                });
            };
            let Some(remote) = proto::parse_id(&typed_id) else {
                return fail("Enter the 9-digit ID of the other computer.");
            };
            let Some(secret) = password::normalize(&typed_pw) else {
                return fail("Enter the 12-character password shown on the other computer.");
            };
            if view.hub.is_empty() {
                return fail("Set the server address first (bottom of this window).");
            }
            set_text(ui.remote_pw, "");
            start_viewer(ui.shared.clone(), view.hub, remote.to_string(), secret);
        }
        _ => {}
    }
}

/// # Safety
/// `window` must be valid.
unsafe fn add_tray(window: HWND, instance: *mut std::ffi::c_void) {
    let mut data: NOTIFYICONDATAW = std::mem::zeroed();
    data.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    data.hWnd = window;
    data.uID = 1;
    data.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    data.uCallbackMessage = WM_TRAY;
    data.hIcon = LoadIconW(instance, 1 as _);
    if data.hIcon.is_null() {
        data.hIcon = LoadIconW(ptr::null_mut(), IDI_APPLICATION);
    }
    for (slot, unit) in data
        .szTip
        .iter_mut()
        .zip(wide("Vatt Remote Desktop").iter())
    {
        *slot = *unit;
    }
    Shell_NotifyIconW(NIM_ADD, &data);
}

/// # Safety
/// `window` must be valid.
unsafe fn remove_tray(window: HWND) {
    let mut data: NOTIFYICONDATAW = std::mem::zeroed();
    data.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    data.hWnd = window;
    data.uID = 1;
    Shell_NotifyIconW(NIM_DELETE, &data);
}

/// # Safety
/// `window` must be valid.
unsafe fn tray_menu(window: HWND) {
    let menu = CreatePopupMenu();
    AppendMenuW(menu, MF_STRING, MENU_OPEN, wide("Open Vatt").as_ptr());
    AppendMenuW(
        menu,
        MF_STRING,
        MENU_EXIT,
        wide("Exit (stops sharing)").as_ptr(),
    );
    let mut at = POINT { x: 0, y: 0 };
    GetCursorPos(&mut at);
    SetForegroundWindow(window);
    let chosen = TrackPopupMenu(
        menu,
        TPM_RIGHTBUTTON | TPM_RETURNCMD,
        at.x,
        at.y,
        0,
        window,
        ptr::null(),
    );
    DestroyMenu(menu);
    match chosen as usize {
        MENU_OPEN => {
            ShowWindow(window, SW_SHOW);
            SetForegroundWindow(window);
        }
        MENU_EXIT => {
            DestroyWindow(window);
        }
        _ => {}
    }
}

/// # Safety
/// Called by Windows with valid arguments.
unsafe fn colour(device: HDC, control: HWND) -> LRESULT {
    let control = control as isize;
    let ui = UI.get();
    let colour = match ui {
        None => DARK,
        Some(ui) if control == ui.id_value => BLUE,
        Some(ui) if control == ui.pw_value => DARK,
        Some(ui) if control == ui.status => match ui.shared.snapshot().link {
            Link::Online => GREEN,
            Link::Offline(_) => RED,
            Link::Connecting => GREY,
        },
        Some(ui) if control == ui.viewer_status => {
            if ui.shared.snapshot().viewer_failed {
                RED
            } else {
                DARK
            }
        }
        Some(ui) if ui.labels.contains(&control) => GREY,
        Some(_) => DARK,
    };
    SetTextColor(device, colour);
    SetBkMode(device, 1); // TRANSPARENT
    GetStockObject(WHITE_BRUSH) as LRESULT
}

unsafe extern "system" fn window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_COMMAND => {
            // Only button clicks; edit-control notifications also arrive here.
            if (wparam >> 16) as u32 == 0 || (wparam >> 16) as u32 == 1 {
                on_command(window, wparam & 0xffff);
            }
            0
        }
        WM_REFRESH => {
            refresh();
            0
        }
        WM_CTLCOLORSTATIC => colour(wparam as HDC, lparam as HWND),
        // Closing hides to the tray so this computer stays reachable.
        WM_CLOSE => {
            ShowWindow(window, SW_HIDE);
            0
        }
        WM_TRAY => {
            match lparam as u32 {
                WM_LBUTTONUP | WM_LBUTTONDBLCLK => {
                    ShowWindow(window, SW_SHOW);
                    SetForegroundWindow(window);
                }
                WM_RBUTTONUP => tray_menu(window),
                _ => {}
            }
            0
        }
        WM_DESTROY => {
            remove_tray(window);
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(window, message, wparam, lparam),
    }
}
