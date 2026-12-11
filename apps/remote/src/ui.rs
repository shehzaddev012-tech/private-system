//! The main window: your ID and password, the viewers you have approved, the emergency
//! hotkey, a box to connect to someone else, and a tray icon so the computer stays reachable
//! after the window is closed.

use std::{
    io::{BufRead, BufReader, Write},
    os::windows::process::CommandExt,
    process::{Command, Stdio},
    ptr,
    sync::{Arc, OnceLock},
    thread,
};

use harbor_link::{password, proto};
use windows_sys::Win32::UI::Controls::{DRAWITEMSTRUCT, ODS_DISABLED, ODS_FOCUS, ODS_SELECTED};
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
            ShellExecuteW, Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE,
            NOTIFYICONDATAW,
        },
        WindowsAndMessaging::*,
    },
};

use crate::{
    host,
    state::{Link, Shared, View, WM_REFRESH},
    store::{self, Hotkey},
};

const ID_COPY_ID: usize = 101;
const ID_COPY_PW: usize = 102;
const ID_SHOW_HOST_PW: usize = 103;
const ID_SET_PW: usize = 104;
const ID_SET_PW_EDIT: usize = 105;
const ID_CURRENT_PW_EDIT: usize = 106;
const ID_HOTKEY: usize = 107;
const ID_SAVE_HOTKEY: usize = 108;
const ID_TRUSTED_LIST: usize = 109;
const ID_FORGET_VIEWER: usize = 113;
const ID_RESUME: usize = 114;
const ID_REMOTE_ID: usize = 110;
const ID_REMOTE_PW: usize = 111;
const ID_CONNECT: usize = 112;
const ID_HUB: usize = 120;
const ID_SAVE_HUB: usize = 121;
const ID_AUTOSTART: usize = 130;
const ID_DISCONNECT_NOW: usize = 142;
const ID_REMEMBER_PEER: usize = 143;
const ID_SWITCH_CONTROL: usize = 144;
/// Whether a session was active the last time `WM_REFRESH` ran (edge-detects session start).
static WAS_IN_SESSION: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
const ID_SHOW_PW: usize = 141;
const EM_SETPASSWORDCHAR: u32 = 0xCC;
const EM_SETCUEBANNER: u32 = 0x1501;
/// Segoe MDL2 Assets glyphs: an eye, and a crossed-out eye.
const EYE: &str = "\u{E890}";
const EYE_OFF: &str = "\u{ED1A}";
/// The dot Windows shows in password boxes.
const PASSWORD_DOT: usize = 0x25CF;
const BM_GETCHECK: u32 = 0xF0;
const BM_SETCHECK: u32 = 0xF1;
const BS_AUTOCHECKBOX: u32 = 3;
const MENU_OPEN: usize = 201;
const MENU_EXIT: usize = 202;
const MENU_LOG: usize = 203;
const MENU_DISCONNECT: usize = 204;
const WM_TRAY: u32 = WM_APP + 20;
const EM_SETLIMITTEXT: u32 = 0xC5;

// Window and control style bits that windows-sys types differently per module.
const BS_OWNERDRAW: u32 = 0x0000_000B;
const ES_AUTOHSCROLL: u32 = 0x80;
const ES_PASSWORD: u32 = 0x20;
const SS_CENTERIMAGE: u32 = 0x200;
const WS_TABSTOP_BIT: u32 = 0x1_0000;
const WS_EX_CLIENTEDGE_BIT: u32 = 0x200;
/// The common-controls hotkey box (`msctls_hotkey32`): type a combination, read it back.
const HKM_SETHOTKEY: u32 = 0x0401;
const HKM_GETHOTKEY: u32 = 0x0402;
/// `HOTKEYF_*` modifier bits in the hotkey box's high byte.
const HOTKEYF_SHIFT: u32 = 1;
const HOTKEYF_CONTROL: u32 = 2;
const HOTKEYF_ALT: u32 = 4;
/// `MOD_*` bits as `RegisterHotKey` takes them.
const MOD_ALT_BIT: u32 = 1;
const MOD_CONTROL_BIT: u32 = 2;
const MOD_SHIFT_BIT: u32 = 4;
const LB_ADDSTRING: u32 = 0x180;
const LB_RESETCONTENT: u32 = 0x184;
const LB_GETCURSEL: u32 = 0x188;
const LB_SETCURSEL: u32 = 0x186;
const LBS_NOTIFY_BIT: u32 = 0x1;
const LBS_NOINTEGRALHEIGHT_BIT: u32 = 0x100;
const WINDOW_HEIGHT: i32 = 530;
const CARD_HEIGHT: i32 = 416;

const ACCENT: u32 = 0x00ED_6F2F; // RGB(47,111,237) as 0x00BBGGRR: the app's accent blue
const ACCENT_PRESSED: u32 = 0x00C8_5420; // a darker accent for the pressed state
const ACCENT_TINT: u32 = 0x00FB_EFE3; // a very light wash of the accent, for hover/press fills
const GREEN: u32 = 0x0032_7D2E;
const RED: u32 = 0x002F_2FC6;
const GREY: u32 = 0x0060_6060;
const DARK: u32 = 0x0020_2020;
/// The soft grey the window itself is painted, behind the white cards.
const WINDOW_BG: u32 = 0x00F3_F3F3;
const CARD_BORDER: u32 = 0x00E3_E3E3;
static WINDOW_BG_BRUSH: OnceLock<isize> = OnceLock::new();

/// Which look an owner-drawn button gets.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ButtonKind {
    /// Solid accent fill, white text: the one main action on the panel.
    Primary,
    /// White fill, accent outline and text: everything else that still needs a hand.
    Secondary,
}

fn button_kind(id: usize) -> Option<ButtonKind> {
    match id {
        ID_CONNECT => Some(ButtonKind::Primary),
        ID_COPY_ID | ID_COPY_PW | ID_SET_PW | ID_SAVE_HUB | ID_DISCONNECT_NOW
        | ID_SWITCH_CONTROL | ID_SAVE_HOTKEY | ID_FORGET_VIEWER | ID_RESUME => {
            Some(ButtonKind::Secondary)
        }
        _ => None,
    }
}

struct Ui {
    shared: Arc<Shared>,
    id_value: isize,
    pw_value: isize,
    show_host_pw: isize,
    current_pw: isize,
    set_pw: isize,
    status: isize,
    viewer_status: isize,
    remote_id: isize,
    remote_pw: isize,
    show_pw: isize,
    connect: isize,
    remember_peer: isize,
    hub: isize,
    autostart: isize,
    hotkey: isize,
    hotkey_note: isize,
    trusted: isize,
    forget_viewer: isize,
    resume: isize,
    disconnect_now: isize,
    switch_control: isize,
    labels: Vec<isize>,
    /// Section titles, painted on the window's own grey background, not a card.
    headers: Vec<isize>,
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
        let name = wide("Local\\SkyBridgeRemoteDesktopMain");
        CreateMutexW(ptr::null(), 0, name.as_ptr());
        if GetLastError() == ERROR_ALREADY_EXISTS {
            // Already running: bring that window to the front instead.
            let class = wide("SkyBridgeMain");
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
            message(&format!("Sky Bridge cannot store its settings: {error:#}"));
            return 1;
        }
    };
    let autostart = store::autostart();
    if autostart {
        // The program may have been moved or renamed since: keep the startup entry current.
        let _ = store::set_autostart(true);
    }
    let shared = Arc::new(Shared::new(
        password,
        store::hub(),
        autostart,
        store::hotkey(),
    ));

    // SAFETY: standard window creation on this thread; every string outlives its call.
    unsafe {
        let instance = GetModuleHandleW(ptr::null());
        let class = wide("SkyBridgeMain");
        let bg_brush = *WINDOW_BG_BRUSH.get_or_init(|| CreateSolidBrush(WINDOW_BG) as isize);
        let mut definition: WNDCLASSW = std::mem::zeroed();
        definition.lpfnWndProc = Some(window_proc);
        definition.hInstance = instance;
        definition.lpszClassName = class.as_ptr();
        definition.hbrBackground = bg_brush as _;
        definition.hCursor = LoadCursorW(ptr::null_mut(), IDC_ARROW);
        definition.hIcon = LoadIconW(instance, 1 as _);
        RegisterClassW(&definition);

        // Clipped so our card backgrounds never paint over a child control.
        let style = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN;
        let title = wide("Sky Bridge Remote Desktop");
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
            message("Sky Bridge could not open its window.");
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
            bottom: s(dpi, WINDOW_HEIGHT),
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
        host::start(shared.clone());
        if !host::apply_hotkey() {
            shared.update(|v| {
                v.notice = format!(
                    "The emergency hotkey {} could not be registered (another program may use it). Choose a different one below.",
                    v.hotkey.label()
                );
            });
        }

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
    let title = wide("Sky Bridge");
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
    let mut headers = Vec::new();
    headers.push(m.make(
        "STATIC",
        "Allow remote access to this computer",
        0,
        0,
        0,
        (14, 8, 376, 20),
        bold,
    ));
    labels.push(m.make("STATIC", "Your ID", 0, 0, 0, (28, 32, 200, 16), small));
    let id_value = m.make(
        "STATIC",
        "...",
        SS_CENTERIMAGE,
        0,
        0,
        (28, 48, 240, 40),
        big,
    );
    m.make(
        "BUTTON",
        "Copy",
        tab | BS_OWNERDRAW,
        0,
        ID_COPY_ID,
        (280, 52, 94, 32),
        normal,
    );
    labels.push(m.make("STATIC", "Password", 0, 0, 0, (28, 92, 150, 16), small));
    let pw_value = m.make(
        "STATIC",
        "...",
        SS_CENTERIMAGE,
        0,
        0,
        (28, 110, 196, 30),
        mono,
    );
    // Eye button: show the password, or hide it again.
    let icons = font(dpi, 11, false, "Segoe MDL2 Assets");
    let show_host_pw = m.make(
        "BUTTON",
        EYE,
        tab,
        0,
        ID_SHOW_HOST_PW,
        (232, 110, 34, 30),
        icons,
    );
    m.make(
        "BUTTON",
        "Copy",
        tab | BS_OWNERDRAW,
        0,
        ID_COPY_PW,
        (280, 109, 94, 32),
        normal,
    );
    labels.push(m.make(
        "STATIC",
        "Change password (it stays until you change it again)",
        0,
        0,
        0,
        (28, 146, 346, 16),
        small,
    ));
    let current_pw = m.make(
        "EDIT",
        "",
        ES_AUTOHSCROLL | ES_PASSWORD | tab,
        WS_EX_CLIENTEDGE_BIT,
        ID_CURRENT_PW_EDIT,
        (28, 164, 116, 28),
        normal,
    );
    let set_pw = m.make(
        "EDIT",
        "",
        ES_AUTOHSCROLL | ES_PASSWORD | tab,
        WS_EX_CLIENTEDGE_BIT,
        ID_SET_PW_EDIT,
        (150, 164, 118, 28),
        normal,
    );
    m.make(
        "BUTTON",
        "Set password",
        tab | BS_OWNERDRAW,
        0,
        ID_SET_PW,
        (280, 164, 94, 28),
        normal,
    );
    let status = m.make("STATIC", "", 0, 0, 0, (28, 200, 240, 66), small);
    let disconnect_now = m.make(
        "BUTTON",
        "Disconnect now",
        tab | BS_OWNERDRAW,
        0,
        ID_DISCONNECT_NOW,
        (278, 200, 96, 26),
        normal,
    );
    let switch_control = m.make(
        "BUTTON",
        "Switch control",
        tab | BS_OWNERDRAW,
        0,
        ID_SWITCH_CONTROL,
        (278, 228, 96, 26),
        normal,
    );
    let resume = m.make(
        "BUTTON",
        "Resume",
        tab | BS_OWNERDRAW,
        0,
        ID_RESUME,
        (278, 200, 96, 26),
        normal,
    );
    let autostart = m.make(
        "BUTTON",
        "Start Sky Bridge when Windows starts",
        BS_AUTOCHECKBOX | tab,
        0,
        ID_AUTOSTART,
        (28, 270, 346, 22),
        normal,
    );
    labels.push(m.make(
        "STATIC",
        "Emergency disconnect hotkey",
        0,
        0,
        0,
        (28, 302, 160, 16),
        small,
    ));
    let hotkey = m.make(
        "msctls_hotkey32",
        "",
        tab,
        WS_EX_CLIENTEDGE_BIT,
        ID_HOTKEY,
        (190, 298, 84, 24),
        normal,
    );
    m.make(
        "BUTTON",
        "Save",
        tab | BS_OWNERDRAW,
        0,
        ID_SAVE_HOTKEY,
        (280, 297, 94, 26),
        normal,
    );
    let hotkey_note = m.make("STATIC", "", 0, 0, 0, (28, 322, 346, 16), small);
    labels.push(hotkey_note);
    labels.push(m.make(
        "STATIC",
        "Approved viewers (connect again without asking you)",
        0,
        0,
        0,
        (28, 344, 346, 16),
        small,
    ));
    let trusted = m.make(
        "LISTBOX",
        "",
        LBS_NOTIFY_BIT | LBS_NOINTEGRALHEIGHT_BIT | WS_VSCROLL | tab,
        WS_EX_CLIENTEDGE_BIT,
        ID_TRUSTED_LIST,
        (28, 362, 240, 70),
        small,
    );
    let forget_viewer = m.make(
        "BUTTON",
        "Remove",
        tab | BS_OWNERDRAW,
        0,
        ID_FORGET_VIEWER,
        (280, 362, 94, 28),
        normal,
    );

    // Right: control another computer.
    headers.push(m.make(
        "STATIC",
        "Control a remote computer",
        0,
        0,
        0,
        (400, 8, 368, 20),
        bold,
    ));
    labels.push(m.make("STATIC", "Remote ID", 0, 0, 0, (414, 32, 200, 16), small));
    // A combo box: type a new ID, or pick a recent one from the dropdown. The height
    // covers the dropped-down list; Windows still draws the closed box at the top.
    let remote_id = m.make(
        "COMBOBOX",
        "",
        (CBS_DROPDOWN | CBS_AUTOHSCROLL) as u32 | tab,
        WS_EX_CLIENTEDGE_BIT,
        ID_REMOTE_ID,
        (414, 50, 338, 160),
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
        BS_OWNERDRAW | tab,
        0,
        ID_CONNECT,
        (414, 152, 140, 36),
        bold,
    );
    let remember_peer = m.make(
        "BUTTON",
        "Remember this ID && password",
        BS_AUTOCHECKBOX | tab,
        0,
        ID_REMEMBER_PEER,
        (562, 160, 190, 22),
        small,
    );
    let viewer_status = m.make("STATIC", "", 0, 0, 0, (414, 200, 338, 66), small);
    labels.push(m.make(
        "STATIC",
        "Ask the other person for the ID and password shown in their Sky Bridge window. \
         The first time, they click Allow; after that you connect straight away.",
        0,
        0,
        0,
        (414, 280, 338, 48),
        small,
    ));

    // Footer: the server.
    labels.push(m.make("STATIC", "Server", 0, 0, 0, (12, 496, 52, 18), small));
    let hub = m.make(
        "EDIT",
        "",
        ES_AUTOHSCROLL | tab,
        WS_EX_CLIENTEDGE_BIT,
        ID_HUB,
        (66, 490, 402, 28),
        normal,
    );
    m.make(
        "BUTTON",
        "Save",
        tab | BS_OWNERDRAW,
        0,
        ID_SAVE_HUB,
        (476, 489, 90, 30),
        normal,
    );

    SendMessageW(remote_id as HWND, CB_LIMITTEXT, 15, 0);
    SendMessageW(remote_pw as HWND, EM_SETLIMITTEXT, 32, 0);
    SendMessageW(set_pw as HWND, EM_SETLIMITTEXT, 32, 0);
    SendMessageW(current_pw as HWND, EM_SETLIMITTEXT, 32, 0);
    let cue = wide("Current password");
    SendMessageW(
        current_pw as HWND,
        EM_SETCUEBANNER,
        0,
        cue.as_ptr() as isize,
    );
    let cue = wide("New (8-24 letters/digits)");
    SendMessageW(set_pw as HWND, EM_SETCUEBANNER, 0, cue.as_ptr() as isize);
    set_text(hub, &shared.snapshot().hub);
    set_hotkey_box(hotkey, shared.snapshot().hotkey);
    for id in store::recent_peers() {
        let text = wide(&id);
        SendMessageW(remote_id as HWND, CB_ADDSTRING, 0, text.as_ptr() as isize);
    }
    if let Some((id, password)) = store::remembered_peer() {
        set_text(remote_id, &id);
        set_text(remote_pw, &password);
        set_check(remember_peer, true);
    }

    Ui {
        shared,
        id_value,
        pw_value,
        show_host_pw,
        current_pw,
        set_pw,
        status,
        viewer_status,
        remote_id,
        remote_pw,
        show_pw,
        connect,
        remember_peer,
        hub,
        autostart,
        hotkey,
        hotkey_note,
        trusted,
        forget_viewer,
        resume,
        disconnect_now,
        switch_control,
        labels,
        headers,
    }
}

/// Whether the host password is currently shown in clear (the eye button toggles it).
static HOST_PW_SHOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The hotkey box stores Shift/Ctrl/Alt in its own bit order; `RegisterHotKey` uses another.
fn hotkey_from_box(packed: u32) -> Hotkey {
    let flags = (packed >> 8) & 0xFF;
    let mut modifiers = 0;
    if flags & HOTKEYF_CONTROL != 0 {
        modifiers |= MOD_CONTROL_BIT;
    }
    if flags & HOTKEYF_ALT != 0 {
        modifiers |= MOD_ALT_BIT;
    }
    if flags & HOTKEYF_SHIFT != 0 {
        modifiers |= MOD_SHIFT_BIT;
    }
    Hotkey {
        modifiers,
        key: packed & 0xFF,
    }
}

fn hotkey_to_box(hotkey: Hotkey) -> u32 {
    let mut flags = 0;
    if hotkey.modifiers & MOD_CONTROL_BIT != 0 {
        flags |= HOTKEYF_CONTROL;
    }
    if hotkey.modifiers & MOD_ALT_BIT != 0 {
        flags |= HOTKEYF_ALT;
    }
    if hotkey.modifiers & MOD_SHIFT_BIT != 0 {
        flags |= HOTKEYF_SHIFT;
    }
    (flags << 8) | (hotkey.key & 0xFF)
}

fn set_hotkey_box(control: isize, hotkey: Hotkey) {
    // SAFETY: a live child window.
    unsafe {
        SendMessageW(
            control as HWND,
            HKM_SETHOTKEY,
            hotkey_to_box(hotkey) as WPARAM,
            0,
        )
    };
}

fn hotkey_box_value(control: isize) -> Hotkey {
    // SAFETY: a live child window.
    let packed = unsafe { SendMessageW(control as HWND, HKM_GETHOTKEY, 0, 0) } as u32;
    hotkey_from_box(packed)
}

/// Refill the approved-viewers list, keeping the selection where possible.
fn fill_trusted(control: isize) {
    // SAFETY: a live child window.
    unsafe {
        let selected = SendMessageW(control as HWND, LB_GETCURSEL, 0, 0);
        SendMessageW(control as HWND, LB_RESETCONTENT, 0, 0);
        for viewer in store::trusted_viewers() {
            let line = wide(&format!(
                "{}   from {}   since {}",
                viewer.short_id(),
                viewer.label,
                viewer.since
            ));
            SendMessageW(control as HWND, LB_ADDSTRING, 0, line.as_ptr() as LPARAM);
        }
        if selected >= 0 {
            SendMessageW(control as HWND, LB_SETCURSEL, selected as WPARAM, 0);
        }
    }
}

fn status_text(view: &View) -> String {
    let mut text = match &view.link {
        Link::Connecting => "Connecting to the server...".to_string(),
        Link::Online if view.blocked => format!(
            "Emergency disconnect ({}): every session was ended. New connections are refused until you click Resume (or for 5 minutes).",
            view.hotkey.label()
        ),
        Link::Online if view.in_session => format!(
            "A remote session is active on this computer. Press {} to end every session at once.",
            view.hotkey.label()
        ),
        Link::Online => "Online. Others can connect with this ID and password. New viewers need your Allow once; approved viewers connect straight away.".to_string(),
        Link::Offline(reason) => format!("Offline: {reason}. Retrying..."),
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
    let shown = HOST_PW_SHOWN.load(std::sync::atomic::Ordering::Relaxed);
    set_text(
        ui.pw_value,
        &if shown {
            password::display(&view.password)
        } else {
            "\u{25CF}".repeat(view.password.len())
        },
    );
    set_text(ui.show_host_pw, if shown { EYE_OFF } else { EYE });
    set_text(
        ui.hotkey_note,
        &format!(
            "Press the keys in the box, then Save. Current: {}. Ends every session at once; this computer stays online.",
            view.hotkey.label()
        ),
    );
    fill_trusted(ui.trusted);
    let viewers = host::connected_viewers();
    let mut status = status_text(&view);
    if viewers.len() > 1 {
        status.push_str("\r\nConnected: ");
        let parts: Vec<String> = viewers
            .iter()
            .map(|(_, peer, controls)| {
                format!(
                    "{peer} ({})",
                    if *controls { "controlling" } else { "watching" }
                )
            })
            .collect();
        status.push_str(&parts.join(", "));
    }
    set_text(ui.status, &status);
    set_text(ui.viewer_status, &view.viewer);
    set_check(ui.autostart, view.autostart);
    // SAFETY: a live child window.
    unsafe {
        ShowWindow(
            ui.disconnect_now as HWND,
            if view.in_session && !view.blocked {
                SW_SHOW
            } else {
                SW_HIDE
            },
        );
        ShowWindow(
            ui.switch_control as HWND,
            if viewers.len() > 1 && !view.blocked {
                SW_SHOW
            } else {
                SW_HIDE
            },
        );
        ShowWindow(
            ui.resume as HWND,
            if view.blocked { SW_SHOW } else { SW_HIDE },
        );
        EnableWindow(
            ui.forget_viewer as HWND,
            i32::from(!store::trusted_viewers().is_empty()),
        );
    }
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
        ID_SHOW_HOST_PW => {
            HOST_PW_SHOWN.fetch_xor(true, std::sync::atomic::Ordering::Relaxed);
            refresh();
        }
        ID_SET_PW => {
            let (current, typed) = (get_text(ui.current_pw), get_text(ui.set_pw));
            // Changing the password takes the current one: knowing it is the proof that
            // whoever is at this window is allowed to.
            if password::normalize(&current).as_deref() != Some(view.password.as_str()) {
                ui.shared.update(|v| {
                    v.notice =
                        "Type the current password first (use the eye button to see it).".into();
                });
                set_text(ui.current_pw, "");
                return;
            }
            match password::normalize(&typed) {
                Some(chosen) => match store::set_password(&chosen) {
                    Ok(()) => ui.shared.update(|v| {
                        v.password = chosen;
                        v.notice =
                            "Password changed. It stays this way until you change it again.".into();
                    }),
                    Err(error) => ui
                        .shared
                        .update(|v| v.notice = format!("Could not set the password: {error:#}")),
                },
                None => ui.shared.update(|v| {
                    v.notice =
                        "The new password must be 8 to 24 letters and digits, without 0, 1, O or I."
                            .into();
                }),
            }
            set_text(ui.current_pw, "");
            set_text(ui.set_pw, "");
        }
        ID_SAVE_HOTKEY => {
            let chosen = hotkey_box_value(ui.hotkey);
            match store::set_hotkey(chosen) {
                Ok(()) => {
                    let registered = host::apply_hotkey();
                    ui.shared.update(|v| {
                        v.hotkey = chosen;
                        v.notice = if registered {
                            format!("Emergency disconnect hotkey is now {}.", chosen.label())
                        } else {
                            format!(
                                "{} is used by another program and could not be registered. Choose a different combination.",
                                chosen.label()
                            )
                        };
                    });
                }
                Err(error) => {
                    set_hotkey_box(ui.hotkey, view.hotkey);
                    ui.shared.update(|v| v.notice = format!("{error:#}"));
                }
            }
        }
        ID_FORGET_VIEWER => {
            let selected = SendMessageW(ui.trusted as HWND, LB_GETCURSEL, 0, 0);
            let viewers = store::trusted_viewers();
            match usize::try_from(selected).ok().and_then(|i| viewers.get(i)) {
                Some(viewer) => match store::forget_viewer(&viewer.key) {
                    Ok(()) => ui.shared.update(|v| {
                        v.notice = "Viewer removed. It will be asked about again next time.".into();
                    }),
                    Err(error) => ui.shared.update(|v| v.notice = format!("{error:#}")),
                },
                None => ui.shared.update(|v| {
                    v.notice = if viewers.is_empty() {
                        "No approved viewers yet.".into()
                    } else {
                        "Select a viewer in the list first.".into()
                    };
                }),
            }
        }
        ID_RESUME => host::resume_connections(),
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
        ID_DISCONNECT_NOW => crate::host::request_disconnect(),
        ID_SWITCH_CONTROL => {
            let viewers = host::connected_viewers();
            let next = match viewers.iter().position(|(_, _, controls)| *controls) {
                Some(pos) => viewers.get(pos + 1).or_else(|| viewers.first()),
                None => viewers.first(),
            };
            if let Some((id, _, _)) = next {
                host::give_control(*id);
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
                return fail(
                    "Enter the password set on the other computer (8 to 24 letters and digits).",
                );
            };
            if view.hub.is_empty() {
                return fail("Set the server address first (bottom of this window).");
            }
            if is_checked(ui.remember_peer) {
                let _ = store::remember_peer(&proto::format_id(remote), &secret);
            } else {
                let _ = store::forget_peer();
            }
            let _ = store::note_recent_peer(&proto::format_id(remote));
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
        .zip(wide("Sky Bridge Remote Desktop").iter())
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
    AppendMenuW(menu, MF_STRING, MENU_OPEN, wide("Open Sky Bridge").as_ptr());
    AppendMenuW(
        menu,
        MF_STRING,
        MENU_DISCONNECT,
        wide("Disconnect everyone now").as_ptr(),
    );
    AppendMenuW(menu, MF_STRING, MENU_LOG, wide("View session log").as_ptr());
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
        MENU_LOG => {
            let path = wide(&store::log_file_path().to_string_lossy());
            let verb = wide("open");
            ShellExecuteW(
                window,
                verb.as_ptr(),
                path.as_ptr(),
                ptr::null(),
                ptr::null(),
                1,
            );
        }
        MENU_DISCONNECT => host::emergency_disconnect(),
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
    // Section headers sit directly on the window's grey background, not a white card.
    if let Some(ui) = ui {
        if ui.headers.contains(&control) {
            SetTextColor(device, DARK);
            SetBkMode(device, 1); // TRANSPARENT
            return *WINDOW_BG_BRUSH.get_or_init(|| CreateSolidBrush(WINDOW_BG) as isize)
                as LRESULT;
        }
    }
    let colour = match ui {
        None => DARK,
        Some(ui) if control == ui.id_value => ACCENT,
        Some(ui) if control == ui.pw_value => DARK,
        Some(ui) if control == ui.status => match ui.shared.snapshot() {
            View { blocked: true, .. } => RED,
            View {
                link: Link::Online, ..
            } => GREEN,
            View {
                link: Link::Offline(_),
                ..
            } => RED,
            View {
                link: Link::Connecting,
                ..
            } => GREY,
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

/// Paints the flat accent-style buttons (`BS_OWNERDRAW`): a filled or outlined rounded
/// rectangle plus centred text, instead of the default beveled Win32 button.
///
/// # Safety
/// `dis` must point at a valid `DRAWITEMSTRUCT` for a button this window owns.
unsafe fn draw_button(dis: &DRAWITEMSTRUCT) {
    let Some(kind) = button_kind(dis.CtlID as usize) else {
        return;
    };
    let hdc = dis.hDC;
    let rect = dis.rcItem;
    let disabled = dis.itemState & ODS_DISABLED != 0;
    let pressed = dis.itemState & ODS_SELECTED != 0;
    let focused = dis.itemState & ODS_FOCUS != 0;

    let (fill, border, text_colour) = if disabled {
        (WINDOW_BG, 0x00D0_D0D0, 0x00A0_A0A0)
    } else {
        match (kind, pressed) {
            (ButtonKind::Primary, false) => (ACCENT, ACCENT, 0x00FF_FFFF),
            (ButtonKind::Primary, true) => (ACCENT_PRESSED, ACCENT_PRESSED, 0x00FF_FFFF),
            (ButtonKind::Secondary, false) => (0x00FF_FFFF, ACCENT, ACCENT),
            (ButtonKind::Secondary, true) => (ACCENT_TINT, ACCENT, ACCENT),
        }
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
    SetTextColor(hdc, text_colour);
    let mut text = [0u16; 64];
    let len = GetWindowTextW(dis.hwndItem, text.as_mut_ptr(), text.len() as i32);
    let mut text_rect = rect;
    DrawTextW(
        hdc,
        text.as_ptr(),
        len,
        &mut text_rect,
        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
    );

    if focused && !disabled {
        let focus_pen = CreatePen(PS_SOLID, 1, border);
        let old_pen = SelectObject(hdc, focus_pen as _);
        let old_brush = SelectObject(hdc, GetStockObject(NULL_BRUSH));
        RoundRect(
            hdc,
            rect.left + 3,
            rect.top + 3,
            rect.right - 3,
            rect.bottom - 3,
            6,
            6,
        );
        SelectObject(hdc, old_pen);
        SelectObject(hdc, old_brush);
        DeleteObject(focus_pen as _);
    }
}

/// Paints the two rounded white "cards" the left and right sections sit on, over the
/// window's grey background.
///
/// # Safety
/// `window` must be valid; `hdc` must be the device context from `BeginPaint(window, ..)`.
unsafe fn paint_cards(window: HWND, hdc: HDC) {
    let dpi = GetDpiForWindow(window).max(96) as i32;
    let at = |v: i32| v * dpi / 96;
    let brush = CreateSolidBrush(0x00FF_FFFF);
    let pen = CreatePen(PS_SOLID, 1, CARD_BORDER);
    let old_brush = SelectObject(hdc, brush as _);
    let old_pen = SelectObject(hdc, pen as _);
    for &(x, y, w, h) in &[(12, 30, 378, CARD_HEIGHT), (398, 30, 370, CARD_HEIGHT)] {
        RoundRect(hdc, at(x), at(y), at(x + w), at(y + h), at(10), at(10));
    }
    SelectObject(hdc, old_brush);
    SelectObject(hdc, old_pen);
    DeleteObject(brush as _);
    DeleteObject(pen as _);
}

unsafe extern "system" fn window_proc(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_DRAWITEM => {
            draw_button(&*(lparam as *const DRAWITEMSTRUCT));
            1
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = std::mem::zeroed();
            let hdc = BeginPaint(window, &mut ps);
            paint_cards(window, hdc);
            EndPaint(window, &ps);
            0
        }
        // Minimizing hides to the tray, the same as closing: there is no point in a
        // minimized taskbar entry for an app meant to run quietly in the background.
        WM_SIZE if wparam as u32 == SIZE_MINIMIZED => {
            ShowWindow(window, SW_HIDE);
            0
        }
        WM_COMMAND => {
            // Only button clicks; edit-control notifications also arrive here.
            if (wparam >> 16) as u32 == 0 || (wparam >> 16) as u32 == 1 {
                on_command(window, wparam & 0xffff);
            }
            0
        }
        WM_REFRESH => {
            refresh();
            // Bring the window to the front the moment a session starts, so the person at
            // this computer sees it and its Disconnect button right away, even if it was
            // hidden in the tray.
            let in_session = UI.get().is_some_and(|ui| ui.shared.snapshot().in_session);
            if in_session && !WAS_IN_SESSION.swap(true, std::sync::atomic::Ordering::SeqCst) {
                ShowWindow(window, SW_SHOW);
                SetForegroundWindow(window);
            } else if !in_session {
                WAS_IN_SESSION.store(false, std::sync::atomic::Ordering::SeqCst);
            }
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
