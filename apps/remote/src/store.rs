//! What this computer remembers between runs, under `%APPDATA%\Sky Bridge`:
//! its identity key and access password (both sealed with Windows DPAPI for this user),
//! the viewers it has approved, the server address and a few settings.

use std::{fs, path::PathBuf};

use anyhow::{Context, Result};
use harbor_crypto::{
    keystore::{DpapiKeyStore, DpapiScope},
    Identity, KeyStore,
};
use harbor_link::password;

/// Address of the hub baked in at build time (`HELM_HUB=1.2.3.4:47900 cargo build`).
const BUILT_IN_HUB: Option<&str> = option_env!("HELM_HUB");

fn dir() -> PathBuf {
    // Tests point this at a scratch folder so they never touch the real settings.
    if let Some(custom) = std::env::var_os("SKYBRIDGE_DATA_DIR") {
        return PathBuf::from(custom);
    }
    let base = std::env::var_os("APPDATA").map_or_else(|| PathBuf::from("."), PathBuf::from);
    let current = base.join("Sky Bridge");
    // Earlier builds kept everything under the old product name. Carry it over once, so
    // this computer keeps its ID, key and password after the rename.
    if !current.exists() {
        let old = base.join("Helm");
        if old.exists() {
            let _ = fs::rename(&old, &current);
        }
    }
    current
}

fn keys() -> DpapiKeyStore {
    DpapiKeyStore::new(dir(), DpapiScope::CurrentUser)
}

/// This computer's identity, created on first run. The same key is used when sharing this
/// computer and when connecting to another one, so the other side can recognise it.
pub fn identity() -> Result<Identity> {
    let store = keys();
    if let Some(bytes) = store.load("identity")? {
        return Ok(Identity::from_secret_bytes(&bytes)?);
    }
    let identity = Identity::generate();
    store.store("identity", &*identity.to_secret_bytes())?;
    Ok(identity)
}

/// The access password. A random one is created on first run; after that it only ever
/// changes when the person at this computer sets a new one.
pub fn password() -> Result<String> {
    let store = keys();
    if let Some(bytes) = store.load("password")? {
        if let Some(valid) = String::from_utf8(bytes.to_vec())
            .ok()
            .and_then(|text| password::normalize(&text))
        {
            return Ok(valid);
        }
    }
    let fresh = password::generate();
    store.store("password", fresh.as_bytes())?;
    Ok(fresh)
}

/// Replace the access password with one the person chose themselves. `chosen` must already
/// be a normalized (valid) password; this just seals and stores it.
pub fn set_password(chosen: &str) -> Result<()> {
    keys().store("password", chosen.as_bytes())?;
    Ok(())
}

/// The hub address: saved setting, else the built-in one, else empty.
pub fn hub() -> String {
    fs::read_to_string(dir().join("server.txt"))
        .ok()
        .map(|text| text.trim().to_string())
        .filter(|text| !text.is_empty())
        .or_else(|| BUILT_IN_HUB.map(str::to_string))
        .unwrap_or_default()
}

/// Remember a hub address.
pub fn save_hub(address: &str) -> Result<()> {
    fs::create_dir_all(dir()).context("cannot create settings folder")?;
    fs::write(dir().join("server.txt"), address.trim()).context("cannot save the server address")
}

/// The global key combination that ends every remote session at once.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Hotkey {
    /// `MOD_CONTROL` bits, as `RegisterHotKey` takes them.
    pub modifiers: u32,
    /// Virtual-key code.
    pub key: u32,
}

const MOD_CONTROL: u32 = 2;

impl Hotkey {
    /// The one shortcut: Ctrl+O (0x4F is the letter O). Chosen because function keys
    /// often need the Fn key on laptops, which made the old F12 combination unreliable.
    pub const DEFAULT: Hotkey = Hotkey {
        modifiers: MOD_CONTROL,
        key: 0x4F,
    };
}

/// The emergency disconnect hotkey. Fixed at Ctrl+O: one shortcut, nothing to set.
pub fn hotkey() -> Hotkey {
    Hotkey::DEFAULT
}

/// A viewer the person at this computer has approved once. It may connect again, with the
/// password, without being asked about each time.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TrustedViewer {
    /// The viewer's public key, which the handshake proves it holds.
    pub key: [u8; 32],
    /// When it was approved, local time.
    pub since: String,
    /// Where it connected from when approved, for telling entries apart.
    pub label: String,
}

impl TrustedViewer {
    /// A short, human-readable form of the key.
    pub fn short_id(&self) -> String {
        let hex = data_encoding::HEXUPPER.encode(&self.key[..4]);
        format!("{}-{}", &hex[..4], &hex[4..])
    }
}

fn trusted_path() -> PathBuf {
    dir().join("approved-viewers.txt")
}

/// Every approved viewer, oldest first.
pub fn trusted_viewers() -> Vec<TrustedViewer> {
    fs::read_to_string(trusted_path())
        .map(|text| {
            text.lines()
                .filter_map(|line| {
                    let mut parts = line.splitn(3, '\t');
                    let key = data_encoding::HEXLOWER
                        .decode(parts.next()?.as_bytes())
                        .ok()?;
                    Some(TrustedViewer {
                        key: key.try_into().ok()?,
                        since: parts.next().unwrap_or_default().to_string(),
                        label: parts.next().unwrap_or_default().to_string(),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn save_trusted(viewers: &[TrustedViewer]) -> Result<()> {
    let lines: Vec<String> = viewers
        .iter()
        .map(|v| {
            format!(
                "{}\t{}\t{}",
                data_encoding::HEXLOWER.encode(&v.key),
                v.since,
                v.label.replace(['\t', '\n', '\r'], " ")
            )
        })
        .collect();
    fs::create_dir_all(dir()).context("cannot create settings folder")?;
    fs::write(trusted_path(), lines.join("\n")).context("cannot save the approved viewers")
}

/// Whether `key` belongs to an approved viewer.
pub fn is_trusted(key: &[u8; 32]) -> bool {
    trusted_viewers().iter().any(|v| v.key == *key)
}

/// Remember `key` as approved. Approving the same viewer again changes nothing.
pub fn trust_viewer(key: [u8; 32], label: &str) -> Result<()> {
    let mut viewers = trusted_viewers();
    if viewers.iter().any(|v| v.key == key) {
        return Ok(());
    }
    viewers.push(TrustedViewer {
        key,
        since: now_local_string(),
        label: label.to_string(),
    });
    save_trusted(&viewers)
}

/// Stop trusting `key`: its next connection is asked about again.
pub fn forget_viewer(key: &[u8; 32]) -> Result<()> {
    let mut viewers = trusted_viewers();
    viewers.retain(|v| v.key != *key);
    save_trusted(&viewers)
}

/// A remembered peer (ID + password), so "Connect" can be clicked again without retyping.
pub fn remembered_peer() -> Option<(String, String)> {
    let bytes = keys().load("remembered_peer").ok()??;
    let text = String::from_utf8(bytes.to_vec()).ok()?;
    let (id, password) = text.split_once('\n')?;
    Some((id.to_string(), password.to_string()))
}

/// Remember a peer's ID and password for next time.
pub fn remember_peer(id: &str, password: &str) -> Result<()> {
    keys()
        .store("remembered_peer", format!("{id}\n{password}").as_bytes())
        .context("cannot remember this peer")
}

/// Forget the remembered peer.
pub fn forget_peer() -> Result<()> {
    keys()
        .remove("remembered_peer")
        .context("cannot forget this peer")
}

/// Recent connections kept, most recent first.
const MAX_RECENT: usize = 5;

fn recent_path() -> PathBuf {
    dir().join("recent.txt")
}

/// IDs connected to recently (not the passwords, which are never written in plain
/// text), most recent first, for a quick pick list on the connect form.
pub fn recent_peers() -> Vec<String> {
    fs::read_to_string(recent_path())
        .map(|text| text.lines().map(str::to_string).collect())
        .unwrap_or_default()
}

/// Move `id` to the front of the recent list, adding it if new, and trim the rest.
pub fn note_recent_peer(id: &str) -> Result<()> {
    let mut recent = recent_peers();
    recent.retain(|existing| existing != id);
    recent.insert(0, id.to_string());
    recent.truncate(MAX_RECENT);
    fs::create_dir_all(dir()).context("cannot create settings folder")?;
    fs::write(recent_path(), recent.join("\n")).context("cannot save recent connections")
}

fn log_path() -> PathBuf {
    dir().join("sessions.txt")
}

/// Where the session log lives, so it can be opened in a text viewer.
pub fn log_file_path() -> PathBuf {
    log_path()
}

/// Oldest entries are dropped once the log grows past this many lines.
const MAX_LOG_LINES: usize = 500;

fn now_local_string() -> String {
    use windows_sys::Win32::{Foundation::SYSTEMTIME, System::SystemInformation::GetLocalTime};
    let mut now: SYSTEMTIME = unsafe { std::mem::zeroed() };
    // SAFETY: a correctly sized, zero-initialised struct that the call fills in.
    unsafe { GetLocalTime(&mut now) };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}",
        now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute
    )
}

fn append_log(line: &str) -> Result<()> {
    fs::create_dir_all(dir()).context("cannot create settings folder")?;
    let mut lines: Vec<String> = fs::read_to_string(log_path())
        .map(|text| text.lines().map(str::to_string).collect())
        .unwrap_or_default();
    lines.push(line.to_string());
    if lines.len() > MAX_LOG_LINES {
        let excess = lines.len() - MAX_LOG_LINES;
        lines.drain(0..excess);
    }
    fs::write(log_path(), lines.join("\n")).context("cannot write the session log")
}

/// Record that `peer` connected and stayed for about `minutes` minutes.
pub fn log_session(peer: &str, minutes: u64) -> Result<()> {
    append_log(&format!(
        "{}  connected from {peer}, {minutes} min",
        now_local_string()
    ))
}

/// Record that a connection attempt from `peer` was declined.
pub fn log_declined(peer: &str) -> Result<()> {
    append_log(&format!(
        "{}  declined a connection from {peer}",
        now_local_string()
    ))
}

/// Record that every session was ended with the emergency hotkey.
pub fn log_emergency() -> Result<()> {
    append_log(&format!(
        "{}  emergency disconnect: every session ended",
        now_local_string()
    ))
}

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_NAME: &str = "Sky Bridge";

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Whether Sky Bridge starts (in the tray) when this user signs in to Windows.
pub fn autostart() -> bool {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY_CURRENT_USER, KEY_QUERY_VALUE,
    };
    let (key_path, name) = (wide(RUN_KEY), wide(RUN_NAME));
    // SAFETY: NUL-terminated strings; the key is closed again.
    unsafe {
        let mut key = std::ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            key_path.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut key,
        ) != 0
        {
            return false;
        }
        let found = RegQueryValueExW(
            key,
            name.as_ptr(),
            std::ptr::null(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        ) == 0;
        RegCloseKey(key);
        found
    }
}

/// Start Sky Bridge in the tray when this user signs in, or stop doing so. Turning it on
/// again rewrites the entry, so it always points at the program as it is now.
pub fn set_autostart(on: bool) -> Result<()> {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegSetValueExW, HKEY_CURRENT_USER,
        KEY_SET_VALUE, REG_SZ,
    };
    let (key_path, name) = (wide(RUN_KEY), wide(RUN_NAME));
    let command = wide(&format!(
        "\"{}\" --tray",
        std::env::current_exe()?.display()
    ));
    // SAFETY: NUL-terminated strings; the key is closed again.
    unsafe {
        let mut key = std::ptr::null_mut();
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            key_path.as_ptr(),
            0,
            KEY_SET_VALUE,
            &mut key,
        ) != 0
        {
            anyhow::bail!("cannot open the Windows startup list");
        }
        // Earlier builds used another name; never start twice.
        let _ = RegDeleteValueW(key, wide("Helm").as_ptr());
        let _ = RegDeleteValueW(key, wide("Malik").as_ptr());
        let _ = RegDeleteValueW(key, wide("Vatt").as_ptr());
        let status = if on {
            RegSetValueExW(
                key,
                name.as_ptr(),
                0,
                REG_SZ,
                command.as_ptr().cast(),
                (command.len() * 2) as u32,
            )
        } else {
            let _ = RegDeleteValueW(key, name.as_ptr());
            0
        };
        RegCloseKey(key);
        anyhow::ensure!(status == 0, "cannot change the Windows startup list");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every test works in its own scratch folder, never in the real settings folder of
    /// whoever runs the tests (which may be the computer's live Sky Bridge).
    fn scratch() {
        static DIR: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
        let dir = DIR.get_or_init(|| {
            let dir = std::env::temp_dir().join(format!("skybridge-test-{}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            std::env::set_var("SKYBRIDGE_DATA_DIR", &dir);
            dir
        });
        assert_eq!(super::dir(), *dir);
    }

    /// "Remember this ID & password" round-trips through the sealed store, and forgetting
    /// it clears it again — the save on tick, restore on next launch, must actually work.
    #[test]
    fn remember_peer_round_trips_and_forget_clears_it() {
        scratch();
        let previous = remembered_peer();

        remember_peer("123456789", "abcdefghijkl").unwrap();
        assert_eq!(
            remembered_peer(),
            Some(("123456789".to_string(), "abcdefghijkl".to_string()))
        );

        forget_peer().unwrap();
        assert_eq!(remembered_peer(), None);

        if let Some((id, password)) = previous {
            remember_peer(&id, &password).unwrap();
        }
    }

    /// A password the person chose survives a "restart" (a fresh read from the store)
    /// unchanged, and is never replaced by a generated one.
    #[test]
    fn chosen_password_persists_until_changed() {
        scratch();
        let previous = password().unwrap();

        set_password("ABCDEFGHJKLM").unwrap();
        assert_eq!(password().unwrap(), "ABCDEFGHJKLM");
        assert_eq!(password().unwrap(), "ABCDEFGHJKLM");
        set_password("MYSECRET2345").unwrap();
        assert_eq!(password().unwrap(), "MYSECRET2345");

        set_password(&previous).unwrap();
    }

    /// Approving a viewer is remembered across reads, approving it twice keeps one entry,
    /// a different key is never trusted by accident, and revoking works.
    #[test]
    fn trusted_viewers_round_trip_dedupe_and_revoke() {
        scratch();
        let previous = trusted_viewers();

        let (a, b) = ([7u8; 32], [8u8; 32]);
        forget_viewer(&a).unwrap();
        forget_viewer(&b).unwrap();
        assert!(!is_trusted(&a));

        trust_viewer(a, "1.2.3.4").unwrap();
        trust_viewer(a, "1.2.3.4").unwrap();
        assert!(is_trusted(&a));
        assert!(!is_trusted(&b));
        assert_eq!(trusted_viewers().iter().filter(|v| v.key == a).count(), 1);
        let entry = trusted_viewers().into_iter().find(|v| v.key == a).unwrap();
        assert_eq!(entry.label, "1.2.3.4");
        assert_eq!(entry.short_id(), "0707-0707");

        forget_viewer(&a).unwrap();
        assert!(!is_trusted(&a));

        save_trusted(&previous).unwrap();
    }

    /// Noting a peer again moves it to the front instead of duplicating it, and the
    /// list never grows past the cap.
    #[test]
    fn recent_peers_dedupe_reorder_and_cap() {
        scratch();
        let previous = recent_peers();

        for id in ["111", "222", "333", "444", "555", "666"] {
            note_recent_peer(id).unwrap();
        }
        assert_eq!(recent_peers(), ["666", "555", "444", "333", "222"]);

        note_recent_peer("444").unwrap();
        assert_eq!(recent_peers(), ["444", "666", "555", "333", "222"]);

        fs::write(recent_path(), previous.join("\n")).unwrap();
    }

    /// Both kinds of entry land in the log, newest last, and old entries are trimmed
    /// once it grows past the cap.
    #[test]
    fn session_log_records_entries_and_caps_its_length() {
        scratch();
        let previous = fs::read_to_string(log_path()).unwrap_or_default();

        log_session("1.2.3.4", 5).unwrap();
        log_declined("9.9.9.9").unwrap();
        let text = fs::read_to_string(log_path()).unwrap();
        assert!(text
            .lines()
            .next_back()
            .unwrap()
            .contains("declined a connection from 9.9.9.9"));
        let connected_line = text
            .lines()
            .rev()
            .find(|line| line.contains("1.2.3.4"))
            .unwrap();
        assert!(connected_line.contains("connected from 1.2.3.4, 5 min"));

        for _ in 0..MAX_LOG_LINES {
            log_session("5.5.5.5", 0).unwrap();
        }
        assert_eq!(
            fs::read_to_string(log_path()).unwrap().lines().count(),
            MAX_LOG_LINES
        );

        fs::write(log_path(), previous).unwrap();
    }
}
