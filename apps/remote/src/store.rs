//! What this computer remembers between runs, under `%APPDATA%\Helm`:
//! its identity key and access password (both sealed with Windows DPAPI for this user)
//! and the server address.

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
    std::env::var_os("APPDATA")
        .map_or_else(|| PathBuf::from("."), PathBuf::from)
        .join("Helm")
}

fn keys() -> DpapiKeyStore {
    DpapiKeyStore::new(dir(), DpapiScope::CurrentUser)
}

/// This computer's identity, created on first run.
pub fn identity() -> Result<Identity> {
    let store = keys();
    if let Some(bytes) = store.load("identity")? {
        return Ok(Identity::from_secret_bytes(&bytes)?);
    }
    let identity = Identity::generate();
    store.store("identity", &*identity.to_secret_bytes())?;
    Ok(identity)
}

/// The access password, created on first run.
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
    new_password()
}

/// Replace the access password with a fresh random one.
pub fn new_password() -> Result<String> {
    let fresh = password::generate();
    keys().store("password", fresh.as_bytes())?;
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

fn setting_path() -> PathBuf {
    dir().join("settings.txt")
}

fn flag(name: &str) -> bool {
    fs::read_to_string(setting_path())
        .map(|text| text.lines().any(|line| line.trim() == format!("{name}=1")))
        .unwrap_or(false)
}

fn set_flag(name: &str, on: bool) -> Result<()> {
    let text = fs::read_to_string(setting_path()).unwrap_or_default();
    let mut lines: Vec<String> = text
        .lines()
        .filter(|line| !line.starts_with(&format!("{name}=")))
        .map(str::to_string)
        .collect();
    lines.push(format!("{name}={}", u8::from(on)));
    fs::create_dir_all(dir()).context("cannot create settings folder")?;
    fs::write(
        setting_path(),
        lines.join(
            "
",
        ),
    )
    .context("cannot save settings")
}

/// Whether connections are accepted without asking the person at this computer. Off by default.
pub fn unattended() -> bool {
    flag("unattended")
}

/// Turn unattended access on or off.
pub fn set_unattended(on: bool) -> Result<()> {
    set_flag("unattended", on)
}

/// Replace the access password automatically after each session ends. Off by default.
pub fn one_time_password() -> bool {
    flag("one_time_password")
}

/// Turn the one-time password behaviour on or off.
pub fn set_one_time_password(on: bool) -> Result<()> {
    set_flag("one_time_password", on)
}

/// A remembered peer (ID + password), so "Connect" can be clicked again without retyping.
/// The other computer still has to approve the connection as usual: this only fills the form.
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

/// Address of the Sky Bridge account server (control plane), e.g. `https://accounts.example.com`.
pub fn control_url() -> String {
    fs::read_to_string(dir().join("control.txt"))
        .ok()
        .map(|text| text.trim().to_string())
        .unwrap_or_default()
}

/// Remember the control-plane address.
pub fn save_control_url(url: &str) -> Result<()> {
    fs::create_dir_all(dir()).context("cannot create settings folder")?;
    fs::write(dir().join("control.txt"), url.trim())
        .context("cannot save the account server address")
}

/// A signed-in account session: the email it belongs to and the tokens issued for it.
/// Only `email` is shown today; the tokens are read back here for the device listing and
/// enrollment calls that come next.
#[allow(dead_code)]
pub struct AccountSession {
    pub email: String,
    pub access_token: String,
    pub refresh_token: String,
}

/// The signed-in account, if any (sealed with DPAPI, like the password).
pub fn account_session() -> Option<AccountSession> {
    let bytes = keys().load("account_session").ok()??;
    let text = String::from_utf8(bytes.to_vec()).ok()?;
    let mut parts = text.splitn(3, '\n');
    Some(AccountSession {
        email: parts.next()?.to_string(),
        access_token: parts.next()?.to_string(),
        refresh_token: parts.next()?.to_string(),
    })
}

/// Remember a signed-in account's tokens.
pub fn save_account_session(email: &str, access_token: &str, refresh_token: &str) -> Result<()> {
    keys()
        .store(
            "account_session",
            format!("{email}\n{access_token}\n{refresh_token}").as_bytes(),
        )
        .context("cannot save the account sign-in")
}

/// Forget the signed-in account.
pub fn forget_account_session() -> Result<()> {
    keys().remove("account_session").context("cannot sign out")
}

/// This computer's enrollment as a remote-desktop device, once signed in and enrolled.
pub fn device_enrollment() -> Option<(String, String)> {
    let bytes = keys().load("device_enrollment").ok()??;
    let text = String::from_utf8(bytes.to_vec()).ok()?;
    let (id, fingerprint) = text.split_once('\n')?;
    Some((id.to_string(), fingerprint.to_string()))
}

/// Remember this computer's device id and key fingerprint.
pub fn save_device_enrollment(device_id: &str, fingerprint: &str) -> Result<()> {
    keys()
        .store(
            "device_enrollment",
            format!("{device_id}\n{fingerprint}").as_bytes(),
        )
        .context("cannot save the device enrollment")
}

/// Forget this computer's device enrollment, e.g. after the control plane revokes it.
pub fn forget_device_enrollment() -> Result<()> {
    keys()
        .remove("device_enrollment")
        .context("cannot clear the device enrollment")
}

const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_NAME: &str = "Sky Bridge";

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Whether Helm starts (in the tray) when this user signs in to Windows.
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

/// Start Helm in the tray when this user signs in, or stop doing so.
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

    /// "Remember this ID & password" round-trips through the sealed store, and forgetting
    /// it clears it again — the save on tick, restore on next launch, must actually work.
    #[test]
    fn remember_peer_round_trips_and_forget_clears_it() {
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

    /// Noting a peer again moves it to the front instead of duplicating it, and the
    /// list never grows past the cap.
    #[test]
    fn recent_peers_dedupe_reorder_and_cap() {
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
