//! What this computer remembers between runs, under `%APPDATA%\Harbor`:
//! its identity key and access password (both sealed with Windows DPAPI for this user)
//! and the server address.

use std::{fs, path::PathBuf};

use anyhow::{Context, Result};
use harbor_crypto::{
    keystore::{DpapiKeyStore, DpapiScope},
    Identity, KeyStore,
};
use harbor_link::password;

/// Address of the hub baked in at build time (`HARBOR_HUB=1.2.3.4:47900 cargo build`).
const BUILT_IN_HUB: Option<&str> = option_env!("HARBOR_HUB");

fn dir() -> PathBuf {
    std::env::var_os("APPDATA")
        .map_or_else(|| PathBuf::from("."), PathBuf::from)
        .join("Harbor")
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
