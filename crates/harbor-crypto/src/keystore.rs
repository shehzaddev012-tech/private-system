//! Sealed storage for secret key material.
//!
//! * [`FileKeyStore`] — one file per key in a directory; created with mode
//!   `0600` on Unix. Used by the Linux servers (the directory is a secrets
//!   volume) and by tests.
//! * [`DpapiKeyStore`] (Windows only) — the same layout, but every blob is
//!   sealed with the Windows Data Protection API before it touches disk, so
//!   only the same user (or the same machine, for the `LocalMachine` scope)
//!   can unseal it. Used by the host service and the developer client.
//!
//! Key names are restricted to `[A-Za-z0-9_.-]` to keep them path-safe.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use zeroize::Zeroizing;

use crate::{Error, Result};

/// Storage for secret bytes under a short name.
pub trait KeyStore: Send + Sync {
    /// Load the secret stored under `name`, if any.
    fn load(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>>;
    /// Store `secret` under `name`, replacing any previous value.
    fn store(&self, name: &str, secret: &[u8]) -> Result<()>;
    /// Remove the secret under `name`. Not an error if absent.
    fn remove(&self, name: &str) -> Result<()>;
}

fn validate_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.' || b == b'-')
        && !name.starts_with('.');
    if ok {
        Ok(())
    } else {
        Err(Error::KeyStore(format!("invalid key name `{name}`")))
    }
}

fn io_err(ctx: &str, e: std::io::Error) -> Error {
    Error::KeyStore(format!("{ctx}: {e}"))
}

/// Write `bytes` to `path` atomically (temp file + rename) with restrictive permissions.
fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| Error::KeyStore("key path has no parent".into()))?;
    fs::create_dir_all(dir).map_err(|e| io_err("create key dir", e))?;
    let tmp = path.with_extension("tmp");
    {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp).map_err(|e| io_err("open key file", e))?;
        f.write_all(bytes)
            .map_err(|e| io_err("write key file", e))?;
        f.sync_all().map_err(|e| io_err("sync key file", e))?;
    }
    fs::rename(&tmp, path).map_err(|e| io_err("rename key file", e))
}

/// Plain files in a directory. The directory is expected to be a secrets volume
/// or otherwise access-controlled; on Unix each file is created `0600`.
#[derive(Clone, Debug)]
pub struct FileKeyStore {
    dir: PathBuf,
}

impl FileKeyStore {
    /// Store in `dir` (created on first write).
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn path(&self, name: &str) -> Result<PathBuf> {
        validate_name(name)?;
        Ok(self.dir.join(format!("{name}.key")))
    }
}

impl KeyStore for FileKeyStore {
    fn load(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        match fs::read(self.path(name)?) {
            Ok(b) => Ok(Some(Zeroizing::new(b))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_err("read key file", e)),
        }
    }

    fn store(&self, name: &str, secret: &[u8]) -> Result<()> {
        write_private(&self.path(name)?, secret)
    }

    fn remove(&self, name: &str) -> Result<()> {
        match fs::remove_file(self.path(name)?) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(io_err("remove key file", e)),
        }
    }
}

#[cfg(windows)]
pub use dpapi::{DpapiKeyStore, DpapiScope};

#[cfg(windows)]
#[allow(unsafe_code)]
mod dpapi {
    use std::path::PathBuf;

    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE,
            CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
    };
    use zeroize::Zeroizing;

    use super::{validate_name, write_private, KeyStore};
    use crate::{Error, Result};

    /// Who may unseal the blobs.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum DpapiScope {
        /// Only the user account that sealed them (developer client).
        CurrentUser,
        /// Any process on this machine with access to the file (host service,
        /// which runs as `SYSTEM` and protects the directory with an ACL).
        LocalMachine,
    }

    /// Files sealed with the Windows Data Protection API.
    #[derive(Clone, Debug)]
    pub struct DpapiKeyStore {
        dir: PathBuf,
        scope: DpapiScope,
    }

    impl DpapiKeyStore {
        /// Store sealed blobs in `dir`.
        pub fn new(dir: impl Into<PathBuf>, scope: DpapiScope) -> Self {
            Self {
                dir: dir.into(),
                scope,
            }
        }

        fn path(&self, name: &str) -> Result<PathBuf> {
            validate_name(name)?;
            Ok(self.dir.join(format!("{name}.dpapi")))
        }

        fn flags(&self) -> u32 {
            let mut f = CRYPTPROTECT_UI_FORBIDDEN;
            if self.scope == DpapiScope::LocalMachine {
                f |= CRYPTPROTECT_LOCAL_MACHINE;
            }
            f
        }
    }

    /// Run `f` on a DPAPI blob, copying the result out and freeing the Windows allocation.
    fn call(input: &[u8], flags: u32, protect: bool) -> Result<Zeroizing<Vec<u8>>> {
        let inp = CRYPT_INTEGER_BLOB {
            cbData: input.len() as u32,
            pbData: input.as_ptr() as *mut u8,
        };
        let mut out = CRYPT_INTEGER_BLOB {
            cbData: 0,
            pbData: std::ptr::null_mut(),
        };
        // SAFETY: `inp` points at `input`, which outlives the call; `out` is written by the
        // API and freed with LocalFree below exactly once. Null is permitted for the optional
        // description, entropy, reserved and prompt parameters.
        let ok = unsafe {
            if protect {
                CryptProtectData(
                    &inp,
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    flags,
                    &mut out,
                )
            } else {
                CryptUnprotectData(
                    &inp,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    std::ptr::null(),
                    std::ptr::null(),
                    flags,
                    &mut out,
                )
            }
        };
        if ok == 0 || out.pbData.is_null() {
            return Err(Error::KeyStore(format!(
                "DPAPI {} failed (os error {})",
                if protect { "protect" } else { "unprotect" },
                std::io::Error::last_os_error()
            )));
        }
        // SAFETY: the API guarantees `pbData` points to `cbData` readable bytes.
        let bytes = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
        // SAFETY: `pbData` was allocated by DPAPI with LocalAlloc and is freed exactly once here.
        unsafe { LocalFree(out.pbData as *mut _) };
        Ok(Zeroizing::new(bytes))
    }

    impl KeyStore for DpapiKeyStore {
        fn load(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
            let sealed = match std::fs::read(self.path(name)?) {
                Ok(b) => b,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(Error::KeyStore(format!("read sealed key: {e}"))),
            };
            call(&sealed, self.flags(), false).map(Some)
        }

        fn store(&self, name: &str, secret: &[u8]) -> Result<()> {
            let sealed = call(secret, self.flags(), true)?;
            write_private(&self.path(name)?, &sealed)
        }

        fn remove(&self, name: &str) -> Result<()> {
            match std::fs::remove_file(self.path(name)?) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(Error::KeyStore(format!("remove sealed key: {e}"))),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_store_roundtrip_and_remove() {
        let dir = tempfile::tempdir().unwrap();
        let ks = FileKeyStore::new(dir.path().join("keys"));
        assert!(ks.load("ticket").unwrap().is_none());
        ks.store("ticket", b"secret-bytes").unwrap();
        assert_eq!(&**ks.load("ticket").unwrap().unwrap(), b"secret-bytes");
        ks.store("ticket", b"v2").unwrap();
        assert_eq!(&**ks.load("ticket").unwrap().unwrap(), b"v2");
        ks.remove("ticket").unwrap();
        assert!(ks.load("ticket").unwrap().is_none());
        ks.remove("ticket").unwrap();
    }

    #[test]
    fn names_are_path_safe() {
        let dir = tempfile::tempdir().unwrap();
        let ks = FileKeyStore::new(dir.path());
        for bad in ["", "../x", "a/b", ".hidden", "a b", &"x".repeat(65)] {
            assert!(ks.store(bad, b"x").is_err(), "{bad:?} should be rejected");
        }
        ks.store("Ok_name.v1-2", b"x").unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let ks = FileKeyStore::new(dir.path());
        ks.store("k", b"x").unwrap();
        let mode = fs::metadata(dir.path().join("k.key"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_roundtrip_is_sealed_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let ks = DpapiKeyStore::new(dir.path(), DpapiScope::CurrentUser);
        ks.store("id", b"identity-secret").unwrap();
        let on_disk = fs::read(dir.path().join("id.dpapi")).unwrap();
        assert!(!on_disk
            .windows(b"identity-secret".len())
            .any(|w| w == b"identity-secret"));
        assert_eq!(&**ks.load("id").unwrap().unwrap(), b"identity-secret");
        assert!(ks.load("missing").unwrap().is_none());
        // Corrupted blob fails to unseal rather than returning garbage.
        fs::write(dir.path().join("id.dpapi"), b"garbage").unwrap();
        assert!(ks.load("id").is_err());
    }
}
