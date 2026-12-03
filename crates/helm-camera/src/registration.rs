//! COM registration of the Helm Camera media source (`helm_vcam.dll`).
//!
//! The Frame Server service (`svchost -k Camera`, account `NT AUTHORITY\LocalService`) creates the
//! media source with `CoCreateInstance(CLSID)`. Two registration modes are supported:
//!
//! * **Machine** ([`register_machine`]): `HKLM\SOFTWARE\Classes\CLSID\{..}` pointing at a DLL in a
//!   protected directory such as `C:\Program Files\Helm`. Needs administrator rights once (an
//!   installer step); this is what Microsoft's VirtualCamera sample does.
//! * **Current user** ([`install_for_current_user`]): `HKCU\Software\Classes\CLSID\{..}` plus a copy
//!   of the DLL under `%LOCALAPPDATA%\Helm\VirtualCamera`, with an ACL that lets LocalService and the
//!   FrameServer service SID read and execute that one file (no rights on the directories are needed
//!   because every account has the "bypass traverse checking" privilege). No administrator rights.
//!   Whether the Frame Server honours a per-user registration is decided by Windows, see the crate
//!   documentation / verification notes.

use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SetNamedSecurityInfoW, SDDL_REVISION_1,
    SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    GetSecurityDescriptorDacl, ACL, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    UNPROTECTED_DACL_SECURITY_INFORMATION,
};
use windows::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegGetValueW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
    RRF_RT_REG_SZ,
};
use windows_core::{HSTRING, PCWSTR};

use crate::{Context, Error, Result, VCAM_CLSID, VCAM_DLL_NAME};

/// Read + execute for LocalService and the FrameServer service SID, added to the inherited ACL.
const DLL_SDDL: &str = "D:(A;;0x1200a9;;;LS)\
(A;;0x1200a9;;;S-1-5-80-3915894004-2104103821-3047269622-1811662266-774708259)";

fn clsid_key() -> String {
    format!("Software\\Classes\\CLSID\\{VCAM_CLSID}")
}

fn win32(context: &str, code: WIN32_ERROR) -> Result<()> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(Error::win(
            context,
            windows_core::Error::from_hresult(code.to_hresult()),
        ))
    }
}

fn read_inproc_server(root: HKEY) -> Option<PathBuf> {
    let key = HSTRING::from(format!("{}\\InprocServer32", clsid_key()));
    let mut buf = vec![0u16; 1024];
    let mut size = (buf.len() * 2) as u32;
    // SAFETY: buffer and size describe valid memory.
    let rc = unsafe {
        RegGetValueW(
            root,
            &key,
            PCWSTR::null(),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut size),
        )
    };
    if rc != ERROR_SUCCESS {
        return None;
    }
    let len = (size as usize / 2).saturating_sub(1);
    Some(PathBuf::from(String::from_utf16_lossy(&buf[..len])))
}

/// DLL registered in HKLM (installer mode), if any.
pub fn machine_registration() -> Option<PathBuf> {
    read_inproc_server(HKEY_LOCAL_MACHINE)
}

/// DLL registered in HKCU (per-user mode), if any.
pub fn user_registration() -> Option<PathBuf> {
    read_inproc_server(HKEY_CURRENT_USER)
}

fn write_registration(root: HKEY, dll: &Path) -> Result<()> {
    let key_name = HSTRING::from(format!("{}\\InprocServer32", clsid_key()));
    let mut key = HKEY::default();
    // SAFETY: valid key name and out pointer.
    let rc = unsafe {
        RegCreateKeyExW(
            root,
            &key_name,
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            None,
            &mut key,
            None,
        )
    };
    win32("creating the COM registration key", rc)?;
    let set = |name: Option<&str>, value: &str| -> Result<()> {
        let data: Vec<u8> = value
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        let name = name.map(HSTRING::from);
        let name_ptr = name.as_ref().map_or(PCWSTR::null(), |n| PCWSTR(n.as_ptr()));
        // SAFETY: key is open; data is a NUL-terminated UTF-16 string.
        win32("writing the COM registration", unsafe {
            RegSetValueExW(key, name_ptr, None, REG_SZ, Some(&data))
        })
    };
    let result =
        set(None, &dll.to_string_lossy()).and_then(|_| set(Some("ThreadingModel"), "Both"));
    // SAFETY: key was opened above.
    unsafe {
        let _ = RegCloseKey(key);
    }
    result
}

fn delete_registration(root: HKEY) -> Result<()> {
    let key = HSTRING::from(clsid_key());
    // SAFETY: valid key name.
    let rc = unsafe { RegDeleteTreeW(root, &key) };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    win32("deleting the COM registration", rc)?;
    // RegDeleteTree leaves the (now empty) key itself.
    let rc = unsafe { windows::Win32::System::Registry::RegDeleteKeyW(root, &key) };
    if rc == ERROR_FILE_NOT_FOUND {
        return Ok(());
    }
    win32("deleting the COM registration", rc)
}

/// Registers `dll` machine-wide (HKLM). Requires an elevated process; meant for an installer that
/// has put the DLL in a directory only administrators can write (e.g. `C:\Program Files\Helm`).
pub fn register_machine(dll: &Path) -> Result<()> {
    write_registration(HKEY_LOCAL_MACHINE, dll)
}

/// Removes the machine-wide registration (elevated).
pub fn unregister_machine() -> Result<()> {
    delete_registration(HKEY_LOCAL_MACHINE)
}

/// Directory holding the per-user copy of the DLL: `%LOCALAPPDATA%\Helm\VirtualCamera`.
/// `HELM_VCAM_INSTALL_DIR` overrides it (diagnostics / custom deployments).
pub fn user_install_dir() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("HELM_VCAM_INSTALL_DIR") {
        return Ok(PathBuf::from(dir));
    }
    let base =
        std::env::var_os("LOCALAPPDATA").ok_or_else(|| Error::new("LOCALAPPDATA is not set"))?;
    Ok(PathBuf::from(base).join("Helm").join("VirtualCamera"))
}

fn fnv1a(data: &[u8]) -> u64 {
    data.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &b| {
        (h ^ b as u64).wrapping_mul(0x0100_0000_01b3)
    })
}

/// Grants LocalService and the FrameServer service read + execute on `file`.
pub fn grant_frame_server_access(file: &Path) -> Result<()> {
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: valid SDDL and out pointer.
    unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            &HSTRING::from(DLL_SDDL),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )
    }
    .ctx("building the DLL security descriptor")?;
    let mut present = windows_core::BOOL::default();
    let mut defaulted = windows_core::BOOL::default();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    // SAFETY: sd is a valid descriptor.
    let result = unsafe { GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) }
        .ctx("reading the DLL security descriptor")
        .and_then(|_| {
            // SAFETY: valid path and ACL; UNPROTECTED keeps the inherited ACEs (user, SYSTEM, admins).
            let rc = unsafe {
                SetNamedSecurityInfoW(
                    &HSTRING::from(file.as_os_str()),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | UNPROTECTED_DACL_SECURITY_INFORMATION,
                    None,
                    None,
                    Some(dacl),
                    None,
                )
            };
            win32("setting the DLL permissions", rc)
        });
    // SAFETY: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe {
        windows::Win32::Foundation::LocalFree(Some(windows::Win32::Foundation::HLOCAL(sd.0)))
    };
    result
}

/// Copies `source_dll` to [`user_install_dir`] (content-addressed file name, so a copy that the
/// Frame Server still has loaded is never overwritten), makes it readable for the Frame Server and
/// registers it in HKCU. Returns the installed path. No administrator rights needed.
pub fn install_for_current_user(source_dll: &Path) -> Result<PathBuf> {
    let bytes = std::fs::read(source_dll)
        .map_err(|e| Error::new(format!("reading {}: {e}", source_dll.display())))?;
    let dir = user_install_dir()?;
    std::fs::create_dir_all(&dir)
        .map_err(|e| Error::new(format!("creating {}: {e}", dir.display())))?;
    let stem = VCAM_DLL_NAME.trim_end_matches(".dll");
    let target = dir.join(format!("{stem}-{:016x}.dll", fnv1a(&bytes)));
    if std::fs::read(&target).ok().as_deref() != Some(&bytes[..]) {
        std::fs::write(&target, &bytes)
            .map_err(|e| Error::new(format!("writing {}: {e}", target.display())))?;
    }
    grant_frame_server_access(&target)?;
    write_registration(HKEY_CURRENT_USER, &target)?;
    // Best effort: remove older copies that are no longer loaded anywhere.
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path != target && path.extension().is_some_and(|e| e == "dll") {
                let _ = std::fs::remove_file(path);
            }
        }
    }
    Ok(target)
}

/// Removes the per-user registration and the copied DLLs (copies still loaded by the Frame Server
/// are left behind and removed by the next install).
pub fn unregister_current_user() -> Result<()> {
    delete_registration(HKEY_CURRENT_USER)?;
    if let Ok(dir) = user_install_dir() {
        if let Ok(entries) = std::fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let _ = std::fs::remove_file(entry.path());
            }
        }
        let _ = std::fs::remove_dir(&dir);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clsid_constants_agree() {
        let parsed = windows_core::GUID::try_from(&VCAM_CLSID[1..VCAM_CLSID.len() - 1]).unwrap();
        assert_eq!(
            parsed,
            windows_core::GUID::from_u128(crate::VCAM_CLSID_U128)
        );
    }

    #[test]
    fn hash_is_stable() {
        assert_eq!(fnv1a(b""), 0xcbf2_9ce4_8422_2325);
        assert_ne!(fnv1a(b"a"), fnv1a(b"b"));
    }
}
