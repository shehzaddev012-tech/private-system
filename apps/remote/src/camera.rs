//! "Vatt Camera": a virtual camera on the shared computer that shows the viewer's webcam,
//! so a meeting there can use it.
//!
//! Windows only loads virtual-camera code that is registered for the whole machine, so it
//! is installed once with administrator rights (`helm.exe install-camera`, started from the
//! main window through the normal Windows permission prompt). The camera code itself is
//! built into `helm.exe` and written to `C:\Program Files\Helm` by that step.

use std::{ffi::OsStr, fs, os::windows::ffi::OsStrExt, path::PathBuf};

use anyhow::{anyhow, bail, ensure, Context, Result};
use windows_sys::Win32::{
    Foundation::{CloseHandle, WAIT_OBJECT_0},
    System::Threading::{GetExitCodeProcess, WaitForSingleObject, INFINITE},
    UI::{
        Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW},
        WindowsAndMessaging::SW_HIDE,
    },
};

/// The camera DLL, embedded at build time (empty when built without it).
const VCAM_DLL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/helm_vcam.dll"));

/// Whether this build carries the camera.
pub fn available() -> bool {
    !VCAM_DLL.is_empty()
}

/// Windows 11 or later, with the virtual camera feature.
pub fn supported() -> bool {
    helm_camera::vcam::is_supported()
}

/// Installed machine-wide already.
pub fn installed() -> bool {
    helm_camera::registration::machine_registration().is_some_and(|dll| dll.exists())
}

/// Installed, and the same version as this build carries.
pub fn up_to_date() -> bool {
    helm_camera::registration::machine_registration()
        .and_then(|dll| fs::read(dll).ok())
        .is_some_and(|bytes| bytes == VCAM_DLL)
}

fn install_dir() -> PathBuf {
    std::env::var_os("ProgramFiles")
        .map_or_else(|| PathBuf::from(r"C:\Program Files"), PathBuf::from)
        .join("Helm")
}

/// `helm.exe install-camera`: runs elevated.
pub fn install() -> Result<()> {
    ensure!(
        available(),
        "this copy of Vatt was built without the camera"
    );
    ensure!(supported(), "the virtual camera needs Windows 11");
    let dir = install_dir();
    fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let dll = dir.join(helm_camera::VCAM_DLL_NAME);
    // A copy the camera service still has loaded cannot be replaced; write beside it.
    let target = if fs::write(&dll, VCAM_DLL).is_ok() {
        dll
    } else {
        let alternate = dir.join(format!(
            "helm_vcam-{}.dll",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        ));
        fs::write(&alternate, VCAM_DLL)
            .with_context(|| format!("cannot write {}", alternate.display()))?;
        alternate
    };
    helm_camera::registration::register_machine(&target)
        .map_err(|e| anyhow!("cannot register the camera: {e}"))?;
    Ok(())
}

/// `helm.exe uninstall-camera`: runs elevated.
pub fn uninstall() -> Result<()> {
    helm_camera::registration::unregister_machine()
        .map_err(|e| anyhow!("cannot remove the camera: {e}"))?;
    let _ = fs::remove_dir_all(install_dir());
    Ok(())
}

fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

/// Run `helm.exe <verb>` with administrator rights (Windows asks the user) and wait.
pub fn run_elevated(verb: &str) -> Result<()> {
    let exe = wide(std::env::current_exe()?);
    let (runas, args) = (wide("runas"), wide(verb));
    // SAFETY: all strings are NUL-terminated and outlive the call; the process handle is closed.
    unsafe {
        let mut info: SHELLEXECUTEINFOW = std::mem::zeroed();
        info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
        info.fMask = SEE_MASK_NOCLOSEPROCESS;
        info.lpVerb = runas.as_ptr();
        info.lpFile = exe.as_ptr();
        info.lpParameters = args.as_ptr();
        info.nShow = SW_HIDE;
        if ShellExecuteExW(&mut info) == 0 || info.hProcess.is_null() {
            bail!("administrator permission was not given");
        }
        let waited = WaitForSingleObject(info.hProcess, INFINITE);
        let mut code = 1u32;
        GetExitCodeProcess(info.hProcess, &mut code);
        CloseHandle(info.hProcess);
        ensure!(waited == WAIT_OBJECT_0, "the installer did not finish");
        ensure!(code == 0, "the camera could not be installed (code {code})");
    }
    Ok(())
}
