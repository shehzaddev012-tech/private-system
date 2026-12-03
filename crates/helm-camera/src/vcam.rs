//! Host side: the "Helm Camera" Windows 11 virtual camera.
//!
//! [`VirtualCamera::start`] creates the shared frame memory, makes sure the media source DLL is
//! registered (machine-wide if an installer did that, otherwise per user, see [`registration`]) and
//! creates a session-lifetime, current-user virtual camera with `MFCreateVirtualCamera`. Meeting
//! apps then see a normal camera; Windows appends "Windows Virtual Camera" to the device name on
//! some builds. Frames pushed with [`VirtualCamera::push_frame`] show up in it; when nothing has been
//! pushed for [`shm::STALE_AFTER_MS`] the camera shows a "waiting for camera" placeholder.
//! Dropping the value removes the camera.

use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread::JoinHandle;

use std::ffi::c_void;

use windows::Win32::Media::MediaFoundation::{
    IMFVirtualCamera, MFVirtualCameraAccess, MFVirtualCameraAccess_CurrentUser,
    MFVirtualCameraLifetime, MFVirtualCameraLifetime_Session, MFVirtualCameraType,
    MFVirtualCameraType_SoftwareCameraSource,
};
use windows_core::{Interface, BOOL, GUID, HRESULT, HSTRING, PCWSTR};

use crate::registration;
use crate::shm::{self, Mapping};
use crate::win::MfThread;
use crate::{Context, Error, Result, DEFAULT_CAMERA_NAME, VCAM_CLSID, VCAM_DLL_NAME};

/// How [`VirtualCamera`] is set up.
#[derive(Clone, Debug)]
pub struct VirtualCameraOptions {
    /// Name shown to meeting apps.
    pub friendly_name: String,
    /// Path of `helm_vcam.dll`; defaults to the file next to the running executable. Only used
    /// when no machine-wide registration exists.
    pub dll_path: Option<PathBuf>,
}

impl Default for VirtualCameraOptions {
    fn default() -> Self {
        Self {
            friendly_name: DEFAULT_CAMERA_NAME.into(),
            dll_path: None,
        }
    }
}

/// Where the media source DLL is registered for the running camera.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistrationKind {
    /// HKLM registration made by an installer.
    Machine(PathBuf),
    /// HKCU registration made by this process.
    CurrentUser(PathBuf),
}

/// A running virtual camera. Dropping it removes the camera from the system.
pub struct VirtualCamera {
    mapping: Mapping,
    friendly_name: String,
    registration: RegistrationKind,
    stop: Option<mpsc::Sender<()>>,
    owner: Option<JoinHandle<()>>,
}

type CreateVirtualCameraFn = unsafe extern "system" fn(
    MFVirtualCameraType,
    MFVirtualCameraLifetime,
    MFVirtualCameraAccess,
    PCWSTR,
    PCWSTR,
    *const GUID,
    u32,
    *mut *mut c_void,
) -> HRESULT;
type IsSupportedFn = unsafe extern "system" fn(MFVirtualCameraType, *mut BOOL) -> HRESULT;

/// Looks up an export of `mfsensorgroup.dll` at run time. The virtual camera API only exists on
/// Windows 11; linking it statically would stop Helm from starting at all on Windows 10.
fn sensorgroup_export(name: &[u8]) -> Option<unsafe extern "system" fn() -> isize> {
    use windows::Win32::System::LibraryLoader::{
        GetProcAddress, LoadLibraryExW, LOAD_LIBRARY_SEARCH_SYSTEM32,
    };
    // SAFETY: loading a system DLL from System32 by name; the module stays loaded for the process.
    let module = unsafe {
        LoadLibraryExW(
            windows_core::w!("mfsensorgroup.dll"),
            None,
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    }
    .ok()?;
    // SAFETY: `name` is NUL-terminated.
    unsafe { GetProcAddress(module, windows_core::PCSTR(name.as_ptr())) }
}

/// `true` if this Windows build supports `MFCreateVirtualCamera` (Windows 11, build 22000+).
pub fn is_supported() -> bool {
    let Some(f) = sensorgroup_export(b"MFIsVirtualCameraTypeSupported\0") else {
        return false;
    };
    // SAFETY: the export has this signature (mfvirtualcamera.h).
    let f: IsSupportedFn = unsafe { std::mem::transmute(f) };
    let mut supported = BOOL::default();
    // SAFETY: valid out pointer.
    unsafe { f(MFVirtualCameraType_SoftwareCameraSource, &mut supported) }.is_ok()
        && supported.as_bool()
}

fn create_virtual_camera(name: &str) -> Result<IMFVirtualCamera> {
    let f = sensorgroup_export(b"MFCreateVirtualCamera\0").ok_or_else(|| {
        Error::new("virtual cameras need Windows 11 (MFCreateVirtualCamera not found)")
    })?;
    // SAFETY: the export has this signature (mfvirtualcamera.h).
    let f: CreateVirtualCameraFn = unsafe { std::mem::transmute(f) };
    let name = HSTRING::from(name);
    let clsid = HSTRING::from(VCAM_CLSID);
    let mut raw: *mut c_void = std::ptr::null_mut();
    // SAFETY: valid strings and out pointer; no category list.
    unsafe {
        f(
            MFVirtualCameraType_SoftwareCameraSource,
            MFVirtualCameraLifetime_Session,
            MFVirtualCameraAccess_CurrentUser,
            PCWSTR(name.as_ptr()),
            PCWSTR(clsid.as_ptr()),
            std::ptr::null(),
            0,
            &mut raw,
        )
    }
    .ok()
    .ctx("MFCreateVirtualCamera")?;
    // SAFETY: on success `raw` is an owned IMFVirtualCamera pointer.
    Ok(unsafe { IMFVirtualCamera::from_raw(raw) })
}

fn default_dll_path() -> Result<PathBuf> {
    let exe =
        std::env::current_exe().map_err(|e| Error::new(format!("locating the executable: {e}")))?;
    Ok(exe.with_file_name(VCAM_DLL_NAME))
}

fn ensure_registration(dll: Option<&Path>) -> Result<RegistrationKind> {
    if let Some(path) = registration::machine_registration() {
        if path.is_file() {
            return Ok(RegistrationKind::Machine(path));
        }
    }
    let dll = match dll {
        Some(p) => p.to_path_buf(),
        None => default_dll_path()?,
    };
    if !dll.is_file() {
        return Err(Error::new(format!(
            "virtual camera DLL not found at {}",
            dll.display()
        )));
    }
    Ok(RegistrationKind::CurrentUser(
        registration::install_for_current_user(&dll)?,
    ))
}

impl VirtualCamera {
    /// Starts a virtual camera called `friendly_name` with the default options.
    pub fn start(friendly_name: &str) -> Result<Self> {
        Self::start_with(VirtualCameraOptions {
            friendly_name: friendly_name.into(),
            ..Default::default()
        })
    }

    pub fn start_with(options: VirtualCameraOptions) -> Result<Self> {
        let mapping = Mapping::create()?;
        let registration = ensure_registration(options.dll_path.as_deref())?;
        let (ready_tx, ready_rx) = mpsc::channel::<Result<()>>();
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let name = options.friendly_name.clone();
        let owner = std::thread::Builder::new()
            .name("helm-virtual-camera".into())
            .spawn(move || {
                let _mf = match MfThread::init() {
                    Ok(mf) => mf,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                let camera = match create_virtual_camera(&name) {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                // SAFETY: valid camera object; no completion callback.
                if let Err(e) = unsafe { camera.Start(None) }.ctx("starting the virtual camera") {
                    let _ = unsafe { camera.Remove() };
                    let _ = unsafe { camera.Shutdown() };
                    let _ = ready_tx.send(Err(e));
                    return;
                }
                let _ = ready_tx.send(Ok(()));
                // Keep the camera alive until the owner is dropped (or the process ends).
                let _ = stop_rx.recv();
                // SAFETY: valid camera object.
                unsafe {
                    let _ = camera.Remove();
                    let _ = camera.Shutdown();
                }
            })
            .map_err(|e| Error::new(format!("spawning the camera thread: {e}")))?;
        match ready_rx.recv() {
            Ok(Ok(())) => Ok(Self {
                mapping,
                friendly_name: options.friendly_name,
                registration,
                stop: Some(stop_tx),
                owner: Some(owner),
            }),
            Ok(Err(e)) => {
                let _ = owner.join();
                Err(e)
            }
            Err(_) => {
                let _ = owner.join();
                Err(Error::new("virtual camera thread ended unexpectedly"))
            }
        }
    }

    /// Shows one BGRA frame (top-down, `width * height * 4` bytes, at most 1920x1080) in the camera.
    /// Returns `false` if the frame was rejected (bad size). Cheap: one memcpy into shared memory.
    pub fn push_frame(&self, width: u32, height: u32, bgra: &[u8]) -> bool {
        self.mapping
            .slot()
            .write(width, height, bgra, shm::tick_ms())
    }

    pub fn friendly_name(&self) -> &str {
        &self.friendly_name
    }

    pub fn registration(&self) -> &RegistrationKind {
        &self.registration
    }
}

impl Drop for VirtualCamera {
    fn drop(&mut self) {
        self.mapping.slot().close();
        drop(self.stop.take());
        if let Some(owner) = self.owner.take() {
            let _ = owner.join();
        }
    }
}
