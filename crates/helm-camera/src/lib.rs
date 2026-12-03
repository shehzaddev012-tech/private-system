//! Camera support for Helm.
//!
//! * Viewer side: [`CameraCapture`] reads the local webcam through Media Foundation and hands out
//!   BGRA [`Frame`]s; [`codec`] turns them into small JPEG packets for slow links.
//! * Host side: [`VirtualCamera`] registers "Helm Camera", a Windows 11 Media Foundation virtual
//!   camera (`MFCreateVirtualCamera`) whose media source lives in the `helm_vcam.dll` COM server
//!   (crate `helm-vcam`) loaded by the Windows Camera Frame Server. Frames pushed with
//!   [`VirtualCamera::push_frame`] travel to that DLL through shared memory ([`shm`]).

pub mod codec;
pub mod frame;
pub mod shm;

#[cfg(windows)]
pub mod capture;
#[cfg(windows)]
pub mod registration;
#[cfg(windows)]
pub mod vcam;
#[cfg(windows)]
mod win;

#[cfg(windows)]
pub use capture::{list_cameras, CameraCapture, CameraInfo, CaptureOptions};
pub use frame::Frame;
#[cfg(windows)]
pub use vcam::{VirtualCamera, VirtualCameraOptions};

use std::fmt;

/// CLSID of the Helm Camera media source COM class implemented by `helm_vcam.dll`.
pub const VCAM_CLSID: &str = "{6C1F3E52-8B0A-4D9E-9A41-3B7C2E5D8F10}";
/// Same CLSID as a number (`u128` form of [`VCAM_CLSID`]).
pub const VCAM_CLSID_U128: u128 = 0x6C1F3E52_8B0A_4D9E_9A41_3B7C2E5D8F10;
/// File name of the media source DLL.
pub const VCAM_DLL_NAME: &str = "helm_vcam.dll";
/// Default friendly name of the virtual camera.
pub const DEFAULT_CAMERA_NAME: &str = "Helm Camera";

/// Error of the camera APIs: a message plus the Windows HRESULT when one is involved.
#[derive(Debug, Clone)]
pub struct Error {
    message: String,
    hresult: Option<i32>,
}

impl Error {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            hresult: None,
        }
    }

    /// HRESULT of the failing Windows call, if any.
    pub fn hresult(&self) -> Option<i32> {
        self.hresult
    }

    #[cfg(windows)]
    pub(crate) fn win(context: &str, err: windows_core::Error) -> Self {
        Self {
            message: format!(
                "{context}: {} (HRESULT 0x{:08X})",
                err.message(),
                err.code().0 as u32
            ),
            hresult: Some(err.code().0),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[cfg(windows)]
impl From<windows_core::Error> for Error {
    fn from(err: windows_core::Error) -> Self {
        Self::win("Windows API call failed", err)
    }
}

#[cfg(windows)]
pub(crate) trait Context<T> {
    fn ctx(self, context: &str) -> Result<T>;
}

#[cfg(windows)]
impl<T> Context<T> for windows_core::Result<T> {
    fn ctx(self, context: &str) -> Result<T> {
        self.map_err(|e| Error::win(context, e))
    }
}
