//! `helm_vcam.dll`: the media source behind the "Helm Camera" Windows 11 virtual camera.
//!
//! The Windows Camera Frame Server loads this in-process COM server (CLSID
//! [`helm_camera::VCAM_CLSID`]) after `MFCreateVirtualCamera` registered the camera. The object it
//! creates is an `IMFActivate` ([`activate::Activate`]) whose `ActivateObject` returns a live
//! media source ([`source::Source`], `IMFMediaSourceEx` + `IKsControl` + `IMFGetService`) with one
//! video stream ([`stream::Stream`], `IMFMediaStream2`). Pixels come from the shared memory written
//! by the Helm process (see `helm_camera::shm`); without a writer the stream shows a placeholder.
//! The structure follows Microsoft's Windows-Camera `VirtualCamera` sample.

#[cfg(windows)]
mod activate;
#[cfg(windows)]
mod attributes;
#[cfg(windows)]
pub mod log;
#[cfg(windows)]
pub mod render;
#[cfg(windows)]
mod source;
#[cfg(windows)]
mod stream;

#[cfg(windows)]
pub use exports::*;

#[cfg(windows)]
mod exports {
    use std::ffi::c_void;

    use windows::Win32::Foundation::{CLASS_E_CLASSNOTAVAILABLE, E_POINTER, S_FALSE};
    use windows::Win32::System::Com::{IClassFactory, IClassFactory_Impl};
    use windows_core::{implement, IUnknown, Interface, Ref, BOOL, GUID, HRESULT};

    use crate::activate::Activate;

    pub const CLSID: GUID = GUID::from_u128(helm_camera::VCAM_CLSID_U128);

    #[implement(IClassFactory)]
    struct ClassFactory;

    impl IClassFactory_Impl for ClassFactory_Impl {
        fn CreateInstance(
            &self,
            outer: Ref<IUnknown>,
            riid: *const GUID,
            ppv: *mut *mut c_void,
        ) -> windows_core::Result<()> {
            if ppv.is_null() || riid.is_null() {
                return Err(E_POINTER.into());
            }
            // SAFETY: checked for null above.
            unsafe { *ppv = std::ptr::null_mut() };
            if outer.is_some() {
                return Err(windows::Win32::Foundation::CLASS_E_NOAGGREGATION.into());
            }
            crate::log::write("CreateInstance");
            let activate: IUnknown = Activate::create()?.cast()?;
            // SAFETY: valid riid/ppv from the caller.
            unsafe { activate.query(riid, ppv).ok() }
        }

        fn LockServer(&self, _lock: BOOL) -> windows_core::Result<()> {
            Ok(())
        }
    }

    /// COM entry point: hands out the class factory for [`CLSID`].
    ///
    /// # Safety
    /// Called by COM with valid pointers.
    #[no_mangle]
    pub unsafe extern "system" fn DllGetClassObject(
        rclsid: *const GUID,
        riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> HRESULT {
        if rclsid.is_null() || riid.is_null() || ppv.is_null() {
            return E_POINTER;
        }
        // SAFETY: checked for null above.
        unsafe {
            *ppv = std::ptr::null_mut();
            if *rclsid != CLSID {
                return CLASS_E_CLASSNOTAVAILABLE;
            }
            crate::log::write("DllGetClassObject");
            let factory: IClassFactory = ClassFactory.into();
            factory.query(riid, ppv)
        }
    }

    /// The DLL stays loaded for the life of the hosting process: media sources may still have
    /// worker callbacks in flight when their last reference goes away.
    #[no_mangle]
    pub extern "system" fn DllCanUnloadNow() -> HRESULT {
        S_FALSE
    }
}
