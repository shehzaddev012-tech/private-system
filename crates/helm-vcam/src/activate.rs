//! The COM object the Frame Server creates: an `IMFActivate` that builds the media source.

use std::ffi::c_void;
use std::sync::Mutex;

use windows::Win32::Media::MediaFoundation::{
    IMFActivate, IMFActivate_Impl, IMFAttributes, IMFMediaSource, MFCreateAttributes,
    MF_ATTRIBUTES_MATCH_TYPE, MF_ATTRIBUTE_TYPE,
};
use windows::Win32::System::Com::StructuredStorage::PROPVARIANT;
use windows_core::{implement, IUnknown, Interface, Ref, BOOL, GUID, PCWSTR, PWSTR};

use crate::attributes::forward_attributes;
use crate::source::Source;

#[implement(IMFActivate)]
pub struct Activate {
    attrs: IMFAttributes,
    source: Mutex<Option<IMFMediaSource>>,
}

impl Activate {
    pub fn create() -> windows_core::Result<IMFActivate> {
        let mut attrs: Option<IMFAttributes> = None;
        // SAFETY: valid out pointer.
        unsafe { MFCreateAttributes(&mut attrs, 4)? };
        let attrs = attrs
            .ok_or_else(|| windows_core::Error::from(windows::Win32::Foundation::E_UNEXPECTED))?;
        Ok(Activate {
            attrs,
            source: Mutex::new(None),
        }
        .into())
    }
}

forward_attributes!(Activate_Impl, attrs);

impl IMFActivate_Impl for Activate_Impl {
    fn ActivateObject(&self, riid: *const GUID, ppv: *mut *mut c_void) -> windows_core::Result<()> {
        crate::log::write("ActivateObject");
        let mut guard = self
            .source
            .lock()
            .map_err(|_| windows_core::Error::from(windows::Win32::Foundation::E_FAIL))?;
        if guard.is_none() {
            let source = Source::create(&self.attrs)
                .inspect_err(|e| crate::log::write(&format!("Source::create failed: {e}")))?;
            *guard = Some(source);
        }
        let unknown: IUnknown = guard
            .as_ref()
            .map(|s| s.cast())
            .transpose()?
            .ok_or_else(|| windows_core::Error::from(windows::Win32::Foundation::E_UNEXPECTED))?;
        // SAFETY: riid/ppv come from the caller.
        unsafe { unknown.query(riid, ppv).ok() }
    }

    fn ShutdownObject(&self) -> windows_core::Result<()> {
        crate::log::write("ShutdownObject");
        if let Ok(mut guard) = self.source.lock() {
            if let Some(source) = guard.take() {
                // SAFETY: valid source.
                unsafe {
                    let _ = source.Shutdown();
                }
            }
        }
        Ok(())
    }

    fn DetachObject(&self) -> windows_core::Result<()> {
        if let Ok(mut guard) = self.source.lock() {
            guard.take();
        }
        Ok(())
    }
}
