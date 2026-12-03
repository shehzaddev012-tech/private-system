//! `IMFAttributes` implementation that forwards every call to an inner attribute store created
//! with `MFCreateAttributes` (used by the `IMFActivate` object).

/// Implements `IMFAttributes_Impl` for `$ty` by forwarding to `self.$field: IMFAttributes`
/// through its vtable (arguments are passed through unchanged).
macro_rules! forward_attributes {
    ($ty:ty, $field:ident) => {
        impl windows::Win32::Media::MediaFoundation::IMFAttributes_Impl for $ty {
            fn GetItem(
                &self,
                key: *const GUID,
                value: *mut PROPVARIANT,
            ) -> windows_core::Result<()> {
                let a = &self.$field;
                unsafe { (Interface::vtable(a).GetItem)(a.as_raw(), key, value as _).ok() }
            }
            fn GetItemType(&self, key: *const GUID) -> windows_core::Result<MF_ATTRIBUTE_TYPE> {
                unsafe { self.$field.GetItemType(key) }
            }
            fn CompareItem(
                &self,
                key: *const GUID,
                value: *const PROPVARIANT,
            ) -> windows_core::Result<BOOL> {
                unsafe { self.$field.CompareItem(key, value) }
            }
            fn Compare(
                &self,
                theirs: Ref<IMFAttributes>,
                match_type: MF_ATTRIBUTES_MATCH_TYPE,
            ) -> windows_core::Result<BOOL> {
                unsafe { self.$field.Compare(theirs.as_ref(), match_type) }
            }
            fn GetUINT32(&self, key: *const GUID) -> windows_core::Result<u32> {
                unsafe { self.$field.GetUINT32(key) }
            }
            fn GetUINT64(&self, key: *const GUID) -> windows_core::Result<u64> {
                unsafe { self.$field.GetUINT64(key) }
            }
            fn GetDouble(&self, key: *const GUID) -> windows_core::Result<f64> {
                unsafe { self.$field.GetDouble(key) }
            }
            fn GetGUID(&self, key: *const GUID) -> windows_core::Result<GUID> {
                unsafe { self.$field.GetGUID(key) }
            }
            fn GetStringLength(&self, key: *const GUID) -> windows_core::Result<u32> {
                unsafe { self.$field.GetStringLength(key) }
            }
            fn GetString(
                &self,
                key: *const GUID,
                value: PWSTR,
                size: u32,
                len: *mut u32,
            ) -> windows_core::Result<()> {
                let a = &self.$field;
                unsafe { (Interface::vtable(a).GetString)(a.as_raw(), key, value, size, len).ok() }
            }
            fn GetAllocatedString(
                &self,
                key: *const GUID,
                value: *mut PWSTR,
                len: *mut u32,
            ) -> windows_core::Result<()> {
                unsafe { self.$field.GetAllocatedString(key, value, len) }
            }
            fn GetBlobSize(&self, key: *const GUID) -> windows_core::Result<u32> {
                unsafe { self.$field.GetBlobSize(key) }
            }
            fn GetBlob(
                &self,
                key: *const GUID,
                buf: *mut u8,
                size: u32,
                len: *mut u32,
            ) -> windows_core::Result<()> {
                let a = &self.$field;
                unsafe { (Interface::vtable(a).GetBlob)(a.as_raw(), key, buf, size, len).ok() }
            }
            fn GetAllocatedBlob(
                &self,
                key: *const GUID,
                buf: *mut *mut u8,
                size: *mut u32,
            ) -> windows_core::Result<()> {
                unsafe { self.$field.GetAllocatedBlob(key, buf, size) }
            }
            fn GetUnknown(
                &self,
                key: *const GUID,
                riid: *const GUID,
                ppv: *mut *mut c_void,
            ) -> windows_core::Result<()> {
                let a = &self.$field;
                unsafe { (Interface::vtable(a).GetUnknown)(a.as_raw(), key, riid, ppv).ok() }
            }
            fn SetItem(
                &self,
                key: *const GUID,
                value: *const PROPVARIANT,
            ) -> windows_core::Result<()> {
                unsafe { self.$field.SetItem(key, value) }
            }
            fn DeleteItem(&self, key: *const GUID) -> windows_core::Result<()> {
                unsafe { self.$field.DeleteItem(key) }
            }
            fn DeleteAllItems(&self) -> windows_core::Result<()> {
                unsafe { self.$field.DeleteAllItems() }
            }
            fn SetUINT32(&self, key: *const GUID, value: u32) -> windows_core::Result<()> {
                unsafe { self.$field.SetUINT32(key, value) }
            }
            fn SetUINT64(&self, key: *const GUID, value: u64) -> windows_core::Result<()> {
                unsafe { self.$field.SetUINT64(key, value) }
            }
            fn SetDouble(&self, key: *const GUID, value: f64) -> windows_core::Result<()> {
                unsafe { self.$field.SetDouble(key, value) }
            }
            fn SetGUID(&self, key: *const GUID, value: *const GUID) -> windows_core::Result<()> {
                unsafe { self.$field.SetGUID(key, value) }
            }
            fn SetString(&self, key: *const GUID, value: &PCWSTR) -> windows_core::Result<()> {
                unsafe { self.$field.SetString(key, *value) }
            }
            fn SetBlob(
                &self,
                key: *const GUID,
                buf: *const u8,
                size: u32,
            ) -> windows_core::Result<()> {
                let a = &self.$field;
                unsafe { (Interface::vtable(a).SetBlob)(a.as_raw(), key, buf, size).ok() }
            }
            fn SetUnknown(
                &self,
                key: *const GUID,
                value: Ref<IUnknown>,
            ) -> windows_core::Result<()> {
                unsafe { self.$field.SetUnknown(key, value.as_ref()) }
            }
            fn LockStore(&self) -> windows_core::Result<()> {
                unsafe { self.$field.LockStore() }
            }
            fn UnlockStore(&self) -> windows_core::Result<()> {
                unsafe { self.$field.UnlockStore() }
            }
            fn GetCount(&self) -> windows_core::Result<u32> {
                unsafe { self.$field.GetCount() }
            }
            fn GetItemByIndex(
                &self,
                index: u32,
                key: *mut GUID,
                value: *mut PROPVARIANT,
            ) -> windows_core::Result<()> {
                let a = &self.$field;
                unsafe {
                    (Interface::vtable(a).GetItemByIndex)(a.as_raw(), index, key, value as _).ok()
                }
            }
            fn CopyAllItems(&self, dest: Ref<IMFAttributes>) -> windows_core::Result<()> {
                unsafe { self.$field.CopyAllItems(dest.as_ref()) }
            }
        }
    };
}

pub(crate) use forward_attributes;
