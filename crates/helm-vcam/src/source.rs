//! The Helm Camera media source (`IMFMediaSourceEx` + `IKsControl` + `IMFGetService`).

use std::ffi::c_void;
use std::sync::Mutex;

use windows::Win32::Foundation::{ERROR_SET_NOT_FOUND, E_FAIL, E_INVALIDARG, S_OK};
use windows::Win32::Media::KernelStreaming::{IKsControl, IKsControl_Impl, KSIDENTIFIER};
use windows::Win32::Media::MediaFoundation::{
    IMFAsyncCallback, IMFAsyncResult, IMFAttributes, IMFGetService, IMFGetService_Impl,
    IMFMediaEvent, IMFMediaEventGenerator_Impl, IMFMediaEventQueue, IMFMediaSource,
    IMFMediaSourceEx, IMFMediaSourceEx_Impl, IMFMediaSource_Impl, IMFPresentationDescriptor,
    IMFStreamDescriptor, MENewStream, MESourceStarted, MESourceStopped, MEUpdatedStream,
    MFCreateAttributes, MFCreateEventQueue, MFCreatePresentationDescriptor,
    MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS, MFMEDIASOURCE_IS_LIVE, MF_E_INVALIDSTREAMNUMBER,
    MF_E_INVALID_STATE_TRANSITION, MF_E_SHUTDOWN, MF_E_UNSUPPORTED_SERVICE,
    MF_E_UNSUPPORTED_TIME_FORMAT,
};
use windows::Win32::System::Com::StructuredStorage::PROPVARIANT;
use windows_core::{implement, ComObject, IUnknown, Interface, Ref, BOOL, GUID, HRESULT};

use crate::stream::{create_descriptor, Stream};

struct State {
    stream: Option<ComObject<Stream>>,
    started_once: bool,
    shutdown: bool,
}

#[implement(IMFMediaSourceEx, IMFGetService, IKsControl)]
pub struct Source {
    queue: IMFMediaEventQueue,
    attrs: IMFAttributes,
    stream_attrs: IMFAttributes,
    presentation: IMFPresentationDescriptor,
    state: Mutex<State>,
}

fn lock_err() -> windows_core::Error {
    E_FAIL.into()
}

impl Source {
    /// Builds the source and its stream. `activate_attrs` are the attributes the Frame Server set
    /// on our `IMFActivate`; they are copied into the source attributes.
    pub fn create(activate_attrs: &IMFAttributes) -> windows_core::Result<IMFMediaSource> {
        let (descriptor, stream_attrs) = create_descriptor()?;
        // SAFETY: standard MF object construction.
        let (queue, attrs, presentation) = unsafe {
            let mut attrs: Option<IMFAttributes> = None;
            MFCreateAttributes(&mut attrs, 8)?;
            let attrs = attrs.ok_or_else(lock_err)?;
            activate_attrs.CopyAllItems(&attrs)?;
            let pd = MFCreatePresentationDescriptor(Some(&[Some(descriptor.clone())]))?;
            pd.SelectStream(0)?;
            (MFCreateEventQueue()?, attrs, pd)
        };
        let source = ComObject::new(Source {
            queue,
            attrs,
            stream_attrs,
            presentation,
            state: Mutex::new(State {
                stream: None,
                started_once: false,
                shutdown: false,
            }),
        });
        let ex: IMFMediaSourceEx = source.to_interface();
        let interface: IMFMediaSource = ex.cast()?;
        let stream = ComObject::new(Stream::new(descriptor, interface.clone())?);
        source.state.lock().map_err(|_| lock_err())?.stream = Some(stream);
        crate::log::write("source created");
        Ok(interface)
    }

    fn stream(&self) -> windows_core::Result<ComObject<Stream>> {
        let st = self.state.lock().map_err(|_| lock_err())?;
        if st.shutdown {
            return Err(MF_E_SHUTDOWN.into());
        }
        st.stream.clone().ok_or_else(|| MF_E_SHUTDOWN.into())
    }
}

impl IMFMediaEventGenerator_Impl for Source_Impl {
    fn GetEvent(
        &self,
        flags: MEDIA_EVENT_GENERATOR_GET_EVENT_FLAGS,
    ) -> windows_core::Result<IMFMediaEvent> {
        // SAFETY: the queue is thread-safe; no lock is held while it blocks.
        unsafe { self.queue.GetEvent(flags.0) }
    }
    fn BeginGetEvent(
        &self,
        callback: Ref<IMFAsyncCallback>,
        state: Ref<IUnknown>,
    ) -> windows_core::Result<()> {
        unsafe { self.queue.BeginGetEvent(callback.as_ref(), state.as_ref()) }
    }
    fn EndGetEvent(&self, result: Ref<IMFAsyncResult>) -> windows_core::Result<IMFMediaEvent> {
        unsafe { self.queue.EndGetEvent(result.as_ref()) }
    }
    fn QueueEvent(
        &self,
        met: u32,
        ext: *const GUID,
        hr: HRESULT,
        value: *const PROPVARIANT,
    ) -> windows_core::Result<()> {
        unsafe { self.queue.QueueEventParamVar(met, ext, hr, value) }
    }
}

impl IMFMediaSource_Impl for Source_Impl {
    fn GetCharacteristics(&self) -> windows_core::Result<u32> {
        self.stream()?;
        Ok(MFMEDIASOURCE_IS_LIVE.0 as u32)
    }

    fn CreatePresentationDescriptor(&self) -> windows_core::Result<IMFPresentationDescriptor> {
        self.stream()?;
        // SAFETY: valid descriptor.
        unsafe { self.presentation.Clone() }
    }

    fn Start(
        &self,
        pd: Ref<IMFPresentationDescriptor>,
        time_format: *const GUID,
        start_position: *const PROPVARIANT,
    ) -> windows_core::Result<()> {
        let stream = self.stream()?;
        let pd = pd
            .ok()
            .map_err(|_| windows_core::Error::from(E_INVALIDARG))?;
        // SAFETY: pointer from the caller, checked for null.
        if !time_format.is_null() && unsafe { *time_format } != GUID::zeroed() {
            return Err(MF_E_UNSUPPORTED_TIME_FORMAT.into());
        }
        // SAFETY: plain COM calls.
        unsafe {
            let count = pd.GetStreamDescriptorCount()?;
            let mut selected_any = false;
            for i in 0..count {
                let mut selected = BOOL::default();
                let mut sd: Option<IMFStreamDescriptor> = None;
                pd.GetStreamDescriptorByIndex(i, &mut selected, &mut sd)?;
                let Some(sd) = sd else { continue };
                if sd.GetStreamIdentifier()? != 0 {
                    return Err(MF_E_INVALIDSTREAMNUMBER.into());
                }
                if selected.as_bool() {
                    selected_any = true;
                    let started_once = {
                        let mut st = self.state.lock().map_err(|_| lock_err())?;
                        std::mem::replace(&mut st.started_once, true)
                    };
                    let event = if started_once {
                        MEUpdatedStream
                    } else {
                        MENewStream
                    };
                    let unknown: IUnknown = stream.to_interface();
                    self.queue.QueueEventParamUnk(
                        event.0 as u32,
                        &GUID::zeroed(),
                        S_OK,
                        &unknown,
                    )?;
                    stream.start(start_position)?;
                }
            }
            if !selected_any {
                return Err(E_INVALIDARG.into());
            }
            self.queue.QueueEventParamVar(
                MESourceStarted.0 as u32,
                &GUID::zeroed(),
                S_OK,
                start_position,
            )
        }
    }

    fn Stop(&self) -> windows_core::Result<()> {
        let stream = self.stream()?;
        stream.stop()?;
        // SAFETY: valid queue.
        unsafe {
            self.queue.QueueEventParamVar(
                MESourceStopped.0 as u32,
                &GUID::zeroed(),
                S_OK,
                std::ptr::null(),
            )
        }
    }

    fn Pause(&self) -> windows_core::Result<()> {
        Err(MF_E_INVALID_STATE_TRANSITION.into())
    }

    fn Shutdown(&self) -> windows_core::Result<()> {
        crate::log::write("source shutdown");
        let stream = {
            let mut st = self.state.lock().map_err(|_| lock_err())?;
            if st.shutdown {
                return Err(MF_E_SHUTDOWN.into());
            }
            st.shutdown = true;
            st.stream.take()
        };
        if let Some(stream) = stream {
            stream.shutdown();
        }
        // SAFETY: valid queue.
        unsafe { self.queue.Shutdown() }
    }
}

impl IMFMediaSourceEx_Impl for Source_Impl {
    fn GetSourceAttributes(&self) -> windows_core::Result<IMFAttributes> {
        self.stream()?;
        Ok(self.attrs.clone())
    }

    fn GetStreamAttributes(&self, id: u32) -> windows_core::Result<IMFAttributes> {
        self.stream()?;
        if id != 0 {
            return Err(MF_E_INVALIDSTREAMNUMBER.into());
        }
        Ok(self.stream_attrs.clone())
    }

    fn SetD3DManager(&self, _manager: Ref<IUnknown>) -> windows_core::Result<()> {
        // System-memory samples only.
        self.stream()?;
        Ok(())
    }
}

impl IMFGetService_Impl for Source_Impl {
    fn GetService(
        &self,
        _service: *const GUID,
        _riid: *const GUID,
        ppv: *mut *mut c_void,
    ) -> windows_core::Result<()> {
        if !ppv.is_null() {
            // SAFETY: caller-provided out pointer.
            unsafe { *ppv = std::ptr::null_mut() };
        }
        Err(MF_E_UNSUPPORTED_SERVICE.into())
    }
}

/// No camera controls: every KS property/method/event set is reported as unsupported, which is
/// what the Frame Server expects from a software camera without controls.
impl IKsControl_Impl for Source_Impl {
    fn KsProperty(
        &self,
        _p: *const KSIDENTIFIER,
        _pl: u32,
        _d: *mut c_void,
        _dl: u32,
        _r: *mut u32,
    ) -> windows_core::Result<()> {
        Err(ERROR_SET_NOT_FOUND.to_hresult().into())
    }
    fn KsMethod(
        &self,
        _m: *const KSIDENTIFIER,
        _ml: u32,
        _d: *mut c_void,
        _dl: u32,
        _r: *mut u32,
    ) -> windows_core::Result<()> {
        Err(ERROR_SET_NOT_FOUND.to_hresult().into())
    }
    fn KsEvent(
        &self,
        _e: *const KSIDENTIFIER,
        _el: u32,
        _d: *mut c_void,
        _dl: u32,
        _r: *mut u32,
    ) -> windows_core::Result<()> {
        Err(ERROR_SET_NOT_FOUND.to_hresult().into())
    }
}
