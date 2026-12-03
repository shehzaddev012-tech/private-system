//! Small Windows helpers: per-thread COM/Media Foundation initialisation.

use windows::Win32::Media::MediaFoundation::{MFShutdown, MFStartup, MFSTARTUP_FULL, MF_VERSION};
use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED};

use crate::{Context, Result};

/// Initialises COM (multithreaded apartment) and Media Foundation for the current thread and
/// undoes both on drop.
pub(crate) struct MfThread {
    com: bool,
    mf: bool,
}

impl MfThread {
    pub(crate) fn init() -> Result<Self> {
        // SAFETY: plain initialisation calls, balanced in Drop.
        let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        let mut this = Self {
            com: hr.is_ok(),
            mf: false,
        };
        unsafe { MFStartup(MF_VERSION, MFSTARTUP_FULL) }.ctx("MFStartup")?;
        this.mf = true;
        Ok(this)
    }
}

impl Drop for MfThread {
    fn drop(&mut self) {
        // SAFETY: each call balances a successful initialisation in `init`.
        unsafe {
            if self.mf {
                let _ = MFShutdown();
            }
            if self.com {
                CoUninitialize();
            }
        }
    }
}
