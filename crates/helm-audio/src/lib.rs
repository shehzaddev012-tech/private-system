//! Helm meeting audio.
//!
//! Lets a remote viewer take part in a meeting running on the host:
//!
//! * **Host -> viewer:** [`SystemAudioCapture`] records everything the host plays on its
//!   default output (WASAPI loopback) and emits Opus packets; the viewer feeds them into
//!   a [`Player`] on its speakers.
//! * **Viewer -> host:** [`MicCapture`] records the viewer's microphone (with WebRTC AEC3
//!   echo cancellation and noise suppression) and emits Opus packets; the host plays them
//!   with a [`Player`] into a virtual audio cable ([`find_virtual_cable`]) that the meeting
//!   app uses as its microphone.
//!
//! Audio is 48 kHz mono Opus in 20 ms frames; the wire format is described in [`packet`].
//! Packets are opaque `Vec<u8>` messages for any reliable, ordered transport that keeps
//! message boundaries. All APIs are blocking/threaded; every object stops when dropped.
//!
//! ```no_run
//! use helm_audio::*;
//! # fn send(_: Vec<u8>) {}
//! // Host
//! let _sys = SystemAudioCapture::start(SystemAudioConfig::default(), |pkt| send(pkt))?;
//! let cable = find_virtual_cable().ok_or_else(|| anyhow::anyhow!("install VB-Cable"))?;
//! let to_meeting = Player::start(
//!     PlayerConfig { output: Output::NameContains(cable), ..Default::default() },
//!     None,
//! )?;
//! // to_meeting.push(&packet_from_viewer);
//!
//! // Viewer
//! let (render, capture) = echo_link();
//! let speakers = Player::start(PlayerConfig::default(), Some(render))?;
//! let mic = MicCapture::start(MicConfig::default(), Some(capture), |pkt| send(pkt))?;
//! // speakers.push(&packet_from_host); mic.set_muted(true);
//! # Ok::<(), anyhow::Error>(())
//! ```

mod capture;
pub mod codec;
mod devices;
pub mod dsp;
pub mod packet;
mod player;
mod playout;
mod voice;

pub use capture::{CaptureStats, MicCapture, MicConfig, SystemAudioCapture, SystemAudioConfig};
pub use devices::{
    default_input_device, default_output_device, find_virtual_cable, input_devices, output_devices,
    Output,
};
pub use player::{Player, PlayerConfig, PlayerStats};
pub use playout::JitterConfig;
pub use voice::{echo_link, EchoCapture, EchoRender, NoiseSuppressionMode, VoiceProcessing};
