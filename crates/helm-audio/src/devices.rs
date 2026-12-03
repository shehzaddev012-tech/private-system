//! Device enumeration and selection.

use anyhow::{anyhow, Result};
use cpal::traits::{DeviceTrait, HostTrait};

/// Which output device a [`crate::Player`] uses.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Output {
    /// The system default output (speakers / headphones).
    #[default]
    Default,
    /// The first output whose name contains this text (case-insensitive), e.g.
    /// `"CABLE Input"`; use [`find_virtual_cable`] to get a full name.
    NameContains(String),
}

pub(crate) fn device_name(d: &cpal::Device) -> String {
    d.description()
        .map(|desc| desc.name().to_string())
        .unwrap_or_else(|_| "<unknown device>".to_string())
}

/// Names of all output (render) devices.
pub fn output_devices() -> Vec<String> {
    cpal::default_host()
        .output_devices()
        .map(|it| it.map(|d| device_name(&d)).collect())
        .unwrap_or_default()
}

/// Names of all input (capture) devices.
pub fn input_devices() -> Vec<String> {
    cpal::default_host()
        .input_devices()
        .map(|it| it.map(|d| device_name(&d)).collect())
        .unwrap_or_default()
}

/// Name of the default output device, if any.
pub fn default_output_device() -> Option<String> {
    cpal::default_host()
        .default_output_device()
        .map(|d| device_name(&d))
}

/// Name of the default input device (microphone), if any.
pub fn default_input_device() -> Option<String> {
    cpal::default_host()
        .default_input_device()
        .map(|d| device_name(&d))
}

/// Finds an installed virtual audio cable *output* (the playback side, which a meeting
/// app then sees as a microphone). Prefers VB-Audio "CABLE Input", then other VB-Audio
/// cables (A/B, Hi-Fi), then other known virtual cables. `None` means none is installed;
/// tell the user to install VB-Cable (<https://vb-audio.com/Cable/>).
pub fn find_virtual_cable() -> Option<String> {
    pick_virtual_cable(&output_devices())
}

pub(crate) fn pick_virtual_cable(names: &[String]) -> Option<String> {
    const PATTERNS: &[&str] = &[
        "cable input (vb-audio virtual cable)",
        "cable input",
        "cable-a input",
        "cable-b input",
        "hi-fi cable input",
        "vb-audio",
        "virtual audio cable",
        "voicemeeter input",
        "virtual cable",
    ];
    PATTERNS.iter().find_map(|p| {
        names
            .iter()
            .find(|n| n.to_lowercase().contains(p) && !n.to_lowercase().contains("16ch"))
            .cloned()
    })
}

pub(crate) fn open_output(output: &Output) -> Result<cpal::Device> {
    let host = cpal::default_host();
    match output {
        Output::Default => host
            .default_output_device()
            .ok_or_else(|| anyhow!("no default output device")),
        Output::NameContains(part) => {
            let part = part.to_lowercase();
            host.output_devices()?
                .find(|d| device_name(d).to_lowercase().contains(&part))
                .ok_or_else(|| anyhow!("no output device matching {part:?}"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_cable_matching() {
        let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            pick_virtual_cable(&names(&["Speakers (Realtek(R) Audio)"])),
            None
        );
        assert_eq!(
            pick_virtual_cable(&names(&[
                "Speakers (Realtek(R) Audio)",
                "CABLE In 16ch (VB-Audio Virtual Cable)",
                "CABLE Input (VB-Audio Virtual Cable)",
            ])),
            Some("CABLE Input (VB-Audio Virtual Cable)".into())
        );
        assert_eq!(
            pick_virtual_cable(&names(&["Line 1 (Virtual Audio Cable)"])),
            Some("Line 1 (Virtual Audio Cable)".into())
        );
        assert_eq!(
            pick_virtual_cable(&names(&["CABLE-A Input (VB-Audio Cable A)"])),
            Some("CABLE-A Input (VB-Audio Cable A)".into())
        );
    }
}
