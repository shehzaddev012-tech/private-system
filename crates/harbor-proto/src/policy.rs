//! Per-device policy document, set by administrators and enforced by both the
//! control plane and the host.

use serde::{Deserialize, Serialize};

use crate::Features;

/// Whether the person at the host machine is asked before a session starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum ConsentPolicy {
    /// Connect without asking (servers, lab machines). Indicator still shown.
    Unattended,
    /// Prompt; connect if nobody answers within the timeout. Default.
    AskAllowOnTimeout,
    /// Prompt; refuse if nobody answers within the timeout.
    AskDenyOnTimeout,
    /// Prompt; refuse on timeout and never allow unattended access.
    AskRequired,
}

/// How many participants may control a device at once.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub enum ConcurrencyPolicy {
    /// One participant in total.
    Exclusive,
    /// One controller, unlimited viewers, explicit handover. Default.
    SingleController,
    /// Several controllers with an input lease.
    SharedControl,
}

str_enum!(ConsentPolicy {
    Unattended => "unattended",
    AskAllowOnTimeout => "ask_allow_on_timeout",
    AskDenyOnTimeout => "ask_deny_on_timeout",
    AskRequired => "ask_required",
});

str_enum!(ConcurrencyPolicy {
    Exclusive => "exclusive",
    SingleController => "single_controller",
    SharedControl => "shared_control",
});

/// A string that is not one of the enum's labels.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown variant `{0}`")]
pub struct UnknownVariant(pub String);

/// Full policy for one device.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct DevicePolicy {
    /// Consent behaviour.
    pub consent: ConsentPolicy,
    /// Seconds before a consent prompt times out.
    pub consent_timeout_s: u32,
    /// Concurrency behaviour.
    pub concurrency: ConcurrencyPolicy,
    /// Input lease length for `shared_control`, milliseconds.
    pub input_lease_ms: u32,
    /// Pause remote input while the local user is active.
    pub local_priority: bool,
    /// Features any participant may ever have on this device.
    pub features_allowed: Features,
    /// Largest single file transfer, MiB.
    pub max_file_mb: u32,
    /// Session ticket lifetime, seconds.
    pub session_ttl_s: u32,
}

impl Default for DevicePolicy {
    fn default() -> Self {
        Self {
            consent: ConsentPolicy::AskAllowOnTimeout,
            consent_timeout_s: 30,
            concurrency: ConcurrencyPolicy::SingleController,
            input_lease_ms: 750,
            local_priority: true,
            features_allowed: Features::ALL,
            max_file_mb: 2048,
            session_ttl_s: 8 * 60 * 60,
        }
    }
}

impl DevicePolicy {
    /// Validate ranges. Returns a human-readable reason on failure.
    pub fn validate(&self) -> Result<(), String> {
        if !(5..=600).contains(&self.consent_timeout_s) {
            return Err("consent_timeout_s must be between 5 and 600".into());
        }
        if !(100..=10_000).contains(&self.input_lease_ms) {
            return Err("input_lease_ms must be between 100 and 10000".into());
        }
        if !(1..=65_536).contains(&self.max_file_mb) {
            return Err("max_file_mb must be between 1 and 65536".into());
        }
        if !(300..=86_400).contains(&self.session_ttl_s) {
            return Err("session_ttl_s must be between 300 and 86400".into());
        }
        if !self.features_allowed.contains(Features::VIEW) {
            return Err("features_allowed must include view".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enum_labels_roundtrip_with_serde_and_fromstr() {
        for v in ConsentPolicy::VARIANTS {
            let json = serde_json::to_string(v).unwrap();
            assert_eq!(json, format!("\"{}\"", v.as_str()));
            assert_eq!(v.as_str().parse::<ConsentPolicy>().unwrap(), *v);
        }
        for v in ConcurrencyPolicy::VARIANTS {
            assert_eq!(v.as_str().parse::<ConcurrencyPolicy>().unwrap(), *v);
        }
        assert!("sneaky".parse::<ConsentPolicy>().is_err());
    }

    #[test]
    fn default_policy_is_valid_and_asks_first() {
        let p = DevicePolicy::default();
        p.validate().unwrap();
        assert_eq!(p.consent, ConsentPolicy::AskAllowOnTimeout);
        assert_eq!(p.concurrency, ConcurrencyPolicy::SingleController);
    }

    #[test]
    fn view_cannot_be_removed() {
        let p = DevicePolicy {
            features_allowed: Features::CONTROL,
            ..Default::default()
        };
        assert!(p.validate().is_err());
    }
}
