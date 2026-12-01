//! The single authorisation decision: which features a user may exercise on a
//! device. Used by every API handler and, in Phase 2, by session creation.

use std::collections::HashMap;

use harbor_proto::{
    api::{DeviceStatus, GrantObject, GrantSubject, UserRole, UserStatus},
    Features,
};
use sqlx::PgExecutor;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::db::{devices::DeviceRow, grants::GrantRow, users::UserRow};

/// Effective access of one user to one device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Access {
    /// Features the user may use.
    pub features: Features,
    /// Whether the user may hold control (as opposed to viewing only).
    pub may_control: bool,
}

impl Access {
    /// No access.
    pub const NONE: Access = Access {
        features: Features::empty(),
        may_control: false,
    };

    /// Whether the user may at least view.
    pub fn can_view(&self) -> bool {
        self.features.contains(Features::VIEW)
    }
}

/// Inputs describing the user.
#[derive(Clone, Copy, Debug)]
pub struct Subject {
    pub user_id: Uuid,
    pub role: UserRole,
    pub status: UserStatus,
}

/// Inputs describing the device.
#[derive(Clone, Copy, Debug)]
pub struct Object {
    pub device_id: Uuid,
    pub group_id: Option<Uuid>,
    pub status: DeviceStatus,
    pub features_allowed: Features,
}

/// Pure decision function.
///
/// * Inactive users and revoked devices get nothing.
/// * Admins get every feature the device policy allows.
/// * Otherwise the union of all live, unexpired grants whose subject is the user
///   or their role and whose object is the device or its group, intersected with
///   the device's allowed features. Control requires both the `control` feature
///   and `may_control` on at least one contributing grant.
pub fn evaluate(
    subject: Subject,
    object: Object,
    grants: &[GrantRow],
    now: OffsetDateTime,
) -> Access {
    if subject.status != UserStatus::Active || object.status != DeviceStatus::Enrolled {
        return Access::NONE;
    }
    if subject.role == UserRole::Admin {
        let features = object.features_allowed;
        return Access {
            features,
            may_control: features.contains(Features::CONTROL),
        };
    }
    let mut features = Features::empty();
    let mut may_control = false;
    for g in grants {
        if g.expires_at.is_some_and(|e| e <= now) {
            continue;
        }
        let subject_ok = match g.subject() {
            GrantSubject::User { user_id } => user_id == subject.user_id,
            GrantSubject::Role { role } => role == subject.role,
        };
        let object_ok = match g.object() {
            GrantObject::Device { device_id } => device_id == object.device_id,
            GrantObject::Group { group_id } => Some(group_id) == object.group_id,
        };
        if subject_ok && object_ok {
            features |= g.features();
            may_control |= g.may_control && g.features().contains(Features::CONTROL);
        }
    }
    features &= object.features_allowed;
    Access {
        features,
        may_control: may_control && features.contains(Features::CONTROL),
    }
}

fn subject_of(user: &UserRow) -> Subject {
    Subject {
        user_id: user.id,
        role: user.role(),
        status: user.status(),
    }
}

fn object_of(device: &DeviceRow) -> Object {
    Object {
        device_id: device.id,
        group_id: device.group_id,
        status: device.status(),
        features_allowed: Features::from_db(device.features_allowed),
    }
}

/// Access of `user` to each of `devices`, loading the user's grants once.
pub async fn access_map<'e>(
    exec: impl PgExecutor<'e>,
    user: &UserRow,
    devices: &[DeviceRow],
) -> sqlx::Result<HashMap<Uuid, Access>> {
    let grants = if user.role() == UserRole::Admin {
        Vec::new()
    } else {
        crate::db::grants::live_for_subject(exec, user.id, user.role()).await?
    };
    let now = OffsetDateTime::now_utc();
    Ok(devices
        .iter()
        .map(|d| (d.id, evaluate(subject_of(user), object_of(d), &grants, now)))
        .collect())
}

/// Access of `user` to one device.
pub async fn access_for<'e>(
    exec: impl PgExecutor<'e>,
    user: &UserRow,
    device: &DeviceRow,
) -> sqlx::Result<Access> {
    Ok(access_map(exec, user, std::slice::from_ref(device))
        .await?
        .remove(&device.id)
        .unwrap_or(Access::NONE))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use time::Duration;

    use super::*;

    fn grant(
        subject: GrantSubject,
        object: GrantObject,
        features: Features,
        may_control: bool,
        expires_at: Option<OffsetDateTime>,
    ) -> GrantRow {
        let (user_id, role) = match subject {
            GrantSubject::User { user_id } => (Some(user_id), None),
            GrantSubject::Role { role } => (None, Some(role.as_str().to_owned())),
        };
        let (device_id, group_id) = match object {
            GrantObject::Device { device_id } => (Some(device_id), None),
            GrantObject::Group { group_id } => (None, Some(group_id)),
        };
        GrantRow {
            id: Uuid::now_v7(),
            user_id,
            role,
            device_id,
            group_id,
            features: features.to_db(),
            may_control,
            expires_at,
            granted_by: Uuid::nil(),
            granted_at: OffsetDateTime::now_utc(),
            note: String::new(),
        }
    }

    const U: Uuid = Uuid::from_u128(1);
    const OTHER_U: Uuid = Uuid::from_u128(2);
    const D: Uuid = Uuid::from_u128(10);
    const OTHER_D: Uuid = Uuid::from_u128(11);
    const G: Uuid = Uuid::from_u128(20);
    const OTHER_G: Uuid = Uuid::from_u128(21);

    fn dev() -> Subject {
        Subject {
            user_id: U,
            role: UserRole::Developer,
            status: UserStatus::Active,
        }
    }
    fn device() -> Object {
        Object {
            device_id: D,
            group_id: Some(G),
            status: DeviceStatus::Enrolled,
            features_allowed: Features::ALL,
        }
    }

    #[test]
    fn direct_and_group_grants_union() {
        let now = OffsetDateTime::now_utc();
        let grants = [
            grant(
                GrantSubject::User { user_id: U },
                GrantObject::Device { device_id: D },
                Features::VIEW,
                false,
                None,
            ),
            grant(
                GrantSubject::Role {
                    role: UserRole::Developer,
                },
                GrantObject::Group { group_id: G },
                Features::CONTROL | Features::CLIPBOARD_IN,
                true,
                None,
            ),
            grant(
                GrantSubject::User { user_id: OTHER_U },
                GrantObject::Device { device_id: D },
                Features::ALL,
                true,
                None,
            ),
            grant(
                GrantSubject::User { user_id: U },
                GrantObject::Device { device_id: OTHER_D },
                Features::ALL,
                true,
                None,
            ),
            grant(
                GrantSubject::User { user_id: U },
                GrantObject::Group { group_id: OTHER_G },
                Features::ALL,
                true,
                None,
            ),
        ];
        let a = evaluate(dev(), device(), &grants, now);
        assert_eq!(
            a.features,
            Features::VIEW | Features::CONTROL | Features::CLIPBOARD_IN
        );
        assert!(a.may_control);
    }

    #[test]
    fn expired_and_view_only_control() {
        let now = OffsetDateTime::now_utc();
        let expired = grant(
            GrantSubject::User { user_id: U },
            GrantObject::Device { device_id: D },
            Features::ALL,
            true,
            Some(now - Duration::seconds(1)),
        );
        assert_eq!(evaluate(dev(), device(), &[expired], now), Access::NONE);
        let view_only = grant(
            GrantSubject::User { user_id: U },
            GrantObject::Device { device_id: D },
            Features::VIEW | Features::CONTROL,
            false,
            None,
        );
        let a = evaluate(dev(), device(), &[view_only], now);
        assert_eq!(a.features, Features::VIEW | Features::CONTROL);
        assert!(
            !a.may_control,
            "control bit without may_control is view-only with the right to request control"
        );
    }

    #[test]
    fn device_policy_caps_features_and_admin_bypasses_grants() {
        let now = OffsetDateTime::now_utc();
        let capped = Object {
            features_allowed: Features::VIEW | Features::CONTROL,
            ..device()
        };
        let g = grant(
            GrantSubject::User { user_id: U },
            GrantObject::Device { device_id: D },
            Features::ALL,
            true,
            None,
        );
        let a = evaluate(dev(), capped, &[g], now);
        assert_eq!(a.features, Features::VIEW | Features::CONTROL);
        let admin = Subject {
            role: UserRole::Admin,
            ..dev()
        };
        let a = evaluate(admin, capped, &[], now);
        assert_eq!(a.features, Features::VIEW | Features::CONTROL);
        assert!(a.may_control);
        let view_only_device = Object {
            features_allowed: Features::VIEW,
            ..device()
        };
        assert!(!evaluate(admin, view_only_device, &[], now).may_control);
    }

    #[test]
    fn inactive_user_or_revoked_device_gets_nothing() {
        let now = OffsetDateTime::now_utc();
        let g = grant(
            GrantSubject::User { user_id: U },
            GrantObject::Device { device_id: D },
            Features::ALL,
            true,
            None,
        );
        let disabled = Subject {
            status: UserStatus::Disabled,
            ..dev()
        };
        assert_eq!(
            evaluate(disabled, device(), std::slice::from_ref(&g), now),
            Access::NONE
        );
        let admin_disabled = Subject {
            role: UserRole::Admin,
            status: UserStatus::Disabled,
            ..dev()
        };
        assert_eq!(evaluate(admin_disabled, device(), &[], now), Access::NONE);
        let revoked = Object {
            status: DeviceStatus::Revoked,
            ..device()
        };
        assert_eq!(evaluate(dev(), revoked, &[g], now), Access::NONE);
    }

    fn arb_features() -> impl Strategy<Value = Features> {
        (0u32..64).prop_map(Features::from_bits_truncate)
    }

    fn arb_grant() -> impl Strategy<Value = GrantRow> {
        (
            prop_oneof![
                Just(GrantSubject::User { user_id: U }),
                Just(GrantSubject::User { user_id: OTHER_U }),
                Just(GrantSubject::Role {
                    role: UserRole::Developer
                }),
                Just(GrantSubject::Role {
                    role: UserRole::Auditor
                })
            ],
            prop_oneof![
                Just(GrantObject::Device { device_id: D }),
                Just(GrantObject::Device { device_id: OTHER_D }),
                Just(GrantObject::Group { group_id: G }),
                Just(GrantObject::Group { group_id: OTHER_G })
            ],
            arb_features(),
            any::<bool>(),
            prop_oneof![Just(None), Just(Some(-10i64)), Just(Some(10i64))],
        )
            .prop_map(|(s, o, f, mc, exp)| {
                grant(
                    s,
                    o,
                    f,
                    mc,
                    exp.map(|d| OffsetDateTime::now_utc() + Duration::hours(d)),
                )
            })
    }

    proptest! {
        #[test]
        fn result_is_within_device_policy(grants in prop::collection::vec(arb_grant(), 0..8), allowed in arb_features()) {
            let obj = Object { features_allowed: allowed, ..device() };
            let a = evaluate(dev(), obj, &grants, OffsetDateTime::now_utc());
            prop_assert!(allowed.contains(a.features));
            prop_assert!(!a.may_control || a.features.contains(Features::CONTROL));
        }

        #[test]
        fn adding_a_grant_never_reduces_access(grants in prop::collection::vec(arb_grant(), 0..6), extra in arb_grant()) {
            let now = OffsetDateTime::now_utc();
            let before = evaluate(dev(), device(), &grants, now);
            let mut more = grants.clone();
            more.push(extra);
            let after = evaluate(dev(), device(), &more, now);
            prop_assert!(after.features.contains(before.features));
            prop_assert!(!before.may_control || after.may_control);
        }

        #[test]
        fn grants_for_others_are_ignored(grants in prop::collection::vec(arb_grant(), 0..8)) {
            let foreign: Vec<GrantRow> = grants.into_iter().filter(|g| {
                let s = matches!(g.subject(), GrantSubject::User { user_id } if user_id == OTHER_U) || matches!(g.subject(), GrantSubject::Role { role: UserRole::Auditor });
                let o = matches!(g.object(), GrantObject::Device { device_id } if device_id == OTHER_D) || matches!(g.object(), GrantObject::Group { group_id } if group_id == OTHER_G);
                s || o
            }).collect();
            prop_assert_eq!(evaluate(dev(), device(), &foreign, OffsetDateTime::now_utc()), Access::NONE);
        }
    }
}
