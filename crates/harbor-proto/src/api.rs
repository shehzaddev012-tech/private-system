//! Control-plane JSON API types shared by the server, the developer client
//! and the admin dashboard. Every request and response body lives here.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{DevicePolicy, Features, Key32, PublicKeys};

#[cfg(feature = "openapi")]
use utoipa::ToSchema;

// ───────────────────────────── common ─────────────────────────────

/// Error body returned with any non-2xx status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ApiErrorBody {
    /// Error detail.
    pub error: ApiErrorDetail,
}

/// Machine-readable code plus human message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ApiErrorDetail {
    /// Stable snake_case code, e.g. `invalid_credentials`.
    pub code: String,
    /// Human-readable message. Never contains secrets.
    pub message: String,
}

/// Cursor-paginated list.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct Page<T> {
    /// Items in this page.
    pub items: Vec<T>,
    /// Pass as `cursor` to fetch the next page; absent on the last page.
    pub next_cursor: Option<String>,
}

/// Pagination query parameters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::IntoParams))]
pub struct PageQuery {
    /// Opaque cursor from a previous page.
    pub cursor: Option<String>,
    /// Page size, 1..=200 (default 50).
    pub limit: Option<u32>,
}

/// Account role.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub enum UserRole {
    /// Manages everything.
    Admin,
    /// Uses granted devices.
    Developer,
    /// Read-only access to audit, sessions and security events.
    Auditor,
}
str_enum!(UserRole { Admin => "admin", Developer => "developer", Auditor => "auditor" });

/// Account status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub enum UserStatus {
    /// May log in.
    Active,
    /// Locked out; sessions ended.
    Disabled,
    /// Created, invite not yet accepted.
    PendingInvite,
}
str_enum!(UserStatus { Active => "active", Disabled => "disabled", PendingInvite => "pending_invite" });

/// Host device status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub enum DeviceStatus {
    /// Registered and usable.
    Enrolled,
    /// Removed; the host wipes its credentials when told.
    Revoked,
}
str_enum!(DeviceStatus { Enrolled => "enrolled", Revoked => "revoked" });

/// Client device status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub enum ClientDeviceStatus {
    /// Usable.
    Active,
    /// Tokens bound to it are dead.
    Revoked,
}
str_enum!(ClientDeviceStatus { Active => "active", Revoked => "revoked" });

/// Security event severity.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub enum Severity {
    /// Informational.
    Info,
    /// Needs a look.
    Warning,
    /// Needs action.
    Critical,
}
str_enum!(Severity { Info => "info", Warning => "warning", Critical => "critical" });

/// Purpose of a control-plane signing key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub enum KeyPurpose {
    /// Signs session tickets.
    Ticket,
    /// Signs access tokens.
    Token,
    /// Signs relay tokens.
    Relay,
}
str_enum!(KeyPurpose { Ticket => "ticket", Token => "token", Relay => "relay" });

/// A control-plane public key that hosts pin at enrolment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ControlKey {
    /// Key id.
    pub kid: String,
    /// What it signs.
    pub purpose: KeyPurpose,
    /// Ed25519 verifying key.
    pub public_key: Key32,
}

// ───────────────────────────── auth ─────────────────────────────

/// `POST /auth/login`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct LoginRequest {
    /// Account email.
    pub email: String,
    /// Password.
    pub password: String,
}

/// What the client must do next in the login flow.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub enum LoginStep {
    /// Call `POST /auth/totp/verify` with a code.
    Totp,
    /// Call `POST /auth/totp/setup` then `POST /auth/totp/confirm`.
    TotpSetup,
    /// Call `POST /auth/complete` with the client device registration.
    Complete,
}

/// Intermediate login state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct LoginResponse {
    /// Opaque, short-lived token carried through the remaining steps.
    pub login_token: String,
    /// Next step.
    pub next: LoginStep,
    /// Seconds until `login_token` expires.
    pub expires_in: u64,
}

/// `POST /auth/totp/verify`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct TotpVerifyRequest {
    /// From `LoginResponse`.
    pub login_token: String,
    /// Six-digit code.
    pub code: String,
}

/// `POST /auth/totp/setup`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct TotpSetupRequest {
    /// From `LoginResponse` with `next = totp_setup`.
    pub login_token: String,
}

/// Secret to enrol in an authenticator app. Shown once.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct TotpSetupResponse {
    /// Base32 secret.
    pub secret_base32: String,
    /// `otpauth://` URI for QR display.
    pub otpauth_uri: String,
}

/// `POST /auth/totp/confirm`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct TotpConfirmRequest {
    /// From `LoginResponse`.
    pub login_token: String,
    /// Code generated from the new secret.
    pub code: String,
}

/// The developer's machine, registered or re-asserted at every login.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ClientDeviceRegistration {
    /// Display name, e.g. hostname.
    pub name: String,
    /// Free-form OS information.
    pub os_info: Value,
    /// Identity keys generated on the machine.
    pub keys: PublicKeys,
    /// Base64url Ed25519 signature over the UTF-8 bytes of `login_token`,
    /// proving possession of `keys.signing`.
    pub signature: String,
}

/// `POST /auth/complete`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct LoginCompleteRequest {
    /// From the previous step.
    pub login_token: String,
    /// This machine.
    pub client_device: ClientDeviceRegistration,
}

/// Issued tokens.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct TokenResponse {
    /// Bearer token for the API.
    pub access_token: String,
    /// Single-use token for `POST /auth/refresh`.
    pub refresh_token: String,
    /// Always `Bearer`.
    pub token_type: String,
    /// Seconds until `access_token` expires.
    pub access_expires_in: u64,
    /// The client device the tokens are bound to.
    pub client_device_id: Uuid,
    /// The account.
    pub user: UserDto,
}

/// `POST /auth/refresh`. Must be signed with the client device key (see `X-Harbor-Client` header).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct RefreshRequest {
    /// The current refresh token.
    pub refresh_token: String,
}

/// `POST /auth/accept-invite`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct AcceptInviteRequest {
    /// One-time invite token from the administrator.
    pub invite_token: String,
    /// Chosen password (minimum 12 characters).
    pub password: String,
}

/// Result of accepting an invite.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct AcceptInviteResponse {
    /// Account id.
    pub user_id: Uuid,
    /// Account email.
    pub email: String,
}

// ───────────────────────────── users ─────────────────────────────

/// Account.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct UserDto {
    /// Id.
    pub id: Uuid,
    /// Email (login).
    pub email: String,
    /// Display name.
    pub display_name: String,
    /// Role.
    pub role: UserRole,
    /// Status.
    pub status: UserStatus,
    /// Whether TOTP is enrolled.
    pub totp_enabled: bool,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last successful login.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_login_at: Option<OffsetDateTime>,
}

/// `GET /me`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct MeResponse {
    /// The caller.
    pub user: UserDto,
    /// The client device the token is bound to.
    pub client_device_id: Uuid,
}

/// `POST /users` (admin).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct CreateUserRequest {
    /// Email.
    pub email: String,
    /// Display name.
    pub display_name: String,
    /// Role.
    pub role: UserRole,
}

/// One-time invite. The token is shown once and stored hashed.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct InviteResponse {
    /// The account.
    pub user: UserDto,
    /// Token to hand to the person out of band.
    pub invite_token: String,
    /// Expiry.
    #[serde(with = "time::serde::rfc3339")]
    pub invite_expires_at: OffsetDateTime,
}

/// `PATCH /users/{id}` (admin).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct UpdateUserRequest {
    /// New display name.
    pub display_name: Option<String>,
    /// New role.
    pub role: Option<UserRole>,
    /// `active` or `disabled`.
    pub status: Option<UserStatus>,
}

/// A developer's machine.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ClientDeviceDto {
    /// Id.
    pub id: Uuid,
    /// Owner.
    pub user_id: Uuid,
    /// Name.
    pub name: String,
    /// Identity keys.
    pub keys: PublicKeys,
    /// OS info.
    pub os_info: Value,
    /// Status.
    pub status: ClientDeviceStatus,
    /// Registered.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Last token issued or refreshed.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_seen_at: Option<OffsetDateTime>,
}

// ───────────────────────────── devices ─────────────────────────────

/// `POST /devices/enrollment-tokens` (admin).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct CreateEnrollmentTokenRequest {
    /// Suggested device name.
    pub name_hint: Option<String>,
    /// Group the device joins.
    pub group_id: Option<Uuid>,
    /// Lifetime in seconds (default 86400, max 604800).
    pub ttl_secs: Option<u64>,
}

/// One-time enrolment token. Shown once.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct EnrollmentTokenResponse {
    /// Record id.
    pub id: Uuid,
    /// The secret.
    pub token: String,
    /// Expiry.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// `POST /devices/enroll` (unauthenticated, token-gated).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct EnrollRequest {
    /// Enrolment token.
    pub token: String,
    /// Identity keys generated on the host.
    pub keys: PublicKeys,
    /// Hostname, OS build, hardware summary.
    pub hw_info: Value,
    /// Agent version.
    pub agent_version: String,
}

/// Enrolment result. The host pins `control_keys`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct EnrollResponse {
    /// Assigned device id.
    pub device_id: Uuid,
    /// Human-readable key fingerprint, also shown in the dashboard.
    pub fingerprint: String,
    /// Control-plane public keys to pin.
    pub control_keys: Vec<ControlKey>,
    /// Initial policy.
    pub policy: DevicePolicy,
    /// WebSocket URL for the device channel.
    pub ws_url: String,
}

/// `POST /devices/{id}/sessions`. The host is asked to allow this before it returns.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct RequestSessionResponse {
    /// Whether the person at the device allowed it.
    pub accepted: bool,
    /// The device's current hub ID, if allowed.
    pub hub_id: Option<String>,
    /// The device's current hub password, if allowed.
    pub hub_password: Option<String>,
}

/// `POST /devices/{id}/connect-codes`: delegate some of the caller's own access to
/// whoever redeems the returned code, for "give remote access to someone else"
/// without a prior grant.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct ConnectCodeResponse {
    /// The plaintext code, shown once.
    pub code: String,
    /// When the code stops being redeemable.
    #[serde(with = "time::serde::rfc3339")]
    pub expires_at: OffsetDateTime,
}

/// `POST /connect-codes/redeem`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct RedeemConnectCodeRequest {
    /// The code as typed by the person redeeming it.
    pub code: String,
}

/// The device a redeemed code now grants access to.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct RedeemConnectCodeResponse {
    /// The device id, for an immediate `POST /devices/{id}/sessions`.
    pub device_id: Uuid,
    /// The device's name, to show who redeemed what.
    pub device_name: String,
}

/// Host device.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct DeviceDto {
    /// Id.
    pub id: Uuid,
    /// Name.
    pub name: String,
    /// Group.
    pub group_id: Option<Uuid>,
    /// Key fingerprint.
    pub fingerprint: String,
    /// Identity keys.
    pub keys: PublicKeys,
    /// Status.
    pub status: DeviceStatus,
    /// Connected to the control plane right now.
    pub online: bool,
    /// Last heartbeat.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_seen_at: Option<OffsetDateTime>,
    /// Policy.
    pub policy: DevicePolicy,
    /// Hardware info.
    pub hw_info: Value,
    /// Agent version.
    pub agent_version: Option<String>,
    /// Enrolled.
    #[serde(with = "time::serde::rfc3339")]
    pub enrolled_at: OffsetDateTime,
    /// Features the caller may use on this device (empty if none).
    pub my_features: Features,
    /// Whether the caller may take control.
    pub my_may_control: bool,
}

/// `PATCH /devices/{id}` (admin).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct UpdateDeviceRequest {
    /// New name.
    pub name: Option<String>,
    /// Move to group.
    pub group_id: Option<Uuid>,
    /// Remove from its group.
    #[serde(default)]
    pub clear_group: bool,
    /// Replace the policy.
    pub policy: Option<DevicePolicy>,
}

/// `GET /devices` filters.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::IntoParams))]
pub struct ListDevicesQuery {
    /// Only this group.
    pub group_id: Option<Uuid>,
    /// Only this status (default: enrolled).
    pub status: Option<DeviceStatus>,
    /// Only online or offline devices.
    pub online: Option<bool>,
}

/// Device group.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct GroupDto {
    /// Id.
    pub id: Uuid,
    /// Name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Created.
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    /// Enrolled devices in the group.
    pub device_count: i64,
}

/// `POST /groups` and `PATCH /groups/{id}` (admin).
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct GroupRequest {
    /// Name (unique).
    pub name: String,
    /// Description.
    #[serde(default)]
    pub description: String,
}

// ───────────────────────────── grants ─────────────────────────────

/// Who a grant applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub enum GrantSubject {
    /// One account.
    User {
        /// Account id.
        user_id: Uuid,
    },
    /// Everyone with a role.
    Role {
        /// Role.
        role: UserRole,
    },
}

/// What a grant applies to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub enum GrantObject {
    /// One device.
    Device {
        /// Device id.
        device_id: Uuid,
    },
    /// Every device in a group.
    Group {
        /// Group id.
        group_id: Uuid,
    },
}

/// Access grant.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct GrantDto {
    /// Id.
    pub id: Uuid,
    /// Subject.
    pub subject: GrantSubject,
    /// Object.
    pub object: GrantObject,
    /// Features.
    pub features: Features,
    /// Whether the subject may take control (else view-only even with `control`).
    pub may_control: bool,
    /// Expiry.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    /// Granting admin.
    pub granted_by: Uuid,
    /// Granted.
    #[serde(with = "time::serde::rfc3339")]
    pub granted_at: OffsetDateTime,
    /// Note.
    pub note: String,
}

/// `POST /grants` (admin).
#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct CreateGrantRequest {
    /// Subject.
    pub subject: GrantSubject,
    /// Object.
    pub object: GrantObject,
    /// Features.
    pub features: Features,
    /// May take control (default true).
    #[serde(default = "default_true")]
    pub may_control: bool,
    /// Expiry.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    /// Note.
    #[serde(default)]
    pub note: String,
}

fn default_true() -> bool {
    true
}

/// `GET /grants` filters.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::IntoParams))]
pub struct ListGrantsQuery {
    /// Grants whose subject is this user.
    pub user_id: Option<Uuid>,
    /// Grants whose object is this device.
    pub device_id: Option<Uuid>,
    /// Grants whose object is this group.
    pub group_id: Option<Uuid>,
}

// ───────────────────────────── audit ─────────────────────────────

/// Audit log row.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct AuditEntryDto {
    /// Id.
    pub id: Uuid,
    /// When.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// Acting user.
    pub actor_user_id: Option<Uuid>,
    /// Acting device.
    pub actor_device_id: Option<Uuid>,
    /// Source IP.
    pub actor_ip: Option<String>,
    /// Action, e.g. `device.revoke`.
    pub action: String,
    /// Target type.
    pub target_type: Option<String>,
    /// Target id.
    pub target_id: Option<Uuid>,
    /// Details.
    pub data: Value,
    /// Request correlation id.
    pub request_id: Option<Uuid>,
}

/// `GET /audit` filters.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::IntoParams))]
pub struct AuditQuery {
    /// Acting user.
    pub actor_user_id: Option<Uuid>,
    /// Target type.
    pub target_type: Option<String>,
    /// Target id.
    pub target_id: Option<Uuid>,
    /// Action prefix, e.g. `device.`.
    pub action: Option<String>,
    /// Not before.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub from: Option<OffsetDateTime>,
    /// Not after.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub to: Option<OffsetDateTime>,
}

/// Security event row.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct SecurityEventDto {
    /// Id.
    pub id: Uuid,
    /// When.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// Severity.
    pub severity: Severity,
    /// Kind, e.g. `login.failed`.
    pub kind: String,
    /// User involved.
    pub user_id: Option<Uuid>,
    /// Device involved.
    pub device_id: Option<Uuid>,
    /// Source IP.
    pub ip: Option<String>,
    /// Details.
    pub data: Value,
}

/// `GET /security-events` filters.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::IntoParams))]
pub struct SecurityEventQuery {
    /// Minimum severity.
    pub min_severity: Option<Severity>,
    /// Not before.
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub from: Option<OffsetDateTime>,
}

// ───────────────────────────── stats ─────────────────────────────

/// `GET /stats/overview`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(ToSchema))]
pub struct StatsOverview {
    /// Enrolled devices.
    pub devices_total: i64,
    /// Enrolled devices currently connected.
    pub devices_online: i64,
    /// Enrolled devices not connected.
    pub devices_offline: i64,
    /// Accounts with the developer role.
    pub developers_total: i64,
    /// Active accounts of any role.
    pub users_active: i64,
    /// Sessions in progress.
    pub active_sessions: i64,
    /// Warning-level security events in the last 24 h.
    pub security_warnings_24h: i64,
    /// Critical security events in the last 24 h.
    pub security_critical_24h: i64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn grant_subject_is_tagged() {
        let s = GrantSubject::Role {
            role: UserRole::Developer,
        };
        assert_eq!(
            serde_json::to_string(&s).unwrap(),
            r#"{"type":"role","role":"developer"}"#
        );
        let o: GrantObject = serde_json::from_str(
            r#"{"type":"device","device_id":"00000000-0000-0000-0000-000000000000"}"#,
        )
        .unwrap();
        assert_eq!(
            o,
            GrantObject::Device {
                device_id: Uuid::nil()
            }
        );
    }

    #[test]
    fn create_grant_defaults_may_control() {
        let r: CreateGrantRequest = serde_json::from_str(
            r#"{"subject":{"type":"user","user_id":"00000000-0000-0000-0000-000000000000"},
                "object":{"type":"group","group_id":"00000000-0000-0000-0000-000000000000"},
                "features":["view"]}"#,
        )
        .unwrap();
        assert!(r.may_control);
        assert_eq!(r.features, Features::VIEW);
    }
}

// ───────────────────────────── request signing ─────────────────────────────

/// Header carrying the client-device signature on state-changing requests:
/// `t=<unix seconds>,s=<base64url Ed25519 signature>`.
pub const CLIENT_SIGNATURE_HEADER: &str = "x-harbor-client-signature";

/// Domain prefix for request signatures.
pub const CLIENT_SIGNATURE_DOMAIN: &str = "HARBOR-CLIENT-V1";

/// Bytes a client device signs for a request:
/// `DOMAIN \n METHOD \n path?query \n timestamp \n sha256_hex(body)`.
pub fn client_signature_message(
    method: &str,
    path_and_query: &str,
    timestamp: i64,
    body_sha256_hex: &str,
) -> Vec<u8> {
    format!(
        "{CLIENT_SIGNATURE_DOMAIN}\n{}\n{path_and_query}\n{timestamp}\n{body_sha256_hex}",
        method.to_ascii_uppercase()
    )
    .into_bytes()
}

/// Parse the header value into `(timestamp, signature bytes)`.
pub fn parse_client_signature(value: &str) -> Option<(i64, Vec<u8>)> {
    let mut t = None;
    let mut s = None;
    for part in value.split(',') {
        let (k, v) = part.trim().split_once('=')?;
        match k {
            "t" => t = Some(v.parse::<i64>().ok()?),
            "s" => s = Some(data_encoding::BASE64URL_NOPAD.decode(v.as_bytes()).ok()?),
            _ => return None,
        }
    }
    Some((t?, s?))
}

/// Format the header value.
pub fn format_client_signature(timestamp: i64, signature: &[u8]) -> String {
    format!(
        "t={timestamp},s={}",
        data_encoding::BASE64URL_NOPAD.encode(signature)
    )
}

#[cfg(test)]
mod signature_tests {
    use super::*;

    #[test]
    fn header_roundtrip() {
        let v = format_client_signature(1700000000, &[1, 2, 3]);
        assert_eq!(
            parse_client_signature(&v),
            Some((1700000000, vec![1, 2, 3]))
        );
        assert!(parse_client_signature("t=abc,s=AQID").is_none());
        assert!(parse_client_signature("s=AQID").is_none());
        assert!(parse_client_signature("t=1,s=AQID,x=1").is_none());
    }

    #[test]
    fn message_layout_uppercases_method() {
        let m = client_signature_message("post", "/v1/x?y=1", 5, "ab");
        assert_eq!(m, b"HARBOR-CLIENT-V1\nPOST\n/v1/x?y=1\n5\nab");
    }
}
