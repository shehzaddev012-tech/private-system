//! Signing in to a Sky Bridge account (the control plane), as the first step towards
//! replacing a bare ID and password with real accounts and device registration.
//!
//! This only covers sign-in itself: `POST /auth/login`, then (if the account has an
//! authenticator) `POST /auth/totp/verify`, then `POST /auth/complete`, which proves this
//! machine's identity with the same Ed25519 key already used for the hub and returns a
//! bearer token. Listing and enrolling remote-desktop devices under that account is a
//! separate, later step.

use anyhow::{anyhow, ensure, Context, Result};
use harbor_proto::api::{
    ClientDeviceRegistration, CreateEnrollmentTokenRequest, DeviceDto, EnrollRequest,
    EnrollResponse, EnrollmentTokenResponse, LoginCompleteRequest, LoginRequest, LoginResponse,
    LoginStep, RequestSessionResponse, TokenResponse, TotpVerifyRequest,
};

fn url(base: &str, path: &str) -> String {
    format!(
        "{}{}{path}",
        base.trim_end_matches('/'),
        harbor_proto::API_PREFIX
    )
}

fn post_json<T: serde::Serialize, R: serde::de::DeserializeOwned>(
    base: &str,
    path: &str,
    body: &T,
) -> Result<R> {
    let response = ureq::post(&url(base, path))
        .send_json(body)
        .map_err(describe)?;
    response
        .into_json::<R>()
        .context("the account server sent back something unexpected")
}

/// Like [`post_json`], but with the signed-in account's bearer token attached.
fn post_json_auth<T: serde::Serialize, R: serde::de::DeserializeOwned>(
    base: &str,
    path: &str,
    access_token: &str,
    body: &T,
) -> Result<R> {
    let response = ureq::post(&url(base, path))
        .set("Authorization", &format!("Bearer {access_token}"))
        .send_json(body)
        .map_err(describe_auth)?;
    response
        .into_json::<R>()
        .context("the account server sent back something unexpected")
}

/// A bearer-authenticated `GET` with no body.
fn get_json_auth<R: serde::de::DeserializeOwned>(
    base: &str,
    path: &str,
    access_token: &str,
) -> Result<R> {
    let response = ureq::get(&url(base, path))
        .set("Authorization", &format!("Bearer {access_token}"))
        .call()
        .map_err(describe_auth)?;
    response
        .into_json::<R>()
        .context("the account server sent back something unexpected")
}

/// For `/auth/login`, where a 401 means the email or password is wrong.
fn describe(error: ureq::Error) -> anyhow::Error {
    if let ureq::Error::Status(401, _) = error {
        return anyhow!("the email or password is not right");
    }
    describe_common(error)
}

/// For bearer-authenticated calls, where a 401 means the sign-in has expired, not that a
/// password was wrong; also forgets the stale session so the UI reflects it.
fn describe_auth(error: ureq::Error) -> anyhow::Error {
    if let ureq::Error::Status(401, _) = error {
        let _ = crate::store::forget_account_session();
        return anyhow!("your sign-in has expired; sign in again");
    }
    describe_common(error)
}

fn describe_common(error: ureq::Error) -> anyhow::Error {
    match error {
        ureq::Error::Status(429, _) => anyhow!("too many attempts: wait a bit and try again"),
        ureq::Error::Status(code, response) => {
            let detail = response
                .into_json::<serde_json::Value>()
                .ok()
                .and_then(|v| v["error"]["message"].as_str().map(str::to_string))
                .unwrap_or_default();
            anyhow!(
                "the account server refused this (HTTP {code}){}",
                if detail.is_empty() {
                    String::new()
                } else {
                    format!(": {detail}")
                }
            )
        }
        ureq::Error::Transport(transport) => {
            anyhow!("could not reach the account server: {transport}")
        }
    }
}

/// Sign in to `base` (the account server's address). `totp` is the 6-digit authenticator
/// code, needed only if the account has one set up; call this again with it once
/// `Err` says so (see [`needs_totp`]).
pub fn sign_in(base: &str, email: &str, password: &str, totp: Option<&str>) -> Result<()> {
    ensure!(
        !base.trim().is_empty(),
        "set the account server address first"
    );
    let identity = crate::store::identity()?;

    let login: LoginResponse = post_json(
        base,
        "/auth/login",
        &LoginRequest {
            email: email.to_string(),
            password: password.to_string(),
        },
    )?;

    let login_token = match login.next {
        LoginStep::Complete => login.login_token,
        LoginStep::Totp => {
            let Some(code) = totp else {
                return Err(anyhow!(NEEDS_TOTP));
            };
            let verified: LoginResponse = post_json(
                base,
                "/auth/totp/verify",
                &TotpVerifyRequest {
                    login_token: login.login_token,
                    code: code.to_string(),
                },
            )?;
            ensure!(
                verified.next == LoginStep::Complete,
                "unexpected next step after the authenticator code"
            );
            verified.login_token
        }
        LoginStep::TotpSetup => {
            return Err(anyhow!(
                "this account needs an authenticator app set up first; that is not supported here yet"
            ));
        }
    };

    let signature = identity.sign(login_token.as_bytes());
    let tokens: TokenResponse = post_json(
        base,
        "/auth/complete",
        &LoginCompleteRequest {
            login_token,
            client_device: ClientDeviceRegistration {
                name: std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows PC".into()),
                os_info: serde_json::json!({ "os": "windows" }),
                keys: identity.public(),
                signature: data_encoding::BASE64URL_NOPAD.encode(&signature),
            },
        },
    )?;

    crate::store::save_account_session(email, &tokens.access_token, &tokens.refresh_token)
}

/// The exact message [`sign_in`] fails with when an authenticator code is needed, so the
/// caller can show a code field and call it again.
pub const NEEDS_TOTP: &str = "this account needs the 6-digit authenticator code";

/// Register this computer as a remote-desktop device under the signed-in account, so it
/// can eventually be reached by ID or password. Needs an administrator account, since
/// only an administrator may create the one-time enrollment token this uses; returns the
/// key fingerprint to show once enrolled.
pub fn enroll_this_device(base: &str) -> Result<String> {
    let session =
        crate::store::account_session().ok_or_else(|| anyhow!("sign in to an account first"))?;
    let identity = crate::store::identity()?;

    let hostname = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows PC".into());
    let token: EnrollmentTokenResponse = post_json_auth(
        base,
        "/devices/enrollment-tokens",
        &session.access_token,
        &CreateEnrollmentTokenRequest {
            name_hint: Some(hostname.clone()),
            group_id: None,
            ttl_secs: Some(300),
        },
    )
    .context("could not create an enrollment token (an administrator account is needed)")?;

    let enrolled: EnrollResponse = post_json(
        base,
        "/devices/enroll",
        &EnrollRequest {
            token: token.token,
            keys: identity.public(),
            hw_info: serde_json::json!({ "os": "windows", "hostname": hostname }),
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
        },
    )?;

    crate::store::save_device_enrollment(&enrolled.device_id.to_string(), &enrolled.fingerprint)?;
    Ok(enrolled.fingerprint)
}

/// Asks the control plane to broker a session with an enrolled device: if it is online
/// and the signed-in account may reach it, the person at that computer is asked to allow
/// it, and this returns its current hub ID and password on success.
pub fn request_session(base: &str, device_id: &uuid::Uuid) -> Result<RequestSessionResponse> {
    let session =
        crate::store::account_session().ok_or_else(|| anyhow!("sign in to an account first"))?;
    post_json_auth(
        base,
        &format!("/devices/{device_id}/sessions"),
        &session.access_token,
        &serde_json::json!({}),
    )
}

/// Every device enrolled under the signed-in account, newest first.
pub fn list_devices(base: &str) -> Result<Vec<DeviceDto>> {
    let session =
        crate::store::account_session().ok_or_else(|| anyhow!("sign in to an account first"))?;
    let mut devices: Vec<DeviceDto> = get_json_auth(base, "/devices", &session.access_token)?;
    devices.sort_by_key(|d| std::cmp::Reverse(d.enrolled_at));
    Ok(devices)
}
