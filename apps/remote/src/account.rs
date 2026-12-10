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
    client_signature_message, format_client_signature, ClientDeviceRegistration,
    ConnectCodeResponse, CreateEnrollmentTokenRequest, DeviceDto, EnrollRequest, EnrollResponse,
    EnrollmentTokenResponse, LoginCompleteRequest, LoginRequest, LoginResponse, LoginStep,
    RedeemConnectCodeRequest, RedeemConnectCodeResponse, RefreshRequest, RequestSessionResponse,
    TokenResponse, TotpConfirmRequest, TotpSetupRequest, TotpSetupResponse, TotpVerifyRequest,
    CLIENT_SIGNATURE_HEADER,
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

/// Like [`post_json`], but with the signed-in account's bearer token attached and,
/// since the control plane requires it on every mutating authenticated request, this
/// computer's identity signature over the exact bytes sent (see [`sign_request`]).
fn post_json_auth<T: serde::Serialize, R: serde::de::DeserializeOwned>(
    base: &str,
    path: &str,
    access_token: &str,
    body: &T,
) -> Result<R> {
    let identity = crate::store::identity()?;
    let bytes = serde_json::to_vec(body)?;
    let signed_path = format!("{}{path}", harbor_proto::API_PREFIX);
    let signature = sign_request(&identity, "POST", &signed_path, &bytes);
    let response = ureq::post(&url(base, path))
        .set("Authorization", &format!("Bearer {access_token}"))
        .set(CLIENT_SIGNATURE_HEADER, &signature)
        .set("Content-Type", "application/json")
        .send_bytes(&bytes)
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

/// For bearer-authenticated calls, where a 401 means the access token needs refreshing
/// (see [`SESSION_EXPIRED`] and [`with_fresh_token`]), not that a password was wrong.
fn describe_auth(error: ureq::Error) -> anyhow::Error {
    if let ureq::Error::Status(401, _) = error {
        return anyhow!(SESSION_EXPIRED);
    }
    describe_common(error)
}

/// The exact message a bearer-authenticated call fails with when the access token has
/// expired; matched by [`with_fresh_token`] to retry after a refresh.
const SESSION_EXPIRED: &str = "your sign-in has expired; sign in again";

/// Calls `request` with the signed-in account's current access token. If it reports the
/// token has expired, refreshes it once (see [`refresh_session`]) and retries; if the
/// refresh itself fails, forgets the stale session so the UI reflects it.
fn with_fresh_token<R>(base: &str, request: impl Fn(&str) -> Result<R>) -> Result<R> {
    let session =
        crate::store::account_session().ok_or_else(|| anyhow!("sign in to an account first"))?;
    match request(&session.access_token) {
        Err(error) if error.to_string() == SESSION_EXPIRED => {
            if let Err(error) = refresh_session(base, &session) {
                let _ = crate::store::forget_account_session();
                return Err(error.context(SESSION_EXPIRED));
            }
            let session = crate::store::account_session()
                .ok_or_else(|| anyhow!("sign in to an account first"))?;
            request(&session.access_token)
        }
        other => other,
    }
}

/// Signs `body` with this computer's identity key, the way the control plane requires
/// for `/auth/refresh`: see [`client_signature_message`].
fn sign_request(
    identity: &harbor_crypto::Identity,
    method: &str,
    path: &str,
    body: &[u8],
) -> String {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default();
    let body_sha256_hex = data_encoding::HEXLOWER.encode(&harbor_crypto::random::sha256(body));
    let message = client_signature_message(method, path, timestamp, &body_sha256_hex);
    format_client_signature(timestamp, &identity.sign(&message))
}

/// Rotates the signed-in account's refresh token for a fresh access token.
fn refresh_session(base: &str, session: &crate::store::AccountSession) -> Result<()> {
    let identity = crate::store::identity()?;
    let path = format!("{}/auth/refresh", harbor_proto::API_PREFIX);
    let body = serde_json::to_vec(&RefreshRequest {
        refresh_token: session.refresh_token.clone(),
    })?;
    let signature = sign_request(&identity, "POST", &path, &body);
    let response = ureq::post(&url(base, "/auth/refresh"))
        .set(CLIENT_SIGNATURE_HEADER, &signature)
        .send_bytes(&body)
        .map_err(describe_auth)?;
    let tokens: TokenResponse = response
        .into_json()
        .context("the account server sent back something unexpected")?;
    crate::store::save_account_session(&session.email, &tokens.access_token, &tokens.refresh_token)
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

/// What to do next after [`sign_in`].
pub enum SignInStep {
    /// Signed in; the account session is saved.
    Done,
    /// The account already has an authenticator; call [`sign_in`] again with the
    /// 6-digit code it currently shows.
    NeedsCode,
    /// First sign-in for this account: no authenticator is set up yet. Show
    /// `secret_base32` (or `otpauth_uri` as a QR code) for the person to add to their
    /// authenticator app, then call [`confirm_totp_setup`] with the code it then shows.
    NeedsSetup {
        login_token: String,
        secret_base32: String,
        otpauth_uri: String,
    },
}

/// Sign in to `base` (the account server's address). `totp` is the 6-digit authenticator
/// code, needed only if the account already has one set up; call this again with it
/// once it returns [`SignInStep::NeedsCode`]. A brand new account instead returns
/// [`SignInStep::NeedsSetup`]; finish that with [`confirm_totp_setup`], not by calling
/// this again.
pub fn sign_in(base: &str, email: &str, password: &str, totp: Option<&str>) -> Result<SignInStep> {
    ensure!(
        !base.trim().is_empty(),
        "set the account server address first"
    );
    let login: LoginResponse = post_json(
        base,
        "/auth/login",
        &LoginRequest {
            email: email.to_string(),
            password: password.to_string(),
        },
    )?;
    match login.next {
        LoginStep::Complete => {
            complete_sign_in(base, email, login.login_token)?;
            Ok(SignInStep::Done)
        }
        LoginStep::Totp => {
            let Some(code) = totp else {
                return Ok(SignInStep::NeedsCode);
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
            complete_sign_in(base, email, verified.login_token)?;
            Ok(SignInStep::Done)
        }
        LoginStep::TotpSetup => {
            let setup: TotpSetupResponse = post_json(
                base,
                "/auth/totp/setup",
                &TotpSetupRequest {
                    login_token: login.login_token.clone(),
                },
            )?;
            Ok(SignInStep::NeedsSetup {
                login_token: login.login_token,
                secret_base32: setup.secret_base32,
                otpauth_uri: setup.otpauth_uri,
            })
        }
    }
}

/// Finishes a first-time sign-in (see [`SignInStep::NeedsSetup`]) once the authenticator
/// app that was just given `secret_base32` produces its first code.
pub fn confirm_totp_setup(base: &str, email: &str, login_token: &str, code: &str) -> Result<()> {
    let confirmed: LoginResponse = post_json(
        base,
        "/auth/totp/confirm",
        &TotpConfirmRequest {
            login_token: login_token.to_string(),
            code: code.to_string(),
        },
    )?;
    ensure!(
        confirmed.next == LoginStep::Complete,
        "unexpected next step after confirming the authenticator code"
    );
    complete_sign_in(base, email, confirmed.login_token)
}

fn complete_sign_in(base: &str, email: &str, login_token: String) -> Result<()> {
    let identity = crate::store::identity()?;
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

/// Register this computer as a remote-desktop device under the signed-in account, so it
/// can eventually be reached by ID or password. Needs an administrator account, since
/// only an administrator may create the one-time enrollment token this uses; returns the
/// key fingerprint to show once enrolled.
pub fn enroll_this_device(base: &str) -> Result<String> {
    let identity = crate::store::identity()?;
    let hostname = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows PC".into());
    let token: EnrollmentTokenResponse = with_fresh_token(base, |access_token| {
        post_json_auth(
            base,
            "/devices/enrollment-tokens",
            access_token,
            &CreateEnrollmentTokenRequest {
                name_hint: Some(hostname.clone()),
                group_id: None,
                ttl_secs: Some(300),
            },
        )
    })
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
    with_fresh_token(base, |access_token| {
        post_json_auth(
            base,
            &format!("/devices/{device_id}/sessions"),
            access_token,
            &serde_json::json!({}),
        )
    })
}

/// Every device enrolled under the signed-in account, newest first.
pub fn list_devices(base: &str) -> Result<Vec<DeviceDto>> {
    let mut devices: Vec<DeviceDto> = with_fresh_token(base, |access_token| {
        get_json_auth(base, "/devices", access_token)
    })?;
    devices.sort_by_key(|d| std::cmp::Reverse(d.enrolled_at));
    Ok(devices)
}

/// "Give remote access to someone else": creates a short code that delegates this
/// account's own access to `device_id` to whoever redeems it, without them needing a
/// grant or a team membership. Delegates at most what this account already has.
pub fn create_connect_code(base: &str, device_id: &uuid::Uuid) -> Result<ConnectCodeResponse> {
    with_fresh_token(base, |access_token| {
        post_json_auth(
            base,
            &format!("/devices/{device_id}/connect-codes"),
            access_token,
            &serde_json::json!({}),
        )
    })
}

/// Redeems a connect code someone else created, granting this account temporary
/// access to their device.
pub fn redeem_connect_code(base: &str, code: &str) -> Result<RedeemConnectCodeResponse> {
    with_fresh_token(base, |access_token| {
        post_json_auth(
            base,
            "/connect-codes/redeem",
            access_token,
            &RedeemConnectCodeRequest {
                code: code.to_string(),
            },
        )
    })
}
