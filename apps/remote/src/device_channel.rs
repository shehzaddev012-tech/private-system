//! Keeps this computer's enrolled device connected to the control plane's WebSocket
//! channel, so a signed-in account can ask to connect to it. The control plane pushes a
//! consent request here; accepting hands back this computer's current hub ID and
//! password, exactly as if someone had read them off the screen, and the viewer connects
//! through the existing hub flow unchanged.

use std::{
    net::TcpStream,
    ptr,
    sync::{Arc, Mutex},
    thread,
    time::{Duration, Instant},
};

use anyhow::{anyhow, ensure, Context, Result};
use harbor_proto::{
    ws::{device_challenge_message, DeviceClientMessage, DeviceServerMessage},
    ConcurrencyPolicy, ConsentPolicy, DevicePolicy,
};
use tungstenite::{HandshakeError, Message, WebSocket};
use uuid::Uuid;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowW, MessageBoxW, PostMessageW, IDNO, IDYES, MB_DEFBUTTON2, MB_ICONWARNING,
    MB_SETFOREGROUND, MB_TOPMOST, MB_YESNO, WM_COMMAND,
};

use crate::{state::Shared, store};

/// Title of the consent dialog, also used to find and auto-close it on a policy timeout.
const CONSENT_TITLE: &str = "Sky Bridge: remote access request";

/// Re-attempt a dropped or failed connection after this long.
const RECONNECT_DELAY: Duration = Duration::from_secs(5);
/// Read timeout on the socket; also the granularity at which heartbeats are checked.
const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// How long to wait for the initial challenge/auth-ok exchange before giving up.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

type WsSocket = WebSocket<tungstenite::stream::MaybeTlsStream<TcpStream>>;

/// The device policy from the last `auth_ok` or `policy_update`, applied by [`crate::host`]
/// to every session regardless of how it was reached. Defaults to
/// [`DevicePolicy::default`] (everything allowed) while not connected to an account, so
/// plain ID-and-password use is unaffected.
static CURRENT_POLICY: Mutex<Option<DevicePolicy>> = Mutex::new(None);

/// The device policy to enforce right now.
pub fn current_policy() -> DevicePolicy {
    CURRENT_POLICY.lock().unwrap().clone().unwrap_or_default()
}

fn set_current_policy(policy: DevicePolicy) {
    *CURRENT_POLICY.lock().unwrap() = Some(policy);
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

/// Starts the background thread. Does nothing until this computer is both signed in to
/// an account and enrolled as a device.
pub fn start(shared: Arc<Shared>) {
    thread::spawn(move || loop {
        if store::account_session().is_some() && store::device_enrollment().is_some() {
            let _ = connect_and_serve(&shared);
        }
        thread::sleep(RECONNECT_DELAY);
    });
}

fn device_ws_url() -> Result<String> {
    let base = store::control_url();
    ensure!(!base.trim().is_empty(), "no account server address set");
    let ws_base = base
        .replacen("https://", "wss://", 1)
        .replacen("http://", "ws://", 1);
    Ok(format!(
        "{}{}/ws/device",
        ws_base.trim_end_matches('/'),
        harbor_proto::API_PREFIX
    ))
}

/// `host:port` to open a TCP connection to, from a `ws://` or `wss://` URL.
fn authority(url: &str) -> Result<String> {
    let (rest, default_port) = if let Some(r) = url.strip_prefix("wss://") {
        (r, 443)
    } else if let Some(r) = url.strip_prefix("ws://") {
        (r, 80)
    } else {
        return Err(anyhow!("unsupported control-plane url: {url}"));
    };
    let authority = rest.split('/').next().unwrap_or(rest);
    Ok(if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:{default_port}")
    })
}

fn send(socket: &mut WsSocket, msg: &DeviceClientMessage) -> Result<()> {
    socket.send(Message::Text(serde_json::to_string(msg)?.into()))?;
    Ok(())
}

fn is_timeout(error: &tungstenite::Error) -> bool {
    matches!(
        error,
        tungstenite::Error::Io(e)
            if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut)
    )
}

/// Reads one `DeviceServerMessage`, retrying past read timeouts until `deadline`.
fn recv(socket: &mut WsSocket, deadline: Instant) -> Result<DeviceServerMessage> {
    loop {
        match socket.read() {
            Ok(Message::Text(t)) => return Ok(serde_json::from_str(&t)?),
            Ok(Message::Binary(b)) => return Ok(serde_json::from_slice(&b)?),
            Ok(Message::Close(_)) => {
                return Err(anyhow!("the control plane closed the connection"))
            }
            Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)) => continue,
            Err(ref e) if is_timeout(e) => {
                if Instant::now() >= deadline {
                    return Err(anyhow!("timed out waiting for the control plane"));
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn connect_and_serve(shared: &Arc<Shared>) -> Result<()> {
    let (device_id_text, _fingerprint) =
        store::device_enrollment().ok_or_else(|| anyhow!("this computer is not enrolled"))?;
    let device_id = Uuid::parse_str(&device_id_text).context("bad stored device id")?;
    let identity = store::identity()?;

    let url = device_ws_url()?;
    let tcp = TcpStream::connect(authority(&url)?).context("could not reach the account server")?;
    tcp.set_read_timeout(Some(READ_TIMEOUT)).ok();
    let _ = tcp.set_nodelay(true);
    let (mut socket, _) = tungstenite::client_tls(url.as_str(), tcp).map_err(|e| match e {
        HandshakeError::Failure(f) => anyhow!("websocket handshake failed: {f}"),
        HandshakeError::Interrupted(_) => anyhow!("websocket handshake did not complete"),
    })?;

    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let (nonce, server_name, timestamp) = match recv(&mut socket, deadline)? {
        DeviceServerMessage::Challenge {
            nonce,
            server_name,
            timestamp,
        } => (nonce, server_name, timestamp),
        DeviceServerMessage::Error { code, message } => return Err(anyhow!("{code}: {message}")),
        other => return Err(anyhow!("unexpected message before auth: {other:?}")),
    };
    let signature = identity
        .sign(&device_challenge_message(&nonce, &server_name, timestamp))
        .to_vec();
    send(
        &mut socket,
        &DeviceClientMessage::Auth {
            device_id,
            timestamp,
            signature,
        },
    )?;

    let (mut policy, heartbeat_interval) =
        match recv(&mut socket, Instant::now() + HANDSHAKE_TIMEOUT)? {
            DeviceServerMessage::AuthOk {
                policy,
                heartbeat_interval_s,
                ..
            } => (
                policy,
                Duration::from_secs(heartbeat_interval_s.max(5) as u64),
            ),
            DeviceServerMessage::Error { code, message } => {
                return Err(anyhow!("{code}: {message}"))
            }
            other => return Err(anyhow!("unexpected message after auth: {other:?}")),
        };
    set_current_policy(policy.clone());

    send(
        &mut socket,
        &DeviceClientMessage::Hello {
            agent_version: env!("CARGO_PKG_VERSION").to_string(),
            os_build: "Windows".to_string(),
            hw_info: serde_json::json!({}),
            capabilities: vec![],
            protocol_version: 1,
        },
    )?;
    send_heartbeat(&mut socket)?;
    let mut last_heartbeat = Instant::now();

    loop {
        match socket.read() {
            Ok(Message::Text(t)) => {
                handle(&mut socket, shared, &mut policy, serde_json::from_str(&t)?)?
            }
            Ok(Message::Binary(b)) => handle(
                &mut socket,
                shared,
                &mut policy,
                serde_json::from_slice(&b)?,
            )?,
            Ok(Message::Close(_)) => return Ok(()),
            Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)) => {}
            Err(ref e) if is_timeout(e) => {}
            Err(e) => return Err(e.into()),
        }
        if last_heartbeat.elapsed() >= heartbeat_interval {
            send_heartbeat(&mut socket)?;
            last_heartbeat = Instant::now();
        }
    }
}

fn send_heartbeat(socket: &mut WsSocket) -> Result<()> {
    send(
        socket,
        &DeviceClientMessage::Heartbeat {
            active_sessions: 0,
            stats: serde_json::json!({}),
        },
    )
}

fn handle(
    socket: &mut WsSocket,
    shared: &Arc<Shared>,
    policy: &mut DevicePolicy,
    msg: DeviceServerMessage,
) -> Result<()> {
    match msg {
        DeviceServerMessage::SessionRequest {
            session_id,
            requested_by,
        } => {
            let view = shared.snapshot();
            let exclusive_conflict =
                policy.concurrency == ConcurrencyPolicy::Exclusive && view.in_session;
            let accept = view.id.is_some()
                && !exclusive_conflict
                && ask_session_consent(&requested_by, policy);
            let (hub_id, hub_password) = if accept {
                (
                    view.id.map(|id| id.to_string()),
                    Some(view.password.clone()),
                )
            } else {
                (None, None)
            };
            send(
                socket,
                &DeviceClientMessage::SessionAnswer {
                    session_id,
                    accept,
                    hub_id,
                    hub_password,
                },
            )?;
        }
        DeviceServerMessage::PolicyUpdate { policy: new_policy } => {
            *policy = new_policy.clone();
            set_current_policy(new_policy);
        }
        DeviceServerMessage::Revoked { reason } => {
            let _ = store::forget_device_enrollment();
            return Err(anyhow!("this device was revoked: {reason}"));
        }
        DeviceServerMessage::Error { code, message } => return Err(anyhow!("{code}: {message}")),
        DeviceServerMessage::Challenge { .. } | DeviceServerMessage::AuthOk { .. } => {}
    }
    Ok(())
}

/// Shows the consent prompt, or decides without one, according to the device's policy.
fn ask_session_consent(requested_by: &str, policy: &DevicePolicy) -> bool {
    match policy.consent {
        ConsentPolicy::Unattended => true,
        ConsentPolicy::AskRequired => prompt_consent(requested_by),
        ConsentPolicy::AskAllowOnTimeout => {
            arm_consent_timeout(policy.consent_timeout_s, true);
            prompt_consent(requested_by)
        }
        ConsentPolicy::AskDenyOnTimeout => {
            arm_consent_timeout(policy.consent_timeout_s, false);
            prompt_consent(requested_by)
        }
    }
}

fn prompt_consent(requested_by: &str) -> bool {
    let text = wide(&format!(
        "{requested_by} wants to connect to this computer using your Sky Bridge account.\n\n\
         Only allow this if you are expecting it.\n\nAllow?"
    ));
    let title = wide(CONSENT_TITLE);
    // SAFETY: both strings are NUL-terminated and outlive the call.
    let answer = unsafe {
        MessageBoxW(
            ptr::null_mut(),
            text.as_ptr(),
            title.as_ptr(),
            MB_YESNO | MB_ICONWARNING | MB_DEFBUTTON2 | MB_TOPMOST | MB_SETFOREGROUND,
        )
    };
    answer == IDYES
}

/// After `timeout_s`, closes the still-open consent dialog with the policy's default
/// answer, so an unanswered prompt does not block forever.
fn arm_consent_timeout(timeout_s: u32, default_allow: bool) {
    thread::spawn(move || {
        thread::sleep(Duration::from_secs(timeout_s.into()));
        let title = wide(CONSENT_TITLE);
        // SAFETY: looking up the dialog by its exact title and posting the same
        // WM_COMMAND a click on Yes/No would send; a window that is not found or has
        // already closed is handled by the null check and by the dialog itself.
        unsafe {
            let hwnd = FindWindowW(ptr::null(), title.as_ptr());
            if !hwnd.is_null() {
                let answer = if default_allow { IDYES } else { IDNO };
                PostMessageW(hwnd, WM_COMMAND, answer as usize, 0);
            }
        }
    });
}
