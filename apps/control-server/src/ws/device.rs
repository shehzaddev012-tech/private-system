//! Device channel: hosts authenticate with a challenge–response signature,
//! then exchange heartbeats and receive policy updates and revocation.

use std::{collections::HashMap, sync::Mutex, time::Duration};

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    response::Response,
};
use futures::{SinkExt, StreamExt};
use harbor_crypto::random;
use harbor_proto::{
    api::{DeviceStatus, Severity},
    ws::{device_challenge_message, DeviceClientMessage, DeviceServerMessage},
    Key32, PROTOCOL_VERSION,
};
use time::OffsetDateTime;
use tokio::sync::{mpsc, oneshot};
use uuid::Uuid;

use crate::{
    audit::{self, Entry, SecurityEvent},
    auth::extract::ReqCtx,
    db,
    state::AppState,
    store::RateLimit,
};

/// Time a host has to answer the challenge.
const AUTH_TIMEOUT: Duration = Duration::from_secs(10);
/// Outbound queue depth per device.
const QUEUE: usize = 32;

struct Conn {
    conn_id: Uuid,
    tx: mpsc::Sender<DeviceServerMessage>,
}

/// Connected devices on this control node.
#[derive(Default)]
pub struct Registry {
    inner: Mutex<HashMap<Uuid, Conn>>,
}

impl Registry {
    /// Register a connection, returning its id and the sender of any connection it replaced.
    pub fn register(
        &self,
        device_id: Uuid,
        tx: mpsc::Sender<DeviceServerMessage>,
    ) -> (Uuid, Option<mpsc::Sender<DeviceServerMessage>>) {
        let conn_id = Uuid::now_v7();
        let old = self
            .inner
            .lock()
            .expect("registry lock")
            .insert(device_id, Conn { conn_id, tx });
        (conn_id, old.map(|c| c.tx))
    }

    /// Remove the connection if it is still the registered one.
    pub fn unregister(&self, device_id: Uuid, conn_id: Uuid) -> bool {
        let mut m = self.inner.lock().expect("registry lock");
        match m.get(&device_id) {
            Some(c) if c.conn_id == conn_id => {
                m.remove(&device_id);
                true
            }
            _ => false,
        }
    }

    /// Queue a message for a device. Returns `false` if it was not queued.
    ///
    /// A message that cannot be queued is never silently lost: the connection is dropped,
    /// which closes the channel. On reconnect the device receives the current policy, or is
    /// refused if it has been revoked.
    pub fn send(&self, device_id: Uuid, msg: DeviceServerMessage) -> bool {
        let mut m = self.inner.lock().expect("registry lock");
        let Some(conn) = m.get(&device_id) else {
            return false;
        };
        if conn.tx.try_send(msg).is_ok() {
            return true;
        }
        m.remove(&device_id);
        tracing::warn!(device = %device_id, "outbound queue full; disconnecting device");
        false
    }

    /// Whether the device has a live connection on this node.
    pub fn is_connected(&self, device_id: Uuid) -> bool {
        self.inner
            .lock()
            .expect("registry lock")
            .contains_key(&device_id)
    }

    /// Connected device ids.
    pub fn connected(&self) -> Vec<Uuid> {
        self.inner
            .lock()
            .expect("registry lock")
            .keys()
            .copied()
            .collect()
    }
}

/// The host's answer to a pushed `SessionRequest`.
#[derive(Clone, Debug)]
pub struct SessionOutcome {
    pub accept: bool,
    pub hub_id: Option<String>,
    pub hub_password: Option<String>,
}

/// Callers waiting for a host to answer a session request, keyed by session id.
#[derive(Default)]
pub struct PendingSessions {
    inner: Mutex<HashMap<Uuid, oneshot::Sender<SessionOutcome>>>,
}

impl PendingSessions {
    /// Start waiting for the answer to `session_id`.
    pub fn wait_for(&self, session_id: Uuid) -> oneshot::Receiver<SessionOutcome> {
        let (tx, rx) = oneshot::channel();
        self.inner
            .lock()
            .expect("pending sessions lock")
            .insert(session_id, tx);
        rx
    }

    /// Deliver the host's answer, if anyone is still waiting for it. Returns `false` if
    /// nobody was (the request already timed out, or this is a stray duplicate).
    pub fn complete(&self, session_id: Uuid, outcome: SessionOutcome) -> bool {
        match self
            .inner
            .lock()
            .expect("pending sessions lock")
            .remove(&session_id)
        {
            Some(tx) => tx.send(outcome).is_ok(),
            None => false,
        }
    }

    /// Stop waiting (after a timeout), so a late answer has nothing to deliver to.
    pub fn cancel(&self, session_id: Uuid) {
        self.inner
            .lock()
            .expect("pending sessions lock")
            .remove(&session_id);
    }
}

fn presence_key(device_id: Uuid) -> String {
    format!("presence:device:{device_id}")
}

/// Whether the device has heartbeated recently.
pub async fn is_online(state: &AppState, device_id: Uuid) -> bool {
    state.store.get(&presence_key(device_id)).await.is_some()
}

/// Upgrade handler for `GET /v1/ws/device`.
pub async fn device_ws(
    ws: WebSocketUpgrade,
    State(state): State<AppState>,
    ctx: ReqCtx,
) -> Response {
    ws.max_message_size(64 * 1024)
        .on_upgrade(move |socket| async move {
            if let Err(e) = handle(socket, state, ctx).await {
                tracing::debug!(error = %e, "device channel closed with error");
            }
        })
}

async fn send(
    sink: &mut futures::stream::SplitSink<WebSocket, Message>,
    msg: &DeviceServerMessage,
) -> anyhow::Result<()> {
    let text = serde_json::to_string(msg)?;
    sink.send(Message::Text(text.into())).await?;
    Ok(())
}

async fn recv(
    stream: &mut futures::stream::SplitStream<WebSocket>,
) -> anyhow::Result<Option<DeviceClientMessage>> {
    loop {
        match stream.next().await {
            None => return Ok(None),
            Some(Err(e)) => return Err(e.into()),
            Some(Ok(Message::Text(t))) => return Ok(Some(serde_json::from_str(t.as_str())?)),
            Some(Ok(Message::Binary(b))) => return Ok(Some(serde_json::from_slice(&b)?)),
            Some(Ok(Message::Close(_))) => return Ok(None),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
        }
    }
}

async fn handle(socket: WebSocket, state: AppState, ctx: ReqCtx) -> anyhow::Result<()> {
    let (mut sink, mut stream) = socket.split();
    let rl = RateLimit::new(state.store.as_ref());
    let ip = ctx
        .ip
        .map(|i| i.to_string())
        .unwrap_or_else(|| "unknown".into());
    if !rl
        .allow("device_ws_ip", &ip, 30, Duration::from_secs(60))
        .await
    {
        send(
            &mut sink,
            &DeviceServerMessage::Error {
                code: "rate_limited".into(),
                message: "too many connection attempts".into(),
            },
        )
        .await?;
        return Ok(());
    }

    // 1. Challenge.
    let nonce = Key32(random::bytes::<32>());
    let server_name = state.config.server_name().to_owned();
    send(
        &mut sink,
        &DeviceServerMessage::Challenge {
            nonce,
            server_name: server_name.clone(),
            timestamp: OffsetDateTime::now_utc().unix_timestamp(),
        },
    )
    .await?;

    // 2. Auth.
    let auth = tokio::time::timeout(AUTH_TIMEOUT, recv(&mut stream)).await;
    let (device_id, timestamp, signature) = match auth {
        Ok(Ok(Some(DeviceClientMessage::Auth {
            device_id,
            timestamp,
            signature,
        }))) => (device_id, timestamp, signature),
        Ok(Ok(Some(_))) => {
            send(
                &mut sink,
                &DeviceServerMessage::Error {
                    code: "auth_required".into(),
                    message: "first message must be auth".into(),
                },
            )
            .await?;
            return Ok(());
        }
        Ok(Ok(None)) | Ok(Err(_)) => return Ok(()),
        Err(_) => {
            send(
                &mut sink,
                &DeviceServerMessage::Error {
                    code: "auth_timeout".into(),
                    message: "no auth within 10 s".into(),
                },
            )
            .await?;
            return Ok(());
        }
    };
    let device = db::devices::find(&state.db, device_id).await?;
    let skew = state.config.max_clock_skew.as_secs() as i64;
    let verified = match &device {
        Some(d)
            if d.status() == DeviceStatus::Enrolled
                && (OffsetDateTime::now_utc().unix_timestamp() - timestamp).abs() <= skew =>
        {
            let msg = device_challenge_message(&nonce, &server_name, timestamp);
            harbor_crypto::identity::verify(&d.keys().signing, &msg, &signature).is_ok()
        }
        _ => false,
    };
    let known_device = device.is_some();
    let Some(device) = device.filter(|_| verified) else {
        audit::security(
            &state.db,
            SecurityEvent::new(Severity::Warning, "device.auth_failed").device(known_device.then_some(device_id)).ip(ctx.ip)
                .data(serde_json::json!({ "known_device": known_device, "claimed_device_id": device_id })),
        )
        .await?;
        send(
            &mut sink,
            &DeviceServerMessage::Error {
                code: "auth_failed".into(),
                message: "device authentication failed".into(),
            },
        )
        .await?;
        return Ok(());
    };

    // 3. Register, replacing any previous connection for this device.
    let (tx, mut rx) = mpsc::channel(QUEUE);
    let (conn_id, old) = state.devices.register(device.id, tx);
    if let Some(old) = old {
        let _ = old.try_send(DeviceServerMessage::Error {
            code: "superseded".into(),
            message: "a newer connection for this device replaced this one".into(),
        });
    }
    let ttl = state.config.heartbeat_ttl;
    state
        .store
        .set(&presence_key(device.id), Vec::new(), ttl)
        .await;
    db::devices::touch(&state.db, device.id, None, None).await?;
    audit::record(
        &state.db,
        Entry::device(device.id, "device.connected")
            .target("device", device.id)
            .ip(ctx.ip),
    )
    .await?;
    send(
        &mut sink,
        &DeviceServerMessage::AuthOk {
            device_id: device.id,
            policy: device.policy(),
            server_time: OffsetDateTime::now_utc().unix_timestamp(),
            heartbeat_interval_s: state.config.heartbeat_interval.as_secs() as u32,
        },
    )
    .await?;
    tracing::info!(device = %device.id, "device connected");

    // 4. Session loop.
    let mut end_reason = "closed";
    loop {
        tokio::select! {
            inbound = recv(&mut stream) => match inbound {
                Ok(Some(DeviceClientMessage::Hello { agent_version, os_build, hw_info, capabilities, protocol_version })) => {
                    if protocol_version != PROTOCOL_VERSION {
                        tracing::warn!(device = %device.id, protocol_version, "agent speaks a different protocol version");
                    }
                    let mut info = hw_info;
                    if let Some(obj) = info.as_object_mut() {
                        obj.insert("os_build".into(), serde_json::Value::String(os_build));
                        obj.insert("capabilities".into(), serde_json::json!(capabilities));
                    }
                    db::devices::touch(&state.db, device.id, Some(&info), Some(&agent_version)).await?;
                }
                Ok(Some(DeviceClientMessage::Heartbeat { .. })) => {
                    state.store.set(&presence_key(device.id), Vec::new(), ttl).await;
                    db::devices::touch(&state.db, device.id, None, None).await?;
                }
                Ok(Some(DeviceClientMessage::SessionAnswer { session_id, accept, hub_id, hub_password })) => {
                    state.pending_sessions.complete(session_id, SessionOutcome { accept, hub_id, hub_password });
                }
                Ok(Some(DeviceClientMessage::Auth { .. })) => {
                    send(&mut sink, &DeviceServerMessage::Error { code: "already_authenticated".into(), message: "auth sent twice".into() }).await?;
                    end_reason = "protocol_error";
                    break;
                }
                Ok(None) => break,
                Err(e) => { tracing::debug!(error = %e, "device message error"); end_reason = "protocol_error"; break; }
            },
            outbound = rx.recv() => match outbound {
                Some(msg) => {
                    let terminal = matches!(msg, DeviceServerMessage::Revoked { .. } | DeviceServerMessage::Error { .. });
                    match tokio::time::timeout(ttl, send(&mut sink, &msg)).await {
                        Ok(sent) => sent?,
                        Err(_) => { end_reason = "send_timeout"; break; }
                    }
                    if terminal {
                        end_reason = match msg { DeviceServerMessage::Revoked { .. } => "revoked", _ => "superseded" };
                        break;
                    }
                }
                None => break,
            },
            _ = tokio::time::sleep(ttl) => { end_reason = "heartbeat_timeout"; break; }
        }
    }

    // 5. Teardown.
    if state.devices.unregister(device.id, conn_id) || !state.devices.is_connected(device.id) {
        state.store.delete(&presence_key(device.id)).await;
    }
    let _ = tokio::time::timeout(ttl, sink.close()).await;
    audit::record(
        &state.db,
        Entry::device(device.id, "device.disconnected")
            .target("device", device.id)
            .ip(ctx.ip)
            .data(serde_json::json!({ "reason": end_reason })),
    )
    .await?;
    tracing::info!(device = %device.id, reason = end_reason, "device disconnected");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message() -> DeviceServerMessage {
        DeviceServerMessage::Error {
            code: "test".into(),
            message: String::new(),
        }
    }

    /// Regression: a full queue used to discard the message (including revocation)
    /// and leave the device connected.
    #[tokio::test]
    async fn a_message_that_cannot_be_queued_closes_the_connection() {
        let registry = Registry::default();
        let device = Uuid::now_v7();
        let (tx, mut rx) = mpsc::channel(1);
        registry.register(device, tx);

        assert!(registry.send(device, message()));
        assert!(!registry.send(device, message()));
        assert!(!registry.is_connected(device));
        // The session loop drains what was queued, then sees the channel closed.
        assert!(rx.recv().await.is_some());
        assert!(rx.recv().await.is_none());
    }
}
