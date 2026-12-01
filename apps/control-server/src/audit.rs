//! Append-only audit log and security events. Every state mutation records an
//! [`Entry`] in the same transaction as the change.

use std::net::IpAddr;

use harbor_proto::api::Severity;
use ipnetwork::IpNetwork;
use serde_json::Value;
use sqlx::PgExecutor;
use uuid::Uuid;

/// Who performed an action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Actor {
    /// The control plane itself (CLI, scheduled jobs).
    System,
    /// A logged-in account.
    User(Uuid),
    /// An authenticated host device.
    Device(Uuid),
}

/// One audit row.
#[derive(Clone, Debug)]
pub struct Entry {
    actor: Actor,
    ip: Option<IpAddr>,
    action: String,
    target: Option<(String, Uuid)>,
    data: Value,
    request_id: Option<Uuid>,
}

impl Entry {
    fn new(actor: Actor, action: &str) -> Self {
        Self {
            actor,
            ip: None,
            action: action.to_owned(),
            target: None,
            data: Value::Object(Default::default()),
            request_id: None,
        }
    }
    /// Action by the system.
    pub fn system(action: &str) -> Self {
        Self::new(Actor::System, action)
    }
    /// Action by a user.
    pub fn user(user_id: Uuid, action: &str) -> Self {
        Self::new(Actor::User(user_id), action)
    }
    /// Action by a device.
    pub fn device(device_id: Uuid, action: &str) -> Self {
        Self::new(Actor::Device(device_id), action)
    }
    /// Source address.
    pub fn ip(mut self, ip: Option<IpAddr>) -> Self {
        self.ip = ip;
        self
    }
    /// What was acted on.
    pub fn target(mut self, kind: &str, id: Uuid) -> Self {
        self.target = Some((kind.to_owned(), id));
        self
    }
    /// Details. Must never contain secrets.
    pub fn data(mut self, data: Value) -> Self {
        self.data = data;
        self
    }
    /// Correlation id.
    pub fn request_id(mut self, id: Option<Uuid>) -> Self {
        self.request_id = id;
        self
    }
}

/// Write an audit row.
pub async fn record<'e>(exec: impl PgExecutor<'e>, e: Entry) -> sqlx::Result<()> {
    let (actor_user, actor_device) = match e.actor {
        Actor::System => (None, None),
        Actor::User(u) => (Some(u), None),
        Actor::Device(d) => (None, Some(d)),
    };
    let (target_type, target_id) = match e.target {
        Some((t, id)) => (Some(t), Some(id)),
        None => (None, None),
    };
    sqlx::query(
        "INSERT INTO audit_log (id, actor_user, actor_device, actor_ip, action, target_type, target_id, data, request_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
    )
    .bind(Uuid::now_v7())
    .bind(actor_user)
    .bind(actor_device)
    .bind(e.ip.map(IpNetwork::from))
    .bind(&e.action)
    .bind(target_type)
    .bind(target_id)
    .bind(&e.data)
    .bind(e.request_id)
    .execute(exec)
    .await?;
    Ok(())
}

/// Something a security reviewer should see.
#[derive(Clone, Debug)]
pub struct SecurityEvent {
    /// Severity.
    pub severity: Severity,
    /// Kind, e.g. `login.failed`.
    pub kind: String,
    /// User involved.
    pub user_id: Option<Uuid>,
    /// Device involved.
    pub device_id: Option<Uuid>,
    /// Source address.
    pub ip: Option<IpAddr>,
    /// Details. Must never contain secrets.
    pub data: Value,
}

impl SecurityEvent {
    /// Build an event.
    pub fn new(severity: Severity, kind: &str) -> Self {
        Self {
            severity,
            kind: kind.to_owned(),
            user_id: None,
            device_id: None,
            ip: None,
            data: Value::Object(Default::default()),
        }
    }
    /// User involved.
    pub fn user(mut self, id: Option<Uuid>) -> Self {
        self.user_id = id;
        self
    }
    /// Device involved.
    pub fn device(mut self, id: Option<Uuid>) -> Self {
        self.device_id = id;
        self
    }
    /// Source address.
    pub fn ip(mut self, ip: Option<IpAddr>) -> Self {
        self.ip = ip;
        self
    }
    /// Details.
    pub fn data(mut self, data: Value) -> Self {
        self.data = data;
        self
    }
}

/// Write a security event.
pub async fn security<'e>(exec: impl PgExecutor<'e>, ev: SecurityEvent) -> sqlx::Result<()> {
    sqlx::query(
        "INSERT INTO security_events (id, severity, kind, user_id, device_id, ip, data)
         VALUES ($1, $2::security_severity, $3, $4, $5, $6, $7)",
    )
    .bind(Uuid::now_v7())
    .bind(ev.severity.as_str())
    .bind(&ev.kind)
    .bind(ev.user_id)
    .bind(ev.device_id)
    .bind(ev.ip.map(IpNetwork::from))
    .bind(&ev.data)
    .execute(exec)
    .await?;
    Ok(())
}
