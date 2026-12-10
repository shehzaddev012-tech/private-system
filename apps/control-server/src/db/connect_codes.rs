//! Short-lived codes that delegate the creator's own access to a device to
//! whoever redeems them: "give remote access to someone else", Jump-Desktop-style,
//! without the other person needing a prior grant or even an account on this device.

use harbor_crypto::random;
use harbor_proto::Features;
use sqlx::{FromRow, PgExecutor};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

/// Excludes visually ambiguous characters (0/O, 1/I/L), like the hub's own passwords.
const ALPHABET: &[u8; 32] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const LENGTH: usize = 8;

#[derive(Clone, Debug, FromRow)]
pub struct ConnectCodeRow {
    pub id: Uuid,
    pub device_id: Uuid,
    pub features: i32,
    pub may_control: bool,
    pub created_by: Uuid,
}

impl ConnectCodeRow {
    pub fn features(&self) -> Features {
        Features::from_db(self.features)
    }
}

fn generate() -> String {
    random::bytes::<LENGTH>()
        .iter()
        .map(|b| char::from(ALPHABET[usize::from(*b) & 31]))
        .collect()
}

fn hash(code: &str) -> Vec<u8> {
    random::sha256(code.trim().to_ascii_uppercase().as_bytes()).to_vec()
}

/// Create a code delegating `features`/`may_control` on `device_id`. Returns the
/// plaintext code and its expiry; the plaintext is shown once and never stored.
pub async fn create<'e>(
    exec: impl PgExecutor<'e>,
    device_id: Uuid,
    features: Features,
    may_control: bool,
    created_by: Uuid,
    ttl: Duration,
) -> sqlx::Result<(String, OffsetDateTime)> {
    let code = generate();
    let expires = OffsetDateTime::now_utc() + ttl;
    sqlx::query(
        "INSERT INTO connect_codes (id, code_hash, device_id, features, may_control, created_by, expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(Uuid::now_v7())
    .bind(hash(&code))
    .bind(device_id)
    .bind(features.to_db())
    .bind(may_control)
    .bind(created_by)
    .bind(expires)
    .execute(exec)
    .await?;
    Ok((code, expires))
}

/// Atomically consume an unused, unexpired code.
pub async fn redeem<'e>(
    exec: impl PgExecutor<'e>,
    code: &str,
    used_by: Uuid,
) -> sqlx::Result<Option<ConnectCodeRow>> {
    sqlx::query_as(
        "UPDATE connect_codes SET used_at = now(), used_by = $2
         WHERE code_hash = $1 AND used_at IS NULL AND expires_at > now()
         RETURNING id, device_id, features, may_control, created_by",
    )
    .bind(hash(code))
    .bind(used_by)
    .fetch_optional(exec)
    .await
}
