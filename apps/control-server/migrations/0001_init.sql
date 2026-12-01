-- Harbor control plane: initial schema. See docs/03-database.md and docs/schema.sql.
CREATE EXTENSION IF NOT EXISTS citext;

-- ───────────────────────────── identity ─────────────────────────────
CREATE TYPE user_role   AS ENUM ('admin', 'developer', 'auditor');
CREATE TYPE user_status AS ENUM ('active', 'disabled', 'pending_invite');

CREATE TABLE users (
  id             uuid PRIMARY KEY,
  email          citext UNIQUE NOT NULL,
  display_name   text NOT NULL,
  role           user_role NOT NULL DEFAULT 'developer',
  status         user_status NOT NULL DEFAULT 'pending_invite',
  created_at     timestamptz NOT NULL DEFAULT now(),
  updated_at     timestamptz NOT NULL DEFAULT now(),
  last_login_at  timestamptz,
  disabled_at    timestamptz,
  disabled_by    uuid REFERENCES users(id)
);

CREATE TABLE user_credentials (
  user_id            uuid PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  password_hash      text NOT NULL,                 -- argon2id PHC string
  password_changed   timestamptz NOT NULL DEFAULT now(),
  totp_secret_enc    bytea,                         -- XChaCha20-Poly1305 sealed with the server data key
  totp_enabled_at    timestamptz,
  failed_attempts    int NOT NULL DEFAULT 0,
  locked_until       timestamptz
);

CREATE TABLE user_invites (
  id          uuid PRIMARY KEY,
  user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  token_hash  bytea UNIQUE NOT NULL,                -- sha256 of the one-time secret
  created_by  uuid NOT NULL REFERENCES users(id),
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  used_at     timestamptz
);
CREATE INDEX user_invites_user_idx ON user_invites (user_id);

CREATE TYPE client_device_status AS ENUM ('active', 'revoked');

CREATE TABLE client_devices (
  id               uuid PRIMARY KEY,
  user_id          uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name             text NOT NULL,
  signing_pubkey   bytea UNIQUE NOT NULL,           -- 32-byte Ed25519
  agreement_pubkey bytea NOT NULL,                  -- 32-byte X25519
  os_info          jsonb NOT NULL DEFAULT '{}',
  status           client_device_status NOT NULL DEFAULT 'active',
  created_at       timestamptz NOT NULL DEFAULT now(),
  last_seen_at     timestamptz,
  revoked_at       timestamptz,
  revoked_by       uuid REFERENCES users(id)
);
CREATE INDEX client_devices_user_idx ON client_devices (user_id);

CREATE TABLE refresh_tokens (
  id               uuid PRIMARY KEY,
  family_id        uuid NOT NULL,
  user_id          uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  client_device_id uuid NOT NULL REFERENCES client_devices(id) ON DELETE CASCADE,
  token_hash       bytea UNIQUE NOT NULL,           -- sha256
  issued_at        timestamptz NOT NULL DEFAULT now(),
  expires_at       timestamptz NOT NULL,
  rotated_at       timestamptz,
  revoked_at       timestamptz,
  ip               inet,
  user_agent       text
);
CREATE INDEX refresh_tokens_family_idx ON refresh_tokens (user_id, family_id);

-- ───────────────────────────── devices (hosts) ─────────────────────────────
CREATE TABLE device_groups (
  id          uuid PRIMARY KEY,
  name        citext UNIQUE NOT NULL,
  description text NOT NULL DEFAULT '',
  created_at  timestamptz NOT NULL DEFAULT now()
);

CREATE TYPE device_status      AS ENUM ('enrolled', 'revoked');
CREATE TYPE consent_policy     AS ENUM ('unattended', 'ask_allow_on_timeout', 'ask_deny_on_timeout', 'ask_required');
CREATE TYPE concurrency_policy AS ENUM ('exclusive', 'single_controller', 'shared_control');

CREATE TABLE devices (
  id                uuid PRIMARY KEY,
  name              text NOT NULL,
  group_id          uuid REFERENCES device_groups(id) ON DELETE SET NULL,
  signing_pubkey    bytea UNIQUE NOT NULL,
  agreement_pubkey  bytea NOT NULL,
  fingerprint       text UNIQUE NOT NULL,
  status            device_status NOT NULL DEFAULT 'enrolled',
  hw_info           jsonb NOT NULL DEFAULT '{}',
  agent_version     text,
  consent           consent_policy NOT NULL DEFAULT 'ask_allow_on_timeout',
  consent_timeout_s int NOT NULL DEFAULT 30,
  concurrency       concurrency_policy NOT NULL DEFAULT 'single_controller',
  input_lease_ms    int NOT NULL DEFAULT 750,
  local_priority    boolean NOT NULL DEFAULT true,
  features_allowed  int NOT NULL DEFAULT 63,
  max_file_mb       int NOT NULL DEFAULT 2048,
  session_ttl_s     int NOT NULL DEFAULT 28800,
  enrolled_at       timestamptz NOT NULL DEFAULT now(),
  enrolled_by       uuid REFERENCES users(id),
  last_seen_at      timestamptz,
  revoked_at        timestamptz,
  revoked_by        uuid REFERENCES users(id),
  updated_at        timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX devices_group_idx ON devices (group_id);
CREATE INDEX devices_status_idx ON devices (status, last_seen_at);

CREATE TABLE enrollment_tokens (
  id             uuid PRIMARY KEY,
  token_hash     bytea UNIQUE NOT NULL,
  name_hint      text,
  group_id       uuid REFERENCES device_groups(id) ON DELETE SET NULL,
  created_by     uuid NOT NULL REFERENCES users(id),
  created_at     timestamptz NOT NULL DEFAULT now(),
  expires_at     timestamptz NOT NULL,
  used_at        timestamptz,
  used_by_device uuid REFERENCES devices(id)
);

-- ───────────────────────────── authorisation ─────────────────────────────
CREATE TABLE grants (
  id           uuid PRIMARY KEY,
  user_id      uuid REFERENCES users(id) ON DELETE CASCADE,
  role         user_role,
  device_id    uuid REFERENCES devices(id) ON DELETE CASCADE,
  group_id     uuid REFERENCES device_groups(id) ON DELETE CASCADE,
  features     int NOT NULL,
  may_control  boolean NOT NULL DEFAULT true,
  expires_at   timestamptz,
  granted_by   uuid NOT NULL REFERENCES users(id),
  granted_at   timestamptz NOT NULL DEFAULT now(),
  revoked_at   timestamptz,
  revoked_by   uuid REFERENCES users(id),
  note         text NOT NULL DEFAULT '',
  CHECK ((user_id IS NULL) <> (role IS NULL)),
  CHECK ((device_id IS NULL) <> (group_id IS NULL))
);
CREATE INDEX grants_user_idx   ON grants (user_id)  WHERE revoked_at IS NULL;
CREATE INDEX grants_device_idx ON grants (device_id) WHERE revoked_at IS NULL;
CREATE INDEX grants_group_idx  ON grants (group_id)  WHERE revoked_at IS NULL;

-- ───────────────────────────── sessions (populated from Phase 2) ─────────────────────────────
CREATE TYPE session_state  AS ENUM ('requested', 'awaiting_consent', 'accepted', 'connecting', 'active', 'reconnecting', 'ended');
CREATE TYPE transport_path AS ENUM ('direct', 'relay_udp', 'relay_tcp');

CREATE TABLE sessions (
  id              uuid PRIMARY KEY,
  device_id       uuid NOT NULL REFERENCES devices(id),
  state           session_state NOT NULL DEFAULT 'requested',
  created_by      uuid NOT NULL REFERENCES users(id),
  created_at      timestamptz NOT NULL DEFAULT now(),
  started_at      timestamptz,
  ended_at        timestamptz,
  end_reason      text,
  ended_by        uuid REFERENCES users(id),
  path            transport_path,
  relay_id        uuid,
  consent_outcome text,
  stats           jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX sessions_device_idx ON sessions (device_id, created_at DESC);
CREATE INDEX sessions_live_idx   ON sessions (state) WHERE state <> 'ended';

CREATE TYPE participant_role AS ENUM ('controller', 'viewer');

CREATE TABLE session_participants (
  id               uuid PRIMARY KEY,
  session_id       uuid NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  user_id          uuid NOT NULL REFERENCES users(id),
  client_device_id uuid NOT NULL REFERENCES client_devices(id),
  role             participant_role NOT NULL,
  features         int NOT NULL,
  joined_at        timestamptz NOT NULL DEFAULT now(),
  left_at          timestamptz,
  leave_reason     text,
  ip               inet,
  path             transport_path
);
CREATE INDEX session_participants_session_idx ON session_participants (session_id);
CREATE INDEX session_participants_user_idx    ON session_participants (user_id, joined_at DESC);

CREATE TABLE session_events (
  id             uuid PRIMARY KEY,
  session_id     uuid NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  participant_id uuid REFERENCES session_participants(id),
  at             timestamptz NOT NULL DEFAULT now(),
  kind           text NOT NULL,
  data           jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX session_events_session_idx ON session_events (session_id, at);

-- ───────────────────────────── audit & security ─────────────────────────────
CREATE TABLE audit_log (
  id           uuid PRIMARY KEY,
  at           timestamptz NOT NULL DEFAULT now(),
  actor_user   uuid REFERENCES users(id),
  actor_device uuid REFERENCES devices(id),
  actor_ip     inet,
  action       text NOT NULL,
  target_type  text,
  target_id    uuid,
  data         jsonb NOT NULL DEFAULT '{}',
  request_id   uuid
);
CREATE INDEX audit_log_at_idx     ON audit_log (at DESC);
CREATE INDEX audit_log_actor_idx  ON audit_log (actor_user, at DESC);
CREATE INDEX audit_log_target_idx ON audit_log (target_type, target_id, at DESC);

CREATE TYPE security_severity AS ENUM ('info', 'warning', 'critical');

CREATE TABLE security_events (
  id          uuid PRIMARY KEY,
  at          timestamptz NOT NULL DEFAULT now(),
  severity    security_severity NOT NULL,
  kind        text NOT NULL,
  user_id     uuid REFERENCES users(id),
  device_id   uuid REFERENCES devices(id),
  ip          inet,
  data        jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX security_events_at_idx       ON security_events (at DESC);
CREATE INDEX security_events_severity_idx ON security_events (severity, at DESC);

-- ───────────────────────────── infrastructure ─────────────────────────────
CREATE TABLE relays (
  id               uuid PRIMARY KEY,
  name             text UNIQUE NOT NULL,
  region           text NOT NULL,
  public_host      text NOT NULL,
  quic_port        int NOT NULL DEFAULT 443,
  stun_port        int NOT NULL DEFAULT 3478,
  ws_url           text,
  cert_fingerprint text NOT NULL,
  enabled          boolean NOT NULL DEFAULT true,
  last_health      timestamptz,
  load             jsonb NOT NULL DEFAULT '{}'
);

CREATE TABLE signing_keys (
  kid         text PRIMARY KEY,
  purpose     text NOT NULL,
  public_key  bytea NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  retired_at  timestamptz
);

-- ───────────────────────────── append-only guard ─────────────────────────────
CREATE OR REPLACE FUNCTION reject_modification() RETURNS trigger AS $$
BEGIN RAISE EXCEPTION 'table % is append-only', TG_TABLE_NAME; END $$ LANGUAGE plpgsql;

CREATE TRIGGER audit_log_append_only       BEFORE UPDATE OR DELETE ON audit_log       FOR EACH ROW EXECUTE FUNCTION reject_modification();
CREATE TRIGGER security_events_append_only BEFORE UPDATE OR DELETE ON security_events FOR EACH ROW EXECUTE FUNCTION reject_modification();
CREATE TRIGGER session_events_append_only  BEFORE UPDATE OR DELETE ON session_events  FOR EACH ROW EXECUTE FUNCTION reject_modification();
CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit_log FOR EACH STATEMENT EXECUTE FUNCTION reject_modification();
CREATE TRIGGER security_events_no_truncate BEFORE TRUNCATE ON security_events FOR EACH STATEMENT EXECUTE FUNCTION reject_modification();
CREATE TRIGGER session_events_no_truncate BEFORE TRUNCATE ON session_events FOR EACH STATEMENT EXECUTE FUNCTION reject_modification();
