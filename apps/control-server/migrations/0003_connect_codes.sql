-- Short-lived, human-typeable codes that delegate the creator's own access to a
-- device to whoever redeems them: "give remote access to someone else" without
-- them needing a grant, a team membership, or even an account on this device yet.
CREATE TABLE connect_codes (
  id           uuid PRIMARY KEY,
  code_hash    bytea UNIQUE NOT NULL,
  device_id    uuid NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  features     int NOT NULL,
  may_control  boolean NOT NULL,
  created_by   uuid NOT NULL REFERENCES users(id),
  created_at   timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  used_at      timestamptz,
  used_by      uuid REFERENCES users(id)
);
CREATE INDEX connect_codes_device_idx ON connect_codes (device_id);
