-- History tables: the database, not the writer, decides when a row was recorded, and no
-- cascade may remove session history. Role privileges are applied by `harbor-control migrate`.

CREATE OR REPLACE FUNCTION stamp_event_time() RETURNS trigger AS $$
BEGIN NEW.at := now(); RETURN NEW; END $$ LANGUAGE plpgsql;

CREATE TRIGGER audit_log_server_time       BEFORE INSERT ON audit_log       FOR EACH ROW EXECUTE FUNCTION stamp_event_time();
CREATE TRIGGER security_events_server_time BEFORE INSERT ON security_events FOR EACH ROW EXECUTE FUNCTION stamp_event_time();
CREATE TRIGGER session_events_server_time  BEFORE INSERT ON session_events  FOR EACH ROW EXECUTE FUNCTION stamp_event_time();

ALTER TABLE session_events
  DROP CONSTRAINT session_events_session_id_fkey,
  ADD CONSTRAINT session_events_session_id_fkey FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE RESTRICT;
