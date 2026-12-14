-- +goose Up
CREATE TABLE email_outbox (
 id uuid PRIMARY KEY,
 notification_id uuid NOT NULL UNIQUE REFERENCES notifications(id) ON DELETE CASCADE,
 user_id uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
 recipient text NOT NULL,
 event_type text NOT NULL,
 payload jsonb NOT NULL DEFAULT '{}'::jsonb,
 status text NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','processing','sent')),
 attempts integer NOT NULL DEFAULT 0,
 last_error text,
 created_at timestamptz NOT NULL DEFAULT now(),
 updated_at timestamptz NOT NULL DEFAULT now(),
 sent_at timestamptz
);
CREATE INDEX email_outbox_status_idx ON email_outbox(status,created_at);

-- +goose StatementBegin
CREATE FUNCTION enqueue_notification_email() RETURNS trigger AS $$
BEGIN
 INSERT INTO email_outbox(id,notification_id,user_id,recipient,event_type,payload)
 SELECT gen_random_uuid(),NEW.id,NEW.user_id,u.email,NEW.type,NEW.payload
 FROM users u WHERE u.id=NEW.user_id
 ON CONFLICT(notification_id) DO NOTHING;
 RETURN NEW;
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

CREATE TRIGGER notifications_email_outbox
 AFTER INSERT ON notifications
 FOR EACH ROW EXECUTE FUNCTION enqueue_notification_email();

-- +goose Down
DROP TRIGGER IF EXISTS notifications_email_outbox ON notifications;
DROP FUNCTION IF EXISTS enqueue_notification_email();
DROP TABLE IF EXISTS email_outbox;
