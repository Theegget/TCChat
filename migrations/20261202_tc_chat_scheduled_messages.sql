CREATE TABLE IF NOT EXISTS tc_chat_scheduled_messages (
  id TEXT PRIMARY KEY NOT NULL,
  request_id TEXT NOT NULL,
  conversation_id TEXT NOT NULL REFERENCES tc_chat_conversations(id) ON DELETE CASCADE,
  sender_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  scheduled_at TEXT NOT NULL,
  encrypted_payload TEXT,
  participant_keys TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'sent', 'canceled', 'failed')),
  finished_at TEXT,
  UNIQUE (sender_id, conversation_id, request_id),
  CHECK ((status = 'pending' AND encrypted_payload IS NOT NULL AND participant_keys IS NOT NULL AND finished_at IS NULL)
      OR (status <> 'pending' AND encrypted_payload IS NULL AND participant_keys IS NULL AND finished_at IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS tc_chat_scheduled_due
  ON tc_chat_scheduled_messages(scheduled_at, id) WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS tc_chat_scheduled_sender
  ON tc_chat_scheduled_messages(sender_id, status, conversation_id, scheduled_at);

CREATE INDEX IF NOT EXISTS tc_chat_scheduled_finished
  ON tc_chat_scheduled_messages(finished_at) WHERE finished_at IS NOT NULL;
