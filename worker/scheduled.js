const MINUTE = 60_000;
const MAX_DELAY = 30 * 24 * 60 * MINUTE;
const ENVELOPE_ALGORITHM = "RSA-OAEP-256+A256GCM";

function base64Length(value) {
  if (typeof value !== "string" || !/^[A-Za-z0-9+/]+={0,2}$/.test(value)) return 0;
  try {
    return atob(value).length;
  } catch {
    return 0;
  }
}

function readEnvelope(payload) {
  if (typeof payload !== "string" || payload.length > 30_000) return null;
  let envelope;
  try {
    envelope = JSON.parse(payload);
  } catch {
    return null;
  }
  if (envelope?.version !== 1 || envelope.algorithm !== ENVELOPE_ALGORITHM ||
      base64Length(envelope.iv) !== 12 || base64Length(envelope.ciphertext) <= 16 ||
      !envelope.wrapped_keys || typeof envelope.wrapped_keys !== "object" || Array.isArray(envelope.wrapped_keys)) return null;
  if (Object.values(envelope.wrapped_keys).some(key => base64Length(key) !== 384)) return null;
  return {
    version: 1,
    algorithm: ENVELOPE_ALGORITHM,
    iv: envelope.iv,
    ciphertext: envelope.ciphertext,
    wrapped_keys: envelope.wrapped_keys
  };
}

const unavailableParticipants = `
  EXISTS (
    SELECT 1
    FROM tc_chat_participants p
    LEFT JOIN users u ON u.id = p.user_id
    LEFT JOIN tc_chat_user_keys k ON k.user_id = p.user_id
    WHERE p.conversation_id = q.conversation_id AND (
      u.status IS NOT 'active' OR
      NOT EXISTS (SELECT 1 FROM json_each(q.participant_keys) j WHERE j.key = p.user_id AND j.value = k.public_key_jwk) OR
      EXISTS (
        SELECT 1 FROM tc_chat_blocks b
        WHERE (b.blocker_id = q.sender_id AND b.blocked_id = p.user_id)
           OR (b.blocked_id = q.sender_id AND b.blocker_id = p.user_id)
      )
    )
  ) OR
  (SELECT count(*) FROM tc_chat_participants p WHERE p.conversation_id = q.conversation_id)
    <> (SELECT count(*) FROM json_each(q.participant_keys))
`;

const fields = "id, scheduled_at, status, finished_at, encrypted_payload";

export async function handleScheduledMessages(request, env, user, match, helpers) {
  const { json, fail, id, now, requireParticipant } = helpers;
  const [, conversationId, scheduledId] = match;
  const method = request.method;
  const conversation = await requireParticipant(env, conversationId, user.id);
  if (!conversation) return fail("conversation_not_found", "This conversation is unavailable.", 404);

  if (method === "GET" && !scheduledId) {
    const { results } = await env.TC.prepare(`
      SELECT ${fields} FROM tc_chat_scheduled_messages
      WHERE sender_id = ? AND conversation_id = ?
      ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END, scheduled_at DESC, id DESC
      LIMIT 100
    `).bind(user.id, conversationId).all();
    return json({ scheduled_messages: results });
  }

  if (method === "DELETE" && scheduledId) {
    const result = await env.TC.prepare(`
      UPDATE tc_chat_scheduled_messages
      SET status = 'canceled', encrypted_payload = NULL, participant_keys = NULL, finished_at = ?
      WHERE id = ? AND conversation_id = ? AND sender_id = ? AND status = 'pending'
    `).bind(now(), scheduledId, conversationId, user.id).run();
    if (!result.meta.changes) return fail("schedule_unavailable", "This scheduled message is no longer pending.", 404);
    return json({ canceled: true });
  }

  if (method !== "POST" || scheduledId) return fail("method_not_allowed", "Unsupported scheduled message action.", 405);
  let body;
  try {
    body = await request.json();
  } catch {
    return fail("invalid_json", "The request body must be valid JSON.", 400);
  }
  const requestId = body?.request_id;
  if (typeof requestId !== "string" || !/^[a-f0-9]{32}$/.test(requestId)) {
    return fail("invalid_request_id", "The scheduling request is missing a valid ID.", 400);
  }
  const existingRequest = () => env.TC.prepare(`
    SELECT id, scheduled_at, status FROM tc_chat_scheduled_messages WHERE request_id = ? AND conversation_id = ? AND sender_id = ?
  `).bind(requestId, conversationId, user.id).first();
  const previous = await existingRequest();
  if (previous) return json({ scheduled_message: previous });
  const envelope = readEnvelope(body?.encrypted_payload);
  if (!envelope) return fail("invalid_envelope", "Encrypt the scheduled message on your device first.", 400);
  const scheduledTime = typeof body.scheduled_at === "string" ? Date.parse(body.scheduled_at) : NaN;
  const nowMs = Date.now();
  if (!Number.isFinite(scheduledTime) || scheduledTime <= nowMs || scheduledTime > nowMs + MAX_DELAY) {
    return fail("invalid_schedule", "Choose a future delivery time within 30 days.", 400);
  }

  const { results: participants } = await env.TC.prepare(`
    SELECT p.user_id, k.public_key_jwk
    FROM tc_chat_participants p
    LEFT JOIN tc_chat_user_keys k ON k.user_id = p.user_id
    WHERE p.conversation_id = ?
  `).bind(conversationId).all();
  const participantIds = participants.map(p => String(p.user_id));
  if (participantIds.length < 2 || Object.keys(envelope.wrapped_keys).length !== participantIds.length ||
      participants.some(p => !p.public_key_jwk || !Object.hasOwn(envelope.wrapped_keys, String(p.user_id)) ||
        JSON.stringify(body.recipient_public_keys?.[p.user_id]) !== p.public_key_jwk)) {
    return fail("missing_recipient_key", "Encrypt the message for every conversation participant.", 400);
  }

  const participantKeys = JSON.stringify(Object.fromEntries(participants.map(p => [p.user_id, p.public_key_jwk])));
  const scheduledAt = new Date(scheduledTime).toISOString();
  const messageId = id();
  const pending = await env.TC.prepare(`
    WITH candidate AS (
      SELECT ? AS id, ? AS request_id, ? AS conversation_id, ? AS sender_id, ? AS scheduled_at, ? AS encrypted_payload, ? AS participant_keys
    )
    INSERT INTO tc_chat_scheduled_messages (id, request_id, conversation_id, sender_id, scheduled_at, encrypted_payload, participant_keys)
    SELECT q.id, q.request_id, q.conversation_id, q.sender_id, q.scheduled_at, q.encrypted_payload, q.participant_keys FROM candidate q
    WHERE NOT (${unavailableParticipants})
      AND (SELECT count(*) FROM tc_chat_scheduled_messages WHERE sender_id = q.sender_id AND status = 'pending') < 50
    ON CONFLICT(sender_id, conversation_id, request_id) DO NOTHING
    RETURNING id, scheduled_at, status
  `).bind(messageId, requestId, conversationId, user.id, scheduledAt, JSON.stringify(envelope), participantKeys).first();
  if (pending) return json({ scheduled_message: pending }, 201);

  const existing = await existingRequest();
  if (existing) return json({ scheduled_message: existing });
  return fail("schedule_unavailable", "The participants changed or you already have 50 pending messages.", 409);
}

export async function deliverScheduledMessages(env, publish) {
  const timestamp = new Date().toISOString();
  const { results: due } = await env.TC.prepare(`
    SELECT id, conversation_id, sender_id, participant_keys
    FROM tc_chat_scheduled_messages
    WHERE status = 'pending' AND scheduled_at <= ?
    ORDER BY scheduled_at, id LIMIT 25
  `).bind(timestamp).all();

  const outcomes = await Promise.allSettled(due.map(async row => {
    const [delivery] = await env.TC.batch([
      env.TC.prepare(`
        INSERT INTO tc_chat_messages (id, conversation_id, sender_id, body, encrypted_payload, created_at)
        SELECT q.id, q.conversation_id, q.sender_id, '', q.encrypted_payload, ?
        FROM tc_chat_scheduled_messages q
        WHERE q.id = ? AND q.status = 'pending' AND q.scheduled_at <= ? AND NOT (${unavailableParticipants})
        ON CONFLICT(id) DO NOTHING
      `).bind(timestamp, row.id, timestamp),
      env.TC.prepare(`
        UPDATE tc_chat_conversations
        SET updated_at = max(updated_at, ?)
        WHERE id = ? AND changes() > 0
      `).bind(timestamp, row.conversation_id),
      env.TC.prepare(`
        UPDATE tc_chat_scheduled_messages
        SET status = CASE
          WHEN EXISTS (SELECT 1 FROM tc_chat_messages WHERE id = ? AND conversation_id = ? AND sender_id = ?) THEN 'sent' ELSE 'failed' END,
          encrypted_payload = NULL, participant_keys = NULL, finished_at = ?
        WHERE id = ? AND status = 'pending' AND scheduled_at <= ?
      `).bind(row.id, row.conversation_id, row.sender_id, timestamp, row.id, timestamp)
    ]);

    if (delivery.meta.changes) {
      await publish(env, Object.keys(JSON.parse(row.participant_keys)), {
        type: "message.created",
        conversation_id: row.conversation_id,
        message_id: row.id,
        actor_id: row.sender_id,
        created_at: timestamp
      });
    }
  }));
  const errors = outcomes.filter(outcome => outcome.status === "rejected");
  if (errors.length) throw new Error(`Failed to process ${errors.length} scheduled chat messages. Pending deliveries will retry.`);

  await env.TC.prepare(`
    DELETE FROM tc_chat_scheduled_messages WHERE finished_at <= ?
  `).bind(new Date(Date.now() - MAX_DELAY).toISOString()).run();
}
