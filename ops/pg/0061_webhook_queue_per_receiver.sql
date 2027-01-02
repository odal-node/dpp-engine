-- ============================================================================
-- 0061 — one webhook receiver does not hold up another.
--
-- The node delivers to each receiver on its own, so it asks for the next
-- delivery of one receiver instead of the oldest of all. The index follows.
--
-- `unavailable_since` is when a receiver stopped answering. It is what tells a
-- receiver that has been away for days from one the node has only just tried,
-- after an outage of its own.
--
-- `cancelled` is a delivery that was still waiting when its webhook was removed.
-- History: widen only.
--
-- The tables' grants (0022) cover the new column.
-- ============================================================================

ALTER TABLE odal.webhook_subscription ADD COLUMN unavailable_since TIMESTAMPTZ;

ALTER TABLE odal.webhook_delivery DROP CONSTRAINT webhook_delivery_status_check;
ALTER TABLE odal.webhook_delivery ADD CONSTRAINT webhook_delivery_status_check
  CHECK (status IN ('pending', 'delivered', 'exhausted', 'cancelled'));

CREATE INDEX idx_webhook_delivery_queue
  ON odal.webhook_delivery (subscription_id, next_attempt_at) WHERE status = 'pending';
DROP INDEX odal.idx_webhook_delivery_due;
