-- ============================================================================
-- 0059 — the request id on a webhook delivery.
--
-- The id of the HTTP request that caused the event, sent with the delivery as
-- `X-Odal-Request-Id` so that a receiver's report can be found in this node's
-- log lines. NULL for an event no request caused (a dated-obligation notice)
-- and for every row queued before this column existed.
--
-- The table's grant (0022) covers a new column.
-- ============================================================================

ALTER TABLE odal.webhook_delivery ADD COLUMN request_id TEXT;
