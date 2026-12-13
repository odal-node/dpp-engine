-- ============================================================================
-- 0051 — persist the expected territory set and explicitly mark unread rows.
--
-- `trusted_list_cache` used to have only verified and unavailable states. A
-- refresh could seed every territory from a verified LOTL before reading them,
-- but the seed was stored as an unavailable row, so an interrupted first fill
-- could not be distinguished from a settled partial cache without interpreting
-- free text. Keep that distinction in columns and persist the expected set as a
-- single snapshot marker, so restarts and concurrent readers see the same scope.
-- ============================================================================

ALTER TABLE odal.trusted_list_cache
  ADD COLUMN pending BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE odal.trusted_list_cache
  DROP CONSTRAINT trusted_list_cache_one_state,
  ADD CONSTRAINT trusted_list_cache_one_state CHECK (
    (pending
      AND content IS NULL AND signed_by IS NULL AND verified_at IS NULL
      AND unavailable_reason IS NULL)
    OR
    (NOT pending
      AND content IS NOT NULL AND signed_by IS NOT NULL AND verified_at IS NOT NULL
      AND unavailable_reason IS NULL)
    OR
    (NOT pending
      AND content IS NULL AND signed_by IS NULL AND verified_at IS NULL
      AND unavailable_reason IS NOT NULL)
  );

CREATE TABLE odal.trusted_list_cache_state (
  singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
  expected_territories TEXT[] NOT NULL
);

-- Existing rows were only written after a verified LOTL named their territory.
-- Do not infer whether an unavailable reason meant a failed read or an old
-- in-progress seed: the old schema did not encode that fact separately. Treat
-- all recorded rows as part of the known scope and retain their stored states.
INSERT INTO odal.trusted_list_cache_state (singleton, expected_territories)
SELECT TRUE, array_agg(territory ORDER BY territory)
FROM odal.trusted_list_cache
HAVING count(*) > 0;

-- Like the per-territory cache, this is updated in place and has no delete path.
GRANT SELECT, INSERT, UPDATE ON odal.trusted_list_cache_state TO odal_app;