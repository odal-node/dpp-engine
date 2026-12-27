-- ============================================================================
-- 0054 — persist the expected territory set and explicitly mark unread rows.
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

-- The expected set is taken from the rows already held. Before this migration
-- a pass claimed every territory the list of trusted lists named before
-- reading any of them, so the rows held are that list's last named set (plus
-- any territory it has since stopped naming, which the next pass drops from the
-- set). A claimed-but-unread row from that era is `unavailable` with a reason
-- saying it was not read yet; it is left as it is rather than guessed back to
-- `pending` from its free text, and the next pass replaces it with a result.
INSERT INTO odal.trusted_list_cache_state (singleton, expected_territories)
SELECT TRUE, array_agg(territory ORDER BY territory)
FROM odal.trusted_list_cache
HAVING count(*) > 0;

-- Like the per-territory cache, this is updated in place and has no delete path.
GRANT SELECT, INSERT, UPDATE ON odal.trusted_list_cache_state TO odal_app;
