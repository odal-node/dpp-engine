-- ============================================================================
-- 0060 — a retention lock stays closed.
--
-- `retentionLocked` was among the keys that may change on a locked row, so an
-- update that set it to false was accepted, and the next one could then change
-- every other field. Core no longer lists it in RETENTION_MUTABLE_FIELDS. The
-- lock is set by the write that publishes, while the row is still a draft and
-- the guard does not look at it, so nothing that is allowed today is refused.
--
-- The guard reads the column, so clearing that is refused as well: with the
-- document untouched, the comparison of documents alone would let it through.
--
-- The rest of the function is the one of 0028.
-- ============================================================================

CREATE OR REPLACE FUNCTION odal.passport_retention_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  mutable_keys TEXT[] := ARRAY['status','jwsSignature','publicJwsSignature',
                               'disclosureSignatures','seal',
                               'qrCodeUrl','publishedAt',
                               'updatedAt','lintResult'];
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'ODAL_RETENTION: passports are never deleted (ESPR retention)';
  END IF;
  IF OLD.retention_locked
     AND (NOT NEW.retention_locked
          OR (OLD.doc - mutable_keys) IS DISTINCT FROM (NEW.doc - mutable_keys)) THEN
    RAISE EXCEPTION 'ODAL_RETENTION: retention-locked passport content is immutable';
  END IF;
  NEW.updated_at := now();
  RETURN NEW;
END $$;
