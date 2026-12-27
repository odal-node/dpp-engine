-- ============================================================================
-- 0058 — evidence bytes have their own, erasable table; hashes, citations and
-- the record of an erasure remain append-only.
-- ============================================================================

CREATE TABLE odal.evidence_file_content (
  sha256  TEXT PRIMARY KEY REFERENCES odal.evidence_file(sha256),
  content BYTEA NOT NULL
);

INSERT INTO odal.evidence_file_content (sha256, content)
SELECT sha256, content FROM odal.evidence_file;

ALTER TABLE odal.evidence_file DROP COLUMN content;

CREATE TABLE odal.evidence_file_erasure (
  sha256    TEXT PRIMARY KEY REFERENCES odal.evidence_file(sha256),
  erased_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  basis     TEXT NOT NULL CHECK (basis IN ('keepUntilPassed', 'uncited'))
);

CREATE FUNCTION odal.evidence_file_erasure_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'ODAL_EVIDENCE_ERASURE: erasure records are append-only';
END $$;

CREATE TRIGGER evidence_file_erasure_immutable
  BEFORE UPDATE OR DELETE ON odal.evidence_file_erasure
  FOR EACH ROW EXECUTE FUNCTION odal.evidence_file_erasure_append_only();

-- Bytes never change, and leave only with a record of it, whoever deletes them. When the
-- law lets a document go is for the node to tell.
CREATE FUNCTION odal.evidence_file_content_guard() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' AND EXISTS (
    SELECT 1 FROM odal.evidence_file_erasure WHERE sha256 = OLD.sha256
  ) THEN
    RETURN OLD;
  END IF;
  RAISE EXCEPTION 'ODAL_EVIDENCE_CONTENT: bytes never change, and are erased only with a record of it';
END $$;

CREATE TRIGGER evidence_file_content_guard
  BEFORE UPDATE OR DELETE ON odal.evidence_file_content
  FOR EACH ROW EXECUTE FUNCTION odal.evidence_file_content_guard();

CREATE VIEW odal.evidence_file_citation AS
SELECT evidence_sha256 AS sha256,
       'discardRecord' AS source,
       discard_record_id AS cited_by
  FROM odal.discard_record_evidence;

-- The view is asked for one file at a time, and the primary key starts with the record.
CREATE INDEX idx_discard_record_evidence_file ON odal.discard_record_evidence (evidence_sha256);

GRANT SELECT, INSERT, DELETE ON odal.evidence_file_content TO odal_app;
GRANT SELECT, INSERT ON odal.evidence_file_erasure TO odal_app;
GRANT SELECT ON odal.evidence_file_citation TO odal_app;
