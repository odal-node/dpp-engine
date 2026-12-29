-- ============================================================================
-- 0060 — derivation_evidence: the documents an operator attaches to a
-- passport's `derivedFrom` edges.
--
-- An edge is named by its predecessor (the reference's URI) and its operation.
-- The document is in `odal.evidence_file`, once by SHA-256. Nothing here is part
-- of the passport: it is input to the lineage lint.
--
-- Append-only for the app role: SELECT and INSERT, and a trigger refusing UPDATE
-- and DELETE, as `odal.discard_record_evidence` is.
--
-- The citation view gains these rows, so that a cited document is never taken
-- for an uncited one and erased.
--
-- The audit action is admitted beside them. History: widen only.
-- ============================================================================

CREATE TABLE odal.derivation_evidence (
  passport_id     UUID NOT NULL REFERENCES odal.passport(id),
  predecessor     TEXT NOT NULL CHECK (predecessor <> ''),
  operation       TEXT NOT NULL CHECK (operation <> ''),
  evidence_sha256 TEXT NOT NULL REFERENCES odal.evidence_file(sha256),
  document_type   TEXT NOT NULL CHECK (document_type <> ''),
  attached_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- One attachment once. A URI has no length limit and an index entry has, so the
-- predecessor is in it by its hash.
CREATE UNIQUE INDEX derivation_evidence_once ON odal.derivation_evidence
  (passport_id, hashtextextended(predecessor, 0), operation, evidence_sha256, document_type);

CREATE FUNCTION odal.derivation_evidence_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'ODAL_DERIVATION_EVIDENCE: derivation evidence is append-only';
END $$;

CREATE TRIGGER derivation_evidence_immutable
  BEFORE UPDATE OR DELETE ON odal.derivation_evidence
  FOR EACH ROW EXECUTE FUNCTION odal.derivation_evidence_append_only();

CREATE OR REPLACE VIEW odal.evidence_file_citation AS
SELECT evidence_sha256 AS sha256,
       'discardRecord' AS source,
       discard_record_id AS cited_by
  FROM odal.discard_record_evidence
UNION ALL
SELECT evidence_sha256,
       'derivedFrom',
       passport_id
  FROM odal.derivation_evidence;

CREATE INDEX idx_derivation_evidence_file ON odal.derivation_evidence (evidence_sha256);

GRANT SELECT, INSERT ON odal.derivation_evidence TO odal_app;

ALTER TABLE odal.passport_audit DROP CONSTRAINT passport_audit_action_check;
ALTER TABLE odal.passport_audit ADD CONSTRAINT passport_audit_action_check
  CHECK (action IN (
    'created',
    'updated',
    'published',
    'suspended',
    'archived',
    'retired',
    'deactivated',
    'transferred',
    'credentialed_read',
    'superseded',
    'registry_handle_recorded',
    'registry_abandoned',
    'derivation_evidence_attached'
  ));
