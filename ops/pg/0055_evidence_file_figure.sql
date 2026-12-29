-- ============================================================================
-- 0055 — the delivery figure stated by an evidence file.
--
-- A figure belongs to the content-addressed file, not to one of the discard
-- records that cites it. The first figure stated for a hash is immutable.
-- ============================================================================

CREATE TABLE odal.evidence_file_figure (
  evidence_sha256 TEXT PRIMARY KEY REFERENCES odal.evidence_file(sha256),
  units           BIGINT NULL CHECK (units >= 0),
  grams           BIGINT NULL CHECK (grams >= 0),
  stated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
  CHECK (units IS NOT NULL OR grams IS NOT NULL)
);

CREATE FUNCTION odal.evidence_file_figure_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'ODAL_EVIDENCE_FILE_FIGURE: delivery figures are append-only';
END $$;

CREATE TRIGGER evidence_file_figure_immutable
  BEFORE UPDATE OR DELETE ON odal.evidence_file_figure
  FOR EACH ROW EXECUTE FUNCTION odal.evidence_file_figure_append_only();

GRANT SELECT, INSERT ON odal.evidence_file_figure TO odal_app;
