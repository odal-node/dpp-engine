-- ============================================================================
-- 0056 — immutable yearly disclosures, signed at publication.
--
-- The report is stored only as its JWS; its payload is the report. The external
-- sustainability-report form stores its URL and date instead.
-- ============================================================================

CREATE TABLE odal.unsold_goods_disclosure (
  id                  UUID PRIMARY KEY,
  financial_year_start DATE NOT NULL,
  financial_year_end   DATE NOT NULL,
  version              INT NOT NULL CHECK (version >= 1),
  supersedes           UUID NULL REFERENCES odal.unsold_goods_disclosure(id),
  published_on         DATE NOT NULL,
  published_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  form                 TEXT NOT NULL CHECK (form IN ('report', 'sustainabilityReport')),
  schema_version       TEXT NULL,
  jws                  TEXT NULL,
  report_url           TEXT NULL,
  record_ids           UUID[] NOT NULL,
  UNIQUE (financial_year_start, financial_year_end, version),
  CHECK (
    (version = 1 AND supersedes IS NULL)
    OR (version > 1 AND supersedes IS NOT NULL)
  ),
  CHECK (
    (form = 'report' AND schema_version IS NOT NULL AND jws IS NOT NULL AND report_url IS NULL)
    OR (form = 'sustainabilityReport' AND schema_version IS NULL AND jws IS NULL AND report_url IS NOT NULL)
  )
);

CREATE FUNCTION odal.unsold_goods_disclosure_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'ODAL_UNSOLD_GOODS_DISCLOSURE: publications are append-only';
END $$;

CREATE TRIGGER unsold_goods_disclosure_immutable
  BEFORE UPDATE OR DELETE ON odal.unsold_goods_disclosure
  FOR EACH ROW EXECUTE FUNCTION odal.unsold_goods_disclosure_append_only();

GRANT SELECT, INSERT ON odal.unsold_goods_disclosure TO odal_app;
