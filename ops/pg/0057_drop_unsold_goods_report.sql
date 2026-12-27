-- ============================================================================
-- 0057 — drop the quarter-based disclosure lines of 0008, unless there are any.
--
-- Discard records (0051) replaced the table, and nothing has read or written it
-- since. A node that ran an earlier release may still hold lines in it, and a
-- migration does not remove data: such a node keeps the table as it is.
-- ============================================================================

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM odal.unsold_goods_report) THEN
    RAISE NOTICE 'odal.unsold_goods_report holds disclosure lines and is kept';
  ELSE
    DROP TABLE odal.unsold_goods_report;
  END IF;
END $$;
