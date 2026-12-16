-- Wave 2 (V01 / C06): Persist IOC verification provenance, re-review reasons, and
-- lossless change history without mutating existing historical rows.
ALTER TABLE re_iocs
    ADD COLUMN IF NOT EXISTS updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    ADD COLUMN IF NOT EXISTS verified_at        TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS verified_by        TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS verification_scope TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS review_reason      TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS history_json       JSONB NOT NULL DEFAULT '[]'::jsonb;
