-- Explicit client-delivery approval on PoC media (internal by default) and
-- persisted approved asset content-hash snapshots on saved client reports.
ALTER TABLE re_poc_media
    ADD COLUMN IF NOT EXISTS client_approved BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE re_client_reports
    ADD COLUMN IF NOT EXISTS approved_assets JSONB NOT NULL DEFAULT '{}'::jsonb;
