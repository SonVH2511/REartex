-- Legacy archives and existing rows still resolve using their Markdown name.
ALTER TABLE re_poc_media ADD COLUMN IF NOT EXISTS image_version TEXT;
