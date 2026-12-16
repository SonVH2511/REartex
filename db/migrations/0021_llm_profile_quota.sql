-- LLM profile HP / quota tracking: optional operator-configured daily request limit
-- and persisted per-profile local usage + provider-reported quota windows.
ALTER TABLE llm_profiles
    ADD COLUMN IF NOT EXISTS daily_request_limit INTEGER NOT NULL DEFAULT 0;

ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_daily_request_limit_check;
ALTER TABLE llm_profiles ADD  CONSTRAINT llm_profiles_daily_request_limit_check
    CHECK (daily_request_limit >= 0);

CREATE TABLE IF NOT EXISTS llm_profile_quota (
    profile_id     BIGINT PRIMARY KEY REFERENCES llm_profiles(id) ON DELETE CASCADE,
    local_day      TEXT NOT NULL DEFAULT '',
    local_day_used INTEGER NOT NULL DEFAULT 0,
    quota_json     JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
