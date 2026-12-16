-- Roll back LLM profile HP/quota tracking: drop the unused llm_profile_quota
-- table and daily_request_limit column while keeping historical migration 0021
-- intact so existing databases upgrade cleanly under fail-closed checksum checks.
DROP TABLE IF EXISTS llm_profile_quota;
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_daily_request_limit_check;
ALTER TABLE llm_profiles DROP COLUMN IF EXISTS daily_request_limit;
