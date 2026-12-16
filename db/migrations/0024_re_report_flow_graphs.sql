-- Milestone B: Decoupled Report Flow storage, completely independent from
-- Binary Topology's Execution Flow (re_flow_graphs). Supports one-way seeding
-- from Execution Flow with source_execution_hash drift tracking while preserving
-- analyst edits and evidence_refs.

CREATE TABLE IF NOT EXISTS re_report_flow_graphs (
    task_id               BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    title                 TEXT NOT NULL DEFAULT '',
    layout                TEXT NOT NULL DEFAULT 'auto_branched',
    graph_json            JSONB NOT NULL DEFAULT '{}'::jsonb,
    svg_cache             TEXT NOT NULL DEFAULT '',
    source_execution_hash TEXT NOT NULL DEFAULT '',
    seeded_at             TIMESTAMPTZ,
    updated_by            TEXT NOT NULL DEFAULT 'analyst',
    updated_at            TIMESTAMPTZ NOT NULL DEFAULT now()
);
