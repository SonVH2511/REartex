package db

// ResourceOwnership classifies who owns a database table or disk region.
type ResourceOwnership string

const (
	OwnershipTaskExclusive          ResourceOwnership = "task_exclusive"
	OwnershipTaskWithSharedDeps     ResourceOwnership = "task_with_shared_deps"
	OwnershipSharedContentAddressed ResourceOwnership = "shared_content_addressed"
	OwnershipGlobalAccounting       ResourceOwnership = "global_accounting"
	OwnershipGlobalSystem           ResourceOwnership = "global_system"
)

// ResourceLifecycle classifies durability and retention rules for a resource.
type ResourceLifecycle string

const (
	LifecycleMustPreserve     ResourceLifecycle = "must_preserve"
	LifecycleSharedRetain     ResourceLifecycle = "shared_retain"
	LifecycleRegenerableCache ResourceLifecycle = "regenerable_cache"
	LifecycleEphemeral        ResourceLifecycle = "ephemeral"
	LifecycleGlobalSystem     ResourceLifecycle = "global_system"
)

// ArchiveTablePolicy declares how Archive, Restore, and Delete treat a table.
type ArchiveTablePolicy string

const (
	ArchiveSnapshotInline    ArchiveTablePolicy = "snapshot_inline"
	ArchiveSnapshotStreamed  ArchiveTablePolicy = "snapshot_streamed"
	ArchiveSharedReference   ArchiveTablePolicy = "shared_reference"
	ArchiveExcludeSecurity   ArchiveTablePolicy = "exclude_security"
	ArchiveExcludeExplicit   ArchiveTablePolicy = "exclude_explicit"
	ArchiveGlobalNotTaskData ArchiveTablePolicy = "global_not_task_data"
)

// SchemaTablePolicy is the single source of truth for table ownership, lifecycle,
// and Archive/Restore/Delete policy. Every PostgreSQL table in schema public MUST
// be declared here; TestTaskResourceRegistrySchemaCoverage fails if a migration
// adds a table (or an ON DELETE CASCADE child of tasks/explorations/findings)
// without an explicit lifecycle & archive declaration.
type SchemaTablePolicy struct {
	Table             string
	Ownership         ResourceOwnership
	Lifecycle         ResourceLifecycle
	ArchivePolicy     ArchiveTablePolicy
	MinArchiveVersion int  // archive format version that began capturing this table (1..4, 0 if excluded/global)
	CompactOnArchive  bool // whether CompleteTaskArchive deletes task rows from hot DB
	// Set only for direct task_id rows. This fixed SQL order also opts into
	// reverse dependency order for compaction. Join-owned rows use explicit SQL.
	TaskRowOrder string
	Rationale    string // required for exclude_* and shared/hybrid policies
}

// AllSchemaTablePolicies enumerates every table in public schema.
var AllSchemaTablePolicies = []SchemaTablePolicy{
	// ── Core task & exploration (v1+) ──────────────────────────────────────
	{Table: "tasks", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 1, CompactOnArchive: false, Rationale: "stub row retained while archived; metadata restored in-place"},
	{Table: "explorations", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 1, CompactOnArchive: false, Rationale: "stub row retained while archived; restored in-place"},
	{Table: "exploration_nodes", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 1, CompactOnArchive: true},
	{Table: "exploration_edges", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 1, CompactOnArchive: true},
	{Table: "exploration_anchors", Ownership: OwnershipTaskWithSharedDeps, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 1, CompactOnArchive: true},
	{Table: "task_constraints", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 1, CompactOnArchive: true},
	{Table: "activity", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 1, CompactOnArchive: true},
	{Table: "task_relations", Ownership: OwnershipTaskWithSharedDeps, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 1, CompactOnArchive: true},
	{Table: "task_asset_links", Ownership: OwnershipTaskWithSharedDeps, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 1, CompactOnArchive: true},
	{Table: "task_llm_profiles", Ownership: OwnershipTaskWithSharedDeps, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 1, CompactOnArchive: true},
	{Table: "task_scope", Ownership: OwnershipTaskWithSharedDeps, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 1, CompactOnArchive: true},
	{Table: "findings", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 1, CompactOnArchive: true},
	{Table: "finding_traffic_bindings", Ownership: OwnershipTaskWithSharedDeps, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 3, CompactOnArchive: true},
	{Table: "llm_records", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotStreamed, MinArchiveVersion: 1, CompactOnArchive: true},
	{Table: "llm_usage", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 1, CompactOnArchive: true},
	{Table: "skill_usage", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 1, CompactOnArchive: true},
	{Table: "tool_usage", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 1, CompactOnArchive: true},
	{Table: "intercept_pending", Ownership: OwnershipTaskWithSharedDeps, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 1, CompactOnArchive: true},
	{Table: "side_question_sessions", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 1, CompactOnArchive: true},
	{Table: "side_question_requests", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 1, CompactOnArchive: true},

	// ── A01: Finding children previously cascaded-deleted (v4+) ───────────
	{Table: "finding_artifact_bindings", Ownership: OwnershipTaskWithSharedDeps, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 4, CompactOnArchive: true, Rationale: "FK finding_id -> findings ON DELETE CASCADE; must be archived before deleting findings"},
	{Table: "finding_retests", Ownership: OwnershipTaskWithSharedDeps, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 4, CompactOnArchive: true, Rationale: "FK finding_id -> findings ON DELETE CASCADE; conversation_id nulled on restore if conversation gone"},

	// ── Auxiliary task-owned tables brought under explicit v4 policy ───────
	{Table: "coverage_ledger", TaskRowOrder: "id", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 4, CompactOnArchive: true, Rationale: "task coverage state preserved across archive/restore"},
	{Table: "coverage_ledger_history", TaskRowOrder: "id", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 4, CompactOnArchive: true, Rationale: "task coverage transition history preserved across archive/restore"},
	{Table: "task_intercept_rules", TaskRowOrder: "id", Ownership: OwnershipTaskWithSharedDeps, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 4, CompactOnArchive: true, Rationale: "task-scoped intercept rule bindings preserved across archive/restore"},

	// ── A02: All 13 RE task-owned tables + hybrid task-scoped re_xrefs (v4+)
	{Table: "task_artifacts", TaskRowOrder: "created_at,artifact_id", Ownership: OwnershipTaskWithSharedDeps, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 4, CompactOnArchive: true},
	{Table: "re_annotations", TaskRowOrder: "id", Ownership: OwnershipTaskWithSharedDeps, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 4, CompactOnArchive: true},
	{Table: "re_task_symbol_overrides", TaskRowOrder: "artifact_id,va", Ownership: OwnershipTaskWithSharedDeps, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 4, CompactOnArchive: true},
	{Table: "re_idb_ops", TaskRowOrder: "id", Ownership: OwnershipTaskWithSharedDeps, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 4, CompactOnArchive: true},
	{Table: "re_iocs", TaskRowOrder: "id", Ownership: OwnershipTaskWithSharedDeps, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 4, CompactOnArchive: true},
	{Table: "re_c2_commands", TaskRowOrder: "id", Ownership: OwnershipTaskWithSharedDeps, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 4, CompactOnArchive: true},
	{Table: "re_intel_sources", TaskRowOrder: "id", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 4, CompactOnArchive: true, Rationale: "self-FK cited_source_id restored in two passes"},
	{Table: "re_intel_claims", TaskRowOrder: "id", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 4, CompactOnArchive: true},
	{Table: "re_ti_lookups", TaskRowOrder: "id", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 4, CompactOnArchive: true},
	{Table: "re_flow_graphs", TaskRowOrder: "task_id", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 4, CompactOnArchive: true},
	{Table: "re_report_flow_graphs", TaskRowOrder: "task_id", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 4, CompactOnArchive: true},
	{Table: "re_poc_media", TaskRowOrder: "id", Ownership: OwnershipTaskWithSharedDeps, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 4, CompactOnArchive: true, Rationale: "paired with files/re_task_dir/pocs on disk"},
	{Table: "re_client_reports", TaskRowOrder: "task_id", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 4, CompactOnArchive: true},
	{Table: "re_xrefs", TaskRowOrder: "id", Ownership: OwnershipTaskWithSharedDeps, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveSnapshotInline, MinArchiveVersion: 4, CompactOnArchive: true, Rationale: "hybrid table: task_id=$1 rows archived & compacted; task_id IS NULL rows retained with shared re_artifacts"},

	// ── Shared content-addressed / cross-task references ───────────────────
	{Table: "assets", Ownership: OwnershipSharedContentAddressed, Lifecycle: LifecycleSharedRetain, ArchivePolicy: ArchiveSharedReference, MinArchiveVersion: 1, CompactOnArchive: false, Rationale: "shared assets retained if referenced by company or any other live task"},
	{Table: "traffic_evidence_snapshots", Ownership: OwnershipSharedContentAddressed, Lifecycle: LifecycleSharedRetain, ArchivePolicy: ArchiveSharedReference, MinArchiveVersion: 3, CompactOnArchive: false, Rationale: "content-addressed HTTP evidence snapshots shared across findings"},
	{Table: "re_artifacts", Ownership: OwnershipSharedContentAddressed, Lifecycle: LifecycleSharedRetain, ArchivePolicy: ArchiveSharedReference, MinArchiveVersion: 4, CompactOnArchive: false, Rationale: "SHA-256 content-addressed binaries shared across tasks; matched by sha256 on restore, never deleted while referenced"},
	{Table: "re_analysis_records", Ownership: OwnershipSharedContentAddressed, Lifecycle: LifecycleSharedRetain, ArchivePolicy: ArchiveSharedReference, MinArchiveVersion: 4, CompactOnArchive: false, Rationale: "analyzer runs associated with re_artifacts; preserved for portability without deleting shared artifact runs"},
	{Table: "re_symbols", Ownership: OwnershipSharedContentAddressed, Lifecycle: LifecycleSharedRetain, ArchivePolicy: ArchiveSharedReference, MinArchiveVersion: 4, CompactOnArchive: false, Rationale: "artifact-level symbols shared across tasks; preserved for clean-DB restore portability"},

	// ── Task-related tables with explicit non-archive policies ─────────────
	{Table: "task_credentials", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleMustPreserve, ArchivePolicy: ArchiveExcludeSecurity, CompactOnArchive: false, Rationale: "contains task credentials/secrets; excluded from cold archive tarballs by security policy (same as LLM API keys)"},
	{Table: "target_pins", Ownership: OwnershipGlobalAccounting, Lifecycle: LifecycleSharedRetain, ArchivePolicy: ArchiveExcludeExplicit, CompactOnArchive: false, Rationale: "historical security audit log of target pins; intentionally retained in DB and revoked on permanent delete"},
	{Table: "llm_context", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleEphemeral, ArchivePolicy: ArchiveExcludeExplicit, CompactOnArchive: true, Rationale: "ephemeral active LLM context window cache; regenerated on task resume and cleared on archive compaction"},
	{Table: "rsi_lesson_usage", Ownership: OwnershipGlobalAccounting, Lifecycle: LifecycleSharedRetain, ArchivePolicy: ArchiveExcludeExplicit, CompactOnArchive: false, Rationale: "global RSI lesson usage analytics join table; not required for task state restoration"},
	{Table: "task_archives", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveExcludeExplicit, CompactOnArchive: false, Rationale: "archive control-plane metadata table itself"},
	{Table: "main_sessions", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleEphemeral, ArchivePolicy: ArchiveExcludeExplicit, CompactOnArchive: true, Rationale: "ephemeral active main-loop session cursor per exploration; recreated on resume"},
	{Table: "activity_outbox", Ownership: OwnershipTaskExclusive, Lifecycle: LifecycleEphemeral, ArchivePolicy: ArchiveExcludeExplicit, CompactOnArchive: true, Rationale: "transient SSE activity delivery queue; drained asynchronously, not durable task state"},
	{Table: "notification_events", Ownership: OwnershipGlobalAccounting, Lifecycle: LifecycleSharedRetain, ArchivePolicy: ArchiveExcludeExplicit, CompactOnArchive: false, Rationale: "global notification audit log referencing finding_id without FK cascade"},

	// ── Global / system tables (not task-scoped) ───────────────────────────
	{Table: "agents", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "agent_prompts", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "agent_prompt_vars", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "agent_skill_visibility", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "agent_triggers", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "agent_visibility", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "asset_intercept_rules", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "companies", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "company_scope", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "conversation_activities", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "conversations", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "intercept_rules", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "llm_profile_health", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "llm_profiles", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "mcp_servers", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "mcp_tools_cache", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "notification_channels", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "notification_deliveries", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "rsi_lesson_evidence", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "rsi_lessons", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "scheduler_state", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "schema_migrations", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "server_logs", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "settings", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "target_gate_exemption_log", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "task_categories", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "task_templates", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "tools", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "traffic_rewrite_rules", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "traffic_tamper_hook_versions", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
	{Table: "traffic_tamper_hooks", Ownership: OwnershipGlobalSystem, Lifecycle: LifecycleGlobalSystem, ArchivePolicy: ArchiveGlobalNotTaskData},
}

// SchemaTablePolicyMap returns AllSchemaTablePolicies indexed by table name.
func SchemaTablePolicyMap() map[string]SchemaTablePolicy {
	m := make(map[string]SchemaTablePolicy, len(AllSchemaTablePolicies))
	for _, p := range AllSchemaTablePolicies {
		m[p.Table] = p
	}
	return m
}

// RequiredArchiveTablesForVersion returns the table names that MUST be present in
// snapshot.Tables for a package at formatVersion before compaction is permitted.
func RequiredArchiveTablesForVersion(formatVersion int) []string {
	var out []string
	for _, p := range AllSchemaTablePolicies {
		if p.ArchivePolicy != ArchiveSnapshotInline && p.ArchivePolicy != ArchiveSharedReference && p.ArchivePolicy != ArchiveSnapshotStreamed {
			continue
		}
		if p.MinArchiveVersion > 0 && p.MinArchiveVersion <= formatVersion {
			out = append(out, p.Table)
		}
	}
	return out
}

// OmittedTablesForLegacyVersion returns tables introduced after formatVersion
// so legacy restores emit explicit, accurate degradation warnings rather than
// pretending absent tables were empty.
func OmittedTablesForLegacyVersion(formatVersion int) []string {
	var out []string
	for _, p := range AllSchemaTablePolicies {
		if p.ArchivePolicy != ArchiveSnapshotInline && p.ArchivePolicy != ArchiveSharedReference {
			continue
		}
		if p.MinArchiveVersion > formatVersion {
			out = append(out, p.Table)
		}
	}
	return out
}
