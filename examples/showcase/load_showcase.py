#!/usr/bin/env python3
"""Load sanitized REartex showcase tasks into a PostgreSQL database.

Uses only the Python 3 standard library plus the `psql` CLI (no pip packages).
Safe on both fresh and populated databases:
  - Skips any showcase task whose active name already exists (idempotent).
  - Reuses existing `re_artifacts` rows by `sha256` without duplicating symbols.
  - Dynamically remaps all primary keys, foreign keys, and inline `fact:N` /
    `finding:N` / `src:N` / `claim:N` / `poc:N` / `art:N` references above the
    current `MAX(id)` of each table.
  - Executes inside a single transaction (`BEGIN; ... COMMIT;`) with
    `ON_ERROR_STOP=1`, resets all sequences, and copies PoC PNGs afterwards.
  - Never prints database passwords.
"""

import argparse
import glob
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

SERIAL_TABLES = [
    "explorations",
    "tasks",
    "exploration_nodes",
    "re_artifacts",
    "re_analysis_records",
    "re_symbols",
    "re_annotations",
    "findings",
    "finding_artifact_bindings",
    "re_poc_media",
    "re_iocs",
    "re_c2_commands",
    "re_intel_sources",
    "re_intel_claims",
]

REF_RE = re.compile(
    r"\b(fact|node|finding|src|claim|poc|art|artifact|intent|goal):(\d+)\b"
)


class RawSQL:
    """Marker wrapper for pre-formatted SQL expressions (e.g. subqueries)."""

    __slots__ = ("expr",)

    def __init__(self, expr: str) -> None:
        self.expr = expr


def sql_str(value: str) -> str:
    cleaned = value.replace("\x00", "")
    escaped = (
        cleaned.replace("\\", "\\\\")
        .replace("'", "''")
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )
    return "E'" + escaped + "'"


def sql_lit(value: Any, typ: str = "text") -> str:
    if isinstance(value, RawSQL):
        return value.expr
    if value is None:
        return "NULL"
    if typ == "bool":
        return "TRUE" if bool(value) else "FALSE"
    if typ == "int":
        return str(int(value))
    if typ == "jsonb":
        encoded = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        return sql_str(encoded) + "::jsonb"
    if typ == "timestamptz":
        return sql_str(str(value)) + "::timestamptz"
    return sql_str(str(value))


def make_insert(table: str, cols: List[Tuple[str, str]], values: List[Any]) -> str:
    col_sql = ", ".join(f'"{c}"' for c, _ in cols)
    val_sql = ", ".join(sql_lit(v, t) for (_, t), v in zip(cols, values))
    return f'INSERT INTO "{table}" ({col_sql}) VALUES ({val_sql});'


def find_psql(explicit: Optional[str]) -> str:
    if explicit:
        p = Path(explicit)
        if not p.is_file():
            sys.exit(f"ERROR: --psql binary not found: {explicit}")
        return str(p)
    found = shutil.which("psql")
    if found:
        return found
    if os.name == "nt":
        candidates = sorted(
            glob.glob(r"C:\Program Files\PostgreSQL\*\bin\psql.exe"),
            reverse=True,
        )
        for cand in candidates:
            if os.path.isfile(cand):
                return cand
    sys.exit(
        "ERROR: `psql` was not found on PATH. Install the PostgreSQL client "
        "tools or pass `--psql /path/to/psql`."
    )


def find_config(explicit: Optional[str], script_dir: Path) -> Optional[Path]:
    if explicit:
        p = Path(explicit)
        if not p.is_file():
            sys.exit(f"ERROR: --config file not found: {explicit}")
        return p
    for cand in (script_dir.parent.parent / "config.json", Path.cwd() / "config.json"):
        if cand.is_file():
            return cand
    return None


def load_config_dict(path: Optional[Path]) -> Dict[str, Any]:
    if path is None:
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception as exc:
        sys.exit(f"ERROR: failed to read config file {path}: {exc}")


class PsqlClient:
    def __init__(
        self,
        psql_bin: str,
        host: str,
        port: int,
        user: str,
        dbname: str,
        password: str,
        sslmode: str = "",
    ) -> None:
        self.base_cmd = [
            psql_bin,
            "-X",
            "-w",
            "-h",
            host,
            "-p",
            str(port),
            "-U",
            user,
            "-d",
            dbname,
            "-v",
            "ON_ERROR_STOP=1",
        ]
        self.env = dict(os.environ)
        self.env["PGCLIENTENCODING"] = "UTF8"
        if password != "":
            self.env["PGPASSWORD"] = password
        if sslmode:
            self.env["PGSSLMODE"] = sslmode

    def query_scalar(self, sql: str) -> str:
        proc = subprocess.run(
            self.base_cmd + ["-tA", "-c", sql],
            env=self.env,
            capture_output=True,
        )
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="replace").strip()
            sys.exit(f"ERROR: PostgreSQL query failed:\n{err}")
        return proc.stdout.decode("utf-8", errors="replace").strip()

    def query_json(self, sql: str) -> Any:
        raw = self.query_scalar(sql)
        return json.loads(raw) if raw else None

    def exec_sql(self, sql_text: str) -> None:
        proc = subprocess.run(
            self.base_cmd + ["-q"],
            input=sql_text.encode("utf-8"),
            env=self.env,
            capture_output=True,
        )
        if proc.returncode != 0:
            err = proc.stderr.decode("utf-8", errors="replace").strip()
            sys.exit(f"ERROR: PostgreSQL import failed (rolled back):\n{err}")


def inspect_target_db(
    client: PsqlClient,
) -> Tuple[int, Set[str], Dict[str, int], Dict[str, int]]:
    has_mig = client.query_scalar(
        "SELECT CASE WHEN to_regclass('public.schema_migrations') IS NULL "
        "THEN '0' ELSE '1' END;"
    )
    if has_mig != "1":
        sys.exit(
            "ERROR: Target database does not have REartex tables yet "
            "(missing `schema_migrations`). Start REartex once to initialize "
            "the schema, then re-run this script."
        )
    max_mig = int(
        client.query_scalar("SELECT COALESCE(MAX(version), 0) FROM schema_migrations;")
        or "0"
    )
    names_raw = client.query_json(
        "SELECT COALESCE(json_agg(name), '[]'::json) "
        "FROM tasks WHERE deleted_at IS NULL;"
    )
    existing_names = set(names_raw or [])
    arts_raw = client.query_json(
        "SELECT COALESCE(json_object_agg(sha256, id), '{}'::json) FROM re_artifacts;"
    )
    existing_arts = {str(k): int(v) for k, v in (arts_raw or {}).items()}

    max_parts = [
        f"'{t}', COALESCE((SELECT MAX(id) FROM \"{t}\"), 0)" for t in SERIAL_TABLES
    ]
    max_raw = client.query_json(f"SELECT json_build_object({', '.join(max_parts)});")
    max_ids = {str(k): int(v) for k, v in (max_raw or {}).items()}
    return max_mig, existing_names, existing_arts, max_ids


def remap_ref_str(text: str, maps: Dict[str, Dict[int, int]]) -> str:
    if ":" not in text:
        return text

    def repl(match: re.Match) -> str:
        kind = match.group(1)
        old_num = int(match.group(2))
        if kind in ("fact", "node", "intent", "goal"):
            new_num = maps["node"].get(old_num)
        elif kind == "finding":
            new_num = maps["finding"].get(old_num)
        elif kind == "src":
            new_num = maps["src"].get(old_num)
        elif kind == "claim":
            new_num = maps["claim"].get(old_num)
        elif kind == "poc":
            new_num = maps["poc"].get(old_num)
        elif kind in ("art", "artifact"):
            new_num = maps["art"].get(old_num)
        else:
            new_num = None
        return f"{kind}:{new_num}" if new_num is not None else match.group(0)

    return REF_RE.sub(repl, text)


def remap_json(obj: Any, maps: Dict[str, Dict[int, int]], remap_refs: bool = True) -> Any:
    if obj is None or isinstance(obj, (bool, int, float)):
        return obj
    if isinstance(obj, str):
        return remap_ref_str(obj, maps) if remap_refs else obj
    if isinstance(obj, list):
        return [remap_json(item, maps, remap_refs=remap_refs) for item in obj]
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            if isinstance(v, int) and not isinstance(v, bool):
                if k == "artifact_id" and v in maps["art"]:
                    out[k] = maps["art"][v]
                    continue
                if k == "symbol_id" and v in maps["sym"]:
                    out[k] = maps["sym"][v]
                    continue
                if k == "finding_id" and v in maps["finding"]:
                    out[k] = maps["finding"][v]
                    continue
                if k in ("node_id", "fact_id", "intent_id", "goal_id") and v in maps["node"]:
                    out[k] = maps["node"][v]
                    continue
                if k in ("source_id", "cited_source_id") and v in maps["src"]:
                    out[k] = maps["src"][v]
                    continue
                if k == "claim_id" and v in maps["claim"]:
                    out[k] = maps["claim"][v]
                    continue
                if k == "poc_id" and v in maps["poc"]:
                    out[k] = maps["poc"][v]
                    continue
                if k == "task_id" and v in maps["task"]:
                    out[k] = maps["task"][v]
                    continue
            out[k] = remap_json(v, maps, remap_refs=remap_refs)
        return out
    return obj


def symbol_fk_value(
    bundle_sym_id: Optional[int],
    bundle_art_id: Optional[int],
    sym_map: Dict[int, int],
    art_map: Dict[int, int],
    reused_arts: Set[int],
    sym_by_id: Dict[int, Dict[str, Any]],
) -> Any:
    if bundle_sym_id is None:
        return None
    if bundle_sym_id in sym_map:
        return sym_map[bundle_sym_id]
    # Symbol belonged to an existing reused artifact; resolve by (artifact_id, va)
    srow = sym_by_id.get(bundle_sym_id)
    aid = bundle_art_id if bundle_art_id is not None else (srow["artifact_id"] if srow else None)
    if srow is not None and aid in reused_arts and aid in art_map and srow.get("va") is not None:
        new_aid = art_map[aid]
        va = int(srow["va"])
        return RawSQL(
            f"(SELECT id FROM re_symbols WHERE artifact_id = {new_aid} "
            f"AND va = {va} ORDER BY id LIMIT 1)"
        )
    return None


def build_sql(
    bundle: Dict[str, Any],
    existing_names: Set[str],
    existing_arts_by_sha: Dict[str, int],
    max_ids: Dict[str, int],
) -> Tuple[str, Dict[int, int], List[str], Dict[str, int]]:
    tables = bundle["tables"]
    all_tasks = tables["tasks"]

    active_tasks: List[Dict[str, Any]] = []
    skipped_names: List[str] = []
    for t in all_tasks:
        if t["name"] in existing_names:
            skipped_names.append(t["name"])
        else:
            active_tasks.append(t)

    if not active_tasks:
        return "", {}, skipped_names, {}

    active_tids = {int(t["id"]) for t in active_tasks}
    active_eids = {int(t["exploration_id"]) for t in active_tasks}

    # Filter child rows for active tasks
    exps = [r for r in tables["explorations"] if int(r["id"]) in active_eids]
    nodes = [r for r in tables["exploration_nodes"] if int(r["exploration_id"]) in active_eids]
    edges = [r for r in tables["exploration_edges"] if int(r["exploration_id"]) in active_eids]
    findings = [r for r in tables["findings"] if r.get("task_id") in active_tids]
    active_fids = {int(f["id"]) for f in findings}
    bindings = [r for r in tables["finding_artifact_bindings"] if int(r["finding_id"]) in active_fids]
    task_arts = [r for r in tables["task_artifacts"] if int(r["task_id"]) in active_tids]
    analysis_recs = [r for r in tables["re_analysis_records"] if r.get("task_id") in active_tids]
    annotations = [r for r in tables["re_annotations"] if int(r["task_id"]) in active_tids]
    overrides = [r for r in tables["re_task_symbol_overrides"] if int(r["task_id"]) in active_tids]
    flows = [r for r in tables["re_flow_graphs"] if int(r["task_id"]) in active_tids]
    rflows = [r for r in tables["re_report_flow_graphs"] if int(r["task_id"]) in active_tids]
    pocs = [r for r in tables["re_poc_media"] if int(r["task_id"]) in active_tids]
    iocs = [r for r in tables["re_iocs"] if int(r["task_id"]) in active_tids]
    c2s = [r for r in tables["re_c2_commands"] if int(r["task_id"]) in active_tids]
    sources = [r for r in tables["re_intel_sources"] if int(r["task_id"]) in active_tids]
    claims = [r for r in tables["re_intel_claims"] if int(r["task_id"]) in active_tids]
    reports = [r for r in tables["re_client_reports"] if int(r["task_id"]) in active_tids]

    # Collect all bundle artifact IDs referenced by active tasks
    needed_aids: Set[int] = set()
    for r in task_arts:
        needed_aids.add(int(r["artifact_id"]))
        if r.get("parent_artifact_id") is not None:
            needed_aids.add(int(r["parent_artifact_id"]))
    for coll in (analysis_recs, annotations, overrides, bindings, pocs, iocs, c2s):
        for r in coll:
            if r.get("artifact_id") is not None:
                needed_aids.add(int(r["artifact_id"]))

    # Allocate fresh IDs above current MAX(id)
    def alloc_map(rows: List[Dict[str, Any]], table: str) -> Dict[int, int]:
        base = int(max_ids.get(table, 0))
        return {int(r["id"]): base + idx for idx, r in enumerate(rows, 1)}

    exp_map = alloc_map(exps, "explorations")
    task_map = alloc_map(active_tasks, "tasks")
    node_map = alloc_map(nodes, "exploration_nodes")
    finding_map = alloc_map(findings, "findings")
    binding_map = alloc_map(bindings, "finding_artifact_bindings")
    ar_map = alloc_map(analysis_recs, "re_analysis_records")
    ann_map = alloc_map(annotations, "re_annotations")
    poc_map = alloc_map(pocs, "re_poc_media")
    ioc_map = alloc_map(iocs, "re_iocs")
    c2_map = alloc_map(c2s, "re_c2_commands")
    src_map = alloc_map(sources, "re_intel_sources")
    claim_map = alloc_map(claims, "re_intel_claims")

    # Reuse existing artifacts by sha256; allocate IDs for new ones
    art_map: Dict[int, int] = {}
    reused_arts: Set[int] = set()
    new_arts: List[Dict[str, Any]] = []
    art_cursor = int(max_ids.get("re_artifacts", 0))
    for a in tables["re_artifacts"]:
        aid = int(a["id"])
        if aid not in needed_aids:
            continue
        sha = str(a["sha256"])
        if sha in existing_arts_by_sha:
            art_map[aid] = existing_arts_by_sha[sha]
            reused_arts.add(aid)
        else:
            art_cursor += 1
            art_map[aid] = art_cursor
            new_arts.append(a)

    all_syms = tables["re_symbols"]
    sym_by_id = {int(s["id"]): s for s in all_syms}
    new_art_ids = {int(a["id"]) for a in new_arts}
    new_syms = [s for s in all_syms if int(s["artifact_id"]) in new_art_ids]
    sym_map = alloc_map(new_syms, "re_symbols")

    maps = {
        "exp": exp_map,
        "task": task_map,
        "node": node_map,
        "finding": finding_map,
        "art": art_map,
        "sym": sym_map,
        "poc": poc_map,
        "src": src_map,
        "claim": claim_map,
    }

    lines: List[str] = [
        "-- Generated by REartex examples/showcase/load_showcase.py",
        "SET client_encoding = 'UTF8';",
        "SET standard_conforming_strings = on;",
        "BEGIN;",
    ]

    # 1. explorations
    cols_exp = [
        ("id", "int"), ("description", "text"), ("goal", "text"),
        ("status", "text"), ("created_at", "timestamptz"),
        ("updated_at", "timestamptz"), ("round_no", "int"),
    ]
    for r in exps:
        lines.append(make_insert("explorations", cols_exp, [
            exp_map[int(r["id"])], r.get("description"), r["goal"],
            r["status"], r["created_at"], r["updated_at"], r["round_no"],
        ]))

    # 2. tasks
    cols_task = [
        ("id", "int"), ("name", "text"), ("description", "text"),
        ("goal", "text"), ("exploration_id", "int"), ("status", "text"),
        ("paused", "bool"), ("queued", "bool"), ("queue_mode", "text"),
        ("llm_chain_revision", "int"), ("llm_rotate", "bool"),
        ("timeout_seconds", "int"), ("plan_heartbeat_seconds", "int"),
        ("plan_quiet_mode", "bool"), ("coverage_enabled", "bool"),
        ("completed_at", "timestamptz"), ("created_at", "timestamptz"),
        ("updated_at", "timestamptz"), ("target_gate", "bool"),
        ("end_reason", "text"), ("domain", "text"), ("re_profile", "jsonb"),
    ]
    for r in active_tasks:
        lines.append(make_insert("tasks", cols_task, [
            task_map[int(r["id"])], r["name"], r["description"],
            r["goal"], exp_map[int(r["exploration_id"])], r["status"],
            r["paused"], r["queued"], r["queue_mode"],
            r["llm_chain_revision"], r["llm_rotate"],
            r["timeout_seconds"], r["plan_heartbeat_seconds"],
            r["plan_quiet_mode"], r["coverage_enabled"],
            r.get("completed_at"), r["created_at"], r["updated_at"],
            r["target_gate"], r.get("end_reason") or "", r["domain"],
            r.get("re_profile") or {},
        ]))

    # 3. exploration_nodes
    cols_node = [
        ("id", "int"), ("exploration_id", "int"), ("kind", "text"),
        ("payload", "jsonb"), ("priority", "int"), ("state", "text"),
        ("origin", "text"), ("owner", "text"), ("blocked_reason", "text"),
        ("delete_reason", "text"), ("created_at", "timestamptz"),
        ("updated_at", "timestamptz"), ("completed_at", "timestamptz"),
        ("content_version", "int"), ("cold_since_round", "int"),
    ]
    for r in nodes:
        lines.append(make_insert("exploration_nodes", cols_node, [
            node_map[int(r["id"])], exp_map[int(r["exploration_id"])],
            r["kind"], remap_json(r["payload"], maps), r["priority"],
            r["state"], r.get("origin"), r.get("owner"),
            r.get("blocked_reason"), r.get("delete_reason"),
            r["created_at"], r["updated_at"], r.get("completed_at"),
            r["content_version"], r.get("cold_since_round"),
        ]))

    # 4. exploration_edges
    cols_edge = [
        ("exploration_id", "int"), ("src_id", "int"), ("dst_id", "int"),
        ("rel", "text"), ("created_at", "timestamptz"),
    ]
    for r in edges:
        sid = int(r["src_id"])
        did = int(r["dst_id"])
        if sid in node_map and did in node_map:
            lines.append(make_insert("exploration_edges", cols_edge, [
                exp_map[int(r["exploration_id"])], node_map[sid],
                node_map[did], r["rel"], r["created_at"],
            ]))

    # 5. re_artifacts (new only)
    cols_art = [
        ("id", "int"), ("sha256", "text"), ("size", "int"),
        ("filename", "text"), ("format", "text"), ("arch", "text"),
        ("endianness", "text"), ("bits", "int"), ("hashes", "jsonb"),
        ("metadata", "jsonb"), ("address_map", "jsonb"),
        ("created_at", "timestamptz"),
    ]
    for r in new_arts:
        lines.append(make_insert("re_artifacts", cols_art, [
            art_map[int(r["id"])], r["sha256"], r["size"],
            r["filename"], r["format"], r["arch"],
            r["endianness"], r["bits"], r.get("hashes") or {},
            r.get("metadata") or {}, r.get("address_map") or {},
            r["created_at"],
        ]))

    # 6. task_artifacts
    cols_ta = [
        ("task_id", "int"), ("artifact_id", "int"), ("role", "text"),
        ("provenance", "text"), ("parent_artifact_id", "int"),
        ("created_at", "timestamptz"),
    ]
    for r in task_arts:
        paid = r.get("parent_artifact_id")
        lines.append(make_insert("task_artifacts", cols_ta, [
            task_map[int(r["task_id"])], art_map[int(r["artifact_id"])],
            r["role"], r.get("provenance") or "",
            art_map.get(int(paid)) if paid is not None else None,
            r["created_at"],
        ]))

    # 7. re_analysis_records
    cols_ar = [
        ("id", "int"), ("task_id", "int"), ("artifact_id", "int"),
        ("provider", "text"), ("provider_version", "text"),
        ("analyst", "text"), ("sharing_notice", "text"),
        ("summary", "jsonb"), ("created_at", "timestamptz"),
    ]
    for r in analysis_recs:
        tid = r.get("task_id")
        lines.append(make_insert("re_analysis_records", cols_ar, [
            ar_map[int(r["id"])],
            task_map[int(tid)] if tid is not None else None,
            art_map[int(r["artifact_id"])], r["provider"],
            r["provider_version"], r.get("analyst") or "",
            r.get("sharing_notice") or "",
            remap_json(r.get("summary") or {}, maps),
            r["created_at"],
        ]))

    # 8. re_symbols (only for newly inserted artifacts)
    cols_sym = [
        ("id", "int"), ("artifact_id", "int"), ("analysis_id", "int"),
        ("kind", "text"), ("name", "text"), ("demangled_name", "text"),
        ("section", "text"), ("va", "int"), ("rva", "int"),
        ("file_offset", "int"), ("size", "int"), ("pseudocode", "text"),
        ("disasm", "text"), ("signature", "text"), ("confidence", "text"),
        ("source", "text"), ("attrs", "jsonb"), ("created_at", "timestamptz"),
    ]
    for r in new_syms:
        anid = r.get("analysis_id")
        lines.append(make_insert("re_symbols", cols_sym, [
            sym_map[int(r["id"])], art_map[int(r["artifact_id"])],
            ar_map.get(int(anid)) if anid is not None else None,
            r["kind"], r["name"], r.get("demangled_name") or "",
            r.get("section") or "", r.get("va"), r.get("rva"),
            r.get("file_offset"), r["size"], r.get("pseudocode") or "",
            r.get("disasm") or "", r.get("signature") or "",
            r.get("confidence") or "", r.get("source") or "",
            r.get("attrs") or {}, r["created_at"],
        ]))

    # 9. re_task_symbol_overrides
    cols_ov = [
        ("task_id", "int"), ("artifact_id", "int"), ("va", "int"),
        ("kind", "text"), ("name", "text"), ("demangled_name", "text"),
        ("section", "text"), ("rva", "int"), ("file_offset", "int"),
        ("size", "int"), ("pseudocode", "text"), ("disasm", "text"),
        ("signature", "text"), ("confidence", "text"), ("source", "text"),
        ("updated_at", "timestamptz"),
    ]
    for r in overrides:
        lines.append(make_insert("re_task_symbol_overrides", cols_ov, [
            task_map[int(r["task_id"])], art_map[int(r["artifact_id"])],
            r["va"], r["kind"], r["name"], r.get("demangled_name") or "",
            r.get("section") or "", r.get("rva"), r.get("file_offset"),
            r["size"], r.get("pseudocode") or "", r.get("disasm") or "",
            r.get("signature") or "", r.get("confidence") or "",
            r.get("source") or "", r["updated_at"],
        ]))

    # 10. re_annotations
    cols_ann = [
        ("id", "int"), ("task_id", "int"), ("artifact_id", "int"),
        ("symbol_id", "int"), ("va", "int"), ("rva", "int"),
        ("file_offset", "int"), ("renamed_to", "text"), ("label", "text"),
        ("comment", "text"), ("status", "text"), ("evidence_ref", "text"),
        ("author", "text"), ("created_at", "timestamptz"),
        ("updated_at", "timestamptz"),
    ]
    for r in annotations:
        aid = int(r["artifact_id"])
        sid_val = symbol_fk_value(
            r.get("symbol_id"), aid, sym_map, art_map, reused_arts, sym_by_id
        )
        lines.append(make_insert("re_annotations", cols_ann, [
            ann_map[int(r["id"])], task_map[int(r["task_id"])], art_map[aid],
            sid_val, r.get("va"), r.get("rva"), r.get("file_offset"),
            r.get("renamed_to") or "", r.get("label") or "",
            remap_ref_str(r.get("comment") or "", maps), r["status"],
            remap_ref_str(r.get("evidence_ref") or "", maps),
            r.get("author") or "analyst", r["created_at"], r["updated_at"],
        ]))

    # 11. findings
    cols_find = [
        ("id", "int"), ("task_id", "int"), ("node_id", "int"),
        ("vulnclass", "text"), ("name", "text"), ("severity", "text"),
        ("summary", "text"), ("evidence", "text"), ("worker", "text"),
        ("asset_ids", "jsonb"), ("status", "text"), ("report", "text"),
        ("created_at", "timestamptz"), ("evidence_version", "int"),
        ("report_evidence_version", "int"), ("poe_level", "int"),
        ("verification_status", "text"), ("verification_note", "text"),
        ("counterevidence", "text"), ("confidence_rationale", "text"),
        ("report_state", "text"),
    ]
    for r in findings:
        nid = r.get("node_id")
        lines.append(make_insert("findings", cols_find, [
            finding_map[int(r["id"])], task_map[int(r["task_id"])],
            node_map.get(int(nid)) if nid is not None else None,
            r["vulnclass"], r["name"], r["severity"],
            remap_ref_str(r.get("summary") or "", maps),
            remap_ref_str(r.get("evidence") or "", maps),
            r.get("worker") or "analyst", [], r["status"],
            remap_ref_str(r.get("report") or "", maps),
            r["created_at"], r["evidence_version"],
            r["report_evidence_version"], r["poe_level"],
            r["verification_status"],
            remap_ref_str(r.get("verification_note") or "", maps),
            remap_ref_str(r.get("counterevidence") or "", maps),
            remap_ref_str(r.get("confidence_rationale") or "", maps),
            r["report_state"],
        ]))

    # 12. finding_artifact_bindings
    cols_bind = [
        ("id", "int"), ("finding_id", "int"), ("artifact_id", "int"),
        ("role", "text"), ("symbol_name", "text"), ("va", "int"),
        ("rva", "int"), ("file_offset", "int"), ("byte_len", "int"),
        ("excerpt", "text"), ("provider", "text"), ("note", "text"),
        ("position", "int"), ("created_at", "timestamptz"),
    ]
    for r in bindings:
        lines.append(make_insert("finding_artifact_bindings", cols_bind, [
            binding_map[int(r["id"])], finding_map[int(r["finding_id"])],
            art_map[int(r["artifact_id"])], r["role"],
            r.get("symbol_name") or "", r.get("va"), r.get("rva"),
            r.get("file_offset"), r["byte_len"], r.get("excerpt") or "",
            r.get("provider") or "",
            remap_ref_str(r.get("note") or "", maps),
            r["position"], r["created_at"],
        ]))

    # 13. re_flow_graphs
    cols_fg = [
        ("task_id", "int"), ("title", "text"), ("layout", "text"),
        ("graph_json", "jsonb"), ("svg_cache", "text"),
        ("updated_at", "timestamptz"),
    ]
    for r in flows:
        lines.append(make_insert("re_flow_graphs", cols_fg, [
            task_map[int(r["task_id"])], r.get("title") or "",
            r.get("layout") or "", remap_json(r.get("graph_json") or {}, maps),
            remap_ref_str(r.get("svg_cache") or "", maps), r["updated_at"],
        ]))

    # 14. re_report_flow_graphs
    cols_rfg = [
        ("task_id", "int"), ("title", "text"), ("layout", "text"),
        ("graph_json", "jsonb"), ("svg_cache", "text"),
        ("source_execution_hash", "text"), ("seeded_at", "timestamptz"),
        ("updated_by", "text"), ("updated_at", "timestamptz"),
    ]
    for r in rflows:
        lines.append(make_insert("re_report_flow_graphs", cols_rfg, [
            task_map[int(r["task_id"])], r.get("title") or "",
            r.get("layout") or "", remap_json(r.get("graph_json") or {}, maps),
            remap_ref_str(r.get("svg_cache") or "", maps),
            r.get("source_execution_hash") or "", r.get("seeded_at"),
            r.get("updated_by") or "analyst", r["updated_at"],
        ]))

    # 15. re_poc_media
    cols_poc = [
        ("id", "int"), ("task_id", "int"), ("artifact_id", "int"),
        ("symbol_id", "int"), ("va", "int"), ("title", "text"),
        ("behavior_group", "text"), ("source_tool", "text"),
        ("description", "text"), ("deobfuscated", "bool"),
        ("filename", "text"), ("mime_type", "text"), ("width", "int"),
        ("height", "int"), ("evidence_ref", "text"),
        ("created_at", "timestamptz"), ("client_approved", "bool"),
    ]
    for r in pocs:
        aid = r.get("artifact_id")
        sid_val = symbol_fk_value(
            r.get("symbol_id"),
            int(aid) if aid is not None else None,
            sym_map, art_map, reused_arts, sym_by_id,
        )
        lines.append(make_insert("re_poc_media", cols_poc, [
            poc_map[int(r["id"])], task_map[int(r["task_id"])],
            art_map.get(int(aid)) if aid is not None else None,
            sid_val, r.get("va"), r.get("title") or "",
            r.get("behavior_group") or "", r.get("source_tool") or "",
            remap_ref_str(r.get("description") or "", maps),
            r["deobfuscated"], r["filename"], r["mime_type"],
            r["width"], r["height"],
            remap_ref_str(r.get("evidence_ref") or "", maps),
            r["created_at"], r["client_approved"],
        ]))

    # 16. re_iocs
    cols_ioc = [
        ("id", "int"), ("task_id", "int"), ("artifact_id", "int"),
        ("kind", "text"), ("value", "text"), ("defanged", "text"),
        ("stage", "text"), ("role", "text"), ("condition", "text"),
        ("evidence_ref", "text"), ("verified", "bool"),
        ("created_at", "timestamptz"), ("updated_at", "timestamptz"),
        ("verified_at", "timestamptz"), ("verified_by", "text"),
        ("verification_scope", "text"), ("review_reason", "text"),
        ("history_json", "jsonb"),
    ]
    for r in iocs:
        aid = r.get("artifact_id")
        lines.append(make_insert("re_iocs", cols_ioc, [
            ioc_map[int(r["id"])], task_map[int(r["task_id"])],
            art_map.get(int(aid)) if aid is not None else None,
            r["kind"], r.get("value") or "", r.get("defanged") or "",
            r.get("stage") or "", r.get("role") or "",
            r.get("condition") or "",
            remap_ref_str(r.get("evidence_ref") or "", maps),
            r["verified"], r["created_at"], r["updated_at"],
            r.get("verified_at"), r.get("verified_by") or "",
            r.get("verification_scope") or "", r.get("review_reason") or "",
            remap_json(r.get("history_json") or [], maps),
        ]))

    # 17. re_c2_commands
    cols_c2 = [
        ("id", "int"), ("task_id", "int"), ("artifact_id", "int"),
        ("command_name", "text"), ("direction", "text"),
        ("behavior", "text"), ("conditions", "text"),
        ("handler_va", "int"), ("symbol_name", "text"),
        ("evidence_ref", "text"), ("created_at", "timestamptz"),
    ]
    for r in c2s:
        aid = r.get("artifact_id")
        lines.append(make_insert("re_c2_commands", cols_c2, [
            c2_map[int(r["id"])], task_map[int(r["task_id"])],
            art_map.get(int(aid)) if aid is not None else None,
            r["command_name"], r["direction"],
            remap_ref_str(r.get("behavior") or "", maps),
            remap_ref_str(r.get("conditions") or "", maps),
            r.get("handler_va"), r.get("symbol_name") or "",
            remap_ref_str(r.get("evidence_ref") or "", maps),
            r["created_at"],
        ]))

    # 18. re_intel_sources (two-pass for self-FK cited_source_id)
    cols_src = [
        ("id", "int"), ("task_id", "int"), ("title", "text"),
        ("publisher", "text"), ("url", "text"), ("published_at", "text"),
        ("updated_at_src", "text"), ("accessed_at", "text"),
        ("origin_type", "text"), ("cited_source_id", "int"),
        ("cited_source_ref", "text"), ("access_status", "text"),
        ("scope_note", "text"), ("created_at", "timestamptz"),
        ("updated_at", "timestamptz"),
    ]
    src_self_links: List[Tuple[int, int]] = []
    for r in sources:
        new_sid = src_map[int(r["id"])]
        csid = r.get("cited_source_id")
        if csid is not None and int(csid) in src_map:
            src_self_links.append((new_sid, src_map[int(csid)]))
        lines.append(make_insert("re_intel_sources", cols_src, [
            new_sid, task_map[int(r["task_id"])], r.get("title") or "",
            r.get("publisher") or "", r.get("url") or "",
            r.get("published_at") or "", r.get("updated_at_src") or "",
            r.get("accessed_at") or "", r["origin_type"], None,
            r.get("cited_source_ref") or "", r["access_status"],
            remap_ref_str(r.get("scope_note") or "", maps),
            r["created_at"], r["updated_at"],
        ]))
    for new_sid, new_csid in src_self_links:
        lines.append(
            f"UPDATE re_intel_sources SET cited_source_id = {new_csid} "
            f"WHERE id = {new_sid};"
        )

    # 19. re_intel_claims
    cols_claim = [
        ("id", "int"), ("task_id", "int"), ("statement", "text"),
        ("subject", "text"), ("timeframe", "text"), ("scope", "text"),
        ("confidence", "text"), ("rationale", "text"),
        ("revision_trigger", "text"), ("category", "text"),
        ("evidence_links", "jsonb"), ("created_at", "timestamptz"),
        ("updated_at", "timestamptz"),
    ]
    for r in claims:
        lines.append(make_insert("re_intel_claims", cols_claim, [
            claim_map[int(r["id"])], task_map[int(r["task_id"])],
            remap_ref_str(r.get("statement") or "", maps),
            r.get("subject") or "", r.get("timeframe") or "",
            r.get("scope") or "", r["confidence"],
            remap_ref_str(r.get("rationale") or "", maps),
            r.get("revision_trigger") or "", r.get("category") or "",
            remap_json(r.get("evidence_links") or [], maps),
            r["created_at"], r["updated_at"],
        ]))

    # 20. re_client_reports
    cols_rep = [
        ("task_id", "int"), ("language", "text"), ("title", "text"),
        ("markdown", "text"), ("updated_by", "text"),
        ("updated_at", "timestamptz"), ("approved_assets", "jsonb"),
    ]
    for r in reports:
        lines.append(make_insert("re_client_reports", cols_rep, [
            task_map[int(r["task_id"])], r["language"], r.get("title") or "",
            r.get("markdown") or "", r.get("updated_by") or "analyst",
            r["updated_at"], r.get("approved_assets") or {},
        ]))

    # Reset all serial sequences
    for tbl in SERIAL_TABLES:
        lines.append(
            f"SELECT setval(pg_get_serial_sequence('{tbl}', 'id'), "
            f"GREATEST(COALESCE((SELECT MAX(id) FROM \"{tbl}\"), 1), 1), "
            f"(SELECT COUNT(*) > 0 FROM \"{tbl}\"));"
        )

    lines.append("COMMIT;")
    counts = {
        "tasks": len(active_tasks),
        "artifacts_new": len(new_arts),
        "artifacts_reused": len(reused_arts),
        "symbols": len(new_syms),
        "overrides": len(overrides),
        "annotations": len(annotations),
        "findings": len(findings),
        "pocs": len(pocs),
        "iocs": len(iocs),
        "c2s": len(c2s),
        "sources": len(sources),
        "claims": len(claims),
        "reports": len(reports),
    }
    return "\n".join(lines) + "\n", task_map, skipped_names, counts


def copy_pocs(
    pocs_dir: Path, data_dir: Path, task_map: Dict[int, int]
) -> Tuple[int, int]:
    copied = 0
    skipped = 0
    for bundle_tid, new_tid in sorted(task_map.items()):
        src_dir = pocs_dir / f"task_{bundle_tid}"
        if not src_dir.is_dir():
            continue
        dst_dir = data_dir / "tasks" / f"task_{new_tid}" / "pocs"
        dst_dir.mkdir(parents=True, exist_ok=True)
        for png in sorted(src_dir.glob("*.png")):
            dst = dst_dir / png.name
            if dst.exists():
                skipped += 1
                continue
            shutil.copy2(png, dst)
            copied += 1
    return copied, skipped


def parse_args() -> argparse.Namespace:
    script_dir = Path(__file__).resolve().parent
    ap = argparse.ArgumentParser(
        description="Import sanitized REartex showcase tasks into PostgreSQL."
    )
    ap.add_argument(
        "--bundle",
        default=str(script_dir / "showcase_tasks.json.gz"),
        help="Path to showcase_tasks.json.gz (default: sibling file).",
    )
    ap.add_argument(
        "--pocs-dir",
        default=str(script_dir / "pocs"),
        help="Path to PoC PNG directory (default: sibling pocs/).",
    )
    ap.add_argument(
        "--config",
        default=None,
        help="Path to REartex config.json (auto-detected if omitted).",
    )
    ap.add_argument("--host", default=None, help="PostgreSQL host.")
    ap.add_argument("--port", type=int, default=None, help="PostgreSQL port.")
    ap.add_argument("--user", default=None, help="PostgreSQL user.")
    ap.add_argument("--password", default=None, help="PostgreSQL password (or PGPASSWORD).")
    ap.add_argument("--dbname", default=None, help="PostgreSQL database name.")
    ap.add_argument("--sslmode", default=None, help="PostgreSQL sslmode.")
    ap.add_argument(
        "--data-dir",
        default=None,
        help="REartex data directory for PoC PNGs (default: <config_dir>/data or ./data).",
    )
    ap.add_argument("--psql", default=None, help="Path to psql executable.")
    ap.add_argument(
        "--dry-run",
        action="store_true",
        help="Show plan without modifying the database or copying PNGs.",
    )
    ap.add_argument(
        "--sql-out",
        default=None,
        help="Write the generated transactional SQL script to this path.",
    )
    ap.add_argument(
        "--assume-empty",
        action="store_true",
        help="With --dry-run --sql-out, generate SQL assuming an empty DB without connecting.",
    )
    return ap.parse_args()


def main() -> None:
    args = parse_args()
    script_dir = Path(__file__).resolve().parent
    bundle_path = Path(args.bundle)
    if not bundle_path.is_file():
        sys.exit(f"ERROR: bundle file not found: {bundle_path}")
    pocs_dir = Path(args.pocs_dir)

    with gzip.open(bundle_path, "rb") as fh:
        bundle = json.loads(fh.read().decode("utf-8"))
    if bundle.get("format_version") != 1:
        sys.exit(f"ERROR: unsupported bundle format_version: {bundle.get('format_version')}")
    min_mig = int(bundle.get("min_schema_migration") or 25)

    cfg_path = find_config(args.config, script_dir)
    cfg = load_config_dict(cfg_path)
    db_cfg = cfg.get("database") if isinstance(cfg.get("database"), dict) else {}

    host = args.host or os.environ.get("PGHOST") or db_cfg.get("host") or "127.0.0.1"
    port = int(args.port or os.environ.get("PGPORT") or db_cfg.get("port") or 5432)
    user = args.user or os.environ.get("PGUSER") or db_cfg.get("user") or "artex"
    dbname = (
        args.dbname
        or os.environ.get("PGDATABASE")
        or db_cfg.get("dbname")
        or db_cfg.get("name")
        or "artex"
    )
    password = (
        args.password
        if args.password is not None
        else os.environ.get("PGPASSWORD", str(db_cfg.get("password") or ""))
    )
    sslmode = (
        args.sslmode
        or os.environ.get("PGSSLMODE")
        or str(db_cfg.get("sslmode") or "")
    )

    if args.data_dir:
        data_dir = Path(args.data_dir)
    elif isinstance(cfg.get("data_dir"), str) and cfg["data_dir"]:
        data_dir = Path(cfg["data_dir"])
    elif isinstance(cfg.get("server"), dict) and cfg["server"].get("data_dir"):
        data_dir = Path(cfg["server"]["data_dir"])
    elif cfg_path is not None:
        data_dir = cfg_path.parent / "data"
    else:
        data_dir = Path.cwd() / "data"

    if args.assume_empty and not (args.dry_run and args.sql_out):
        sys.exit("ERROR: --assume-empty requires both --dry-run and --sql-out.")

    client: Optional[PsqlClient] = None
    if args.assume_empty:
        existing_names: Set[str] = set()
        existing_arts: Dict[str, int] = {}
        max_ids: Dict[str, int] = {}
        print("Mode: --assume-empty (offline SQL generation, no DB connection).")
    else:
        psql_bin = find_psql(args.psql)
        client = PsqlClient(psql_bin, host, port, user, dbname, password, sslmode)
        print(f"Connecting to PostgreSQL {user}@{host}:{port}/{dbname} ...")
        max_mig, existing_names, existing_arts, max_ids = inspect_target_db(client)
        if max_mig < min_mig:
            sys.exit(
                f"ERROR: Database schema migration is {max_mig}, but this showcase "
                f"bundle requires >= {min_mig}. Start REartex once to apply "
                f"migrations, then re-run."
            )

    sql_text, task_map, skipped_names, counts = build_sql(
        bundle, existing_names, existing_arts, max_ids
    )

    if skipped_names:
        print(f"Skipping {len(skipped_names)} already-present task(s):")
        for name in skipped_names:
            print(f"  - {name}")

    if not task_map:
        print("Nothing to import (all showcase tasks already exist).")
        return

    print(f"Planned import of {counts['tasks']} task(s):")
    tasks_by_bid = {int(t["id"]): t["name"] for t in bundle["tables"]["tasks"]}
    for bid, new_id in sorted(task_map.items()):
        print(f"  bundle #{bid:2d} -> DB task #{new_id:3d}  {tasks_by_bid[bid]}")
    print(
        f"Rows: artifacts(new={counts['artifacts_new']}, reused={counts['artifacts_reused']}), "
        f"symbols={counts['symbols']}, overrides={counts['overrides']}, "
        f"annotations={counts['annotations']}, findings={counts['findings']}, "
        f"pocs={counts['pocs']}, iocs={counts['iocs']}, c2s={counts['c2s']}, "
        f"sources={counts['sources']}, claims={counts['claims']}, reports={counts['reports']}"
    )

    if args.sql_out:
        out_path = Path(args.sql_out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with open(out_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(sql_text)
        print(f"Wrote SQL script: {out_path} ({len(sql_text.encode('utf-8')) / 1024:.1f} KB)")

    if args.dry_run:
        print(f"Dry run complete. PoC PNGs would be copied into: {data_dir / 'tasks'}")
        return

    assert client is not None
    print("Executing transactional SQL import ...")
    client.exec_sql(sql_text)
    copied, poc_skipped = copy_pocs(pocs_dir, data_dir, task_map)
    print(
        f"Done! Imported {counts['tasks']} task(s) and copied {copied} PoC PNG(s) "
        f"(skipped {poc_skipped} existing) into {data_dir / 'tasks'}."
    )


if __name__ == "__main__":
    main()
