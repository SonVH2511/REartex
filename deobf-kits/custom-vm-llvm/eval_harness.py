"""
eval_harness.py — Canonical Sound Evaluation, Reconciliation & Benchmark Integrity Core
for `deobf-kits/custom-vm-llvm/`.

Addresses P0.1, P0.2, P0.4, P1.1, P1.2 and evaluator regression suite R01–R15:
  1. Runtime-safe assertions (`require_check`) that NEVER disappear under `python -O`.
  2. Content-based `TestVector` fingerprinting (`vector_fingerprint`, `partition_seed_and_holdout`)
     so renaming a seed vector NEVER counts as an unseen holdout input (P0.4 / R06).
  3. Canonical status enums & records shared across `devirt_kit.py`, CLI, JSON manifests,
     and benchmarks (P0.2 / R04 / R05):
       - `OracleStatus`: PASSED | FAILED | NOT_RUN | INCONCLUSIVE
       - `OnDiskStatus`: PASSED | FAILED | NOT_RUN | NOT_APPLICABLE | PARTIAL
       - `RecoveryScope`: COMPLETE | PARTIAL | TRACE_ONLY | FAILED
       - `IndependenceStatus`: INDEPENDENT | SHARED_DATA_ONLY | DELEGATES_TO_ORIGINAL | UNKNOWN
  4. Exact per-function ID reconciliation (`reconcile_patch_verification`) detecting
     missing IDs, duplicate IDs, skipped functions from BOTH facade and `pe_devirt_patcher`,
     empty/skipped verification, and separating `file_written` from content verification (P0.1 / R01–R03).
  5. Artifact-independence audit (`audit_artifact_independence`, R10) detecting candidates
     that merely jump/call back into original protected code rather than recovering logic.
  6. Content-addressed cache validation (`compute_cache_key`, `load_validated_cache`,
     `save_validated_cache`, R14) rejecting stale caches on input/config/toolchain changes.
  7. Strict `SuiteRunner` & `EvaluatorIntegrityCheck` (P1.2 / R11 / R12 / R13 / R15) producing
     machine-readable per-case records, never printing `ALL PASS` when any required case is
     skipped/failed/timed out, refusing unreliable evaluators (planted-failure check), and
     separating controls (constant-return / native / packed-only) from devirt numerators.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from diff_oracle import BufferSpec, CodeImage, DiffReport, MaterializedVectorState, TestVector, materialize_vector_state


# ---------------------------------------------------------------------------
# 1. Runtime-safe Checks (Immune to `python -O`)
# ---------------------------------------------------------------------------

class CheckFailure(AssertionError):
    """Raised by `require_check` even when Python runs with `-O` / `__debug__ == False`."""


def require_check(condition: bool, message: Any = "Check failed") -> None:
    """Always-on verification check; NEVER stripped by `python -O`."""
    if not condition:
        raise CheckFailure(message if isinstance(message, str) else repr(message))


def runtime_assertions_enabled() -> bool:
    """Return True iff Python `assert` statements are active (`__debug__` is True)."""
    return bool(__debug__)


# ---------------------------------------------------------------------------
# 2. Canonical Status Constants (P0.1 / P0.2 / P1.1)
# ---------------------------------------------------------------------------

class OracleStatus:
    PASSED = "passed"
    PARTIAL = "partial"
    FAILED = "failed"
    NOT_RUN = "not_run"
    INCONCLUSIVE = "inconclusive"


class OnDiskStatus:
    PASSED = "passed"
    FAILED = "failed"
    NOT_RUN = "not_run"
    NOT_APPLICABLE = "not_applicable"
    PARTIAL = "partial"


class RecoveryScope:
    COMPLETE = "complete"
    PARTIAL = "partial"
    TRACE_ONLY = "trace_only"
    FAILED = "failed"


class UnsupportedImpact:
    NONE = "none"
    KNOWN_BENIGN = "known_benign"
    UNKNOWN = "unknown"
    BREAKING = "breaking"


class IndependenceStatus:
    INDEPENDENT = "independent"
    SHARED_DATA_ONLY = "shared_data_only"
    DELEGATES_TO_ORIGINAL = "delegates_to_original"
    UNKNOWN = "unknown"


class CaseStatus:
    PASS = "PASS"
    FAIL = "FAIL"
    SKIP = "SKIP"
    TIMEOUT = "TIMEOUT"
    ERROR = "ERROR"
    UNSUPPORTED = "UNSUPPORTED"
    INVALID_FIXTURE = "INVALID_FIXTURE"


class CaseRole:
    TARGET = "target"
    CONTROL_CONSTANT = "control_constant"
    CONTROL_NATIVE_OR_PACKED = "control_native_or_packed"


class HoldoutEvidenceLevel:
    """Distinguishes static initial-state dedup from dynamic read-before-write observed dedup."""
    DYNAMIC_OBSERVED = "dynamic_observed"
    STATIC_ONLY = "static_only"
    INCOMPLETE = "incomplete"


# ---------------------------------------------------------------------------
# 3. P0.4 — Materialized Execution-State & Effective Observed-Input Fingerprinting
# ---------------------------------------------------------------------------

def _hash_canonical_payload(payload: Dict[str, Any]) -> str:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def vector_fingerprint(tv: TestVector, env_tag: str = "", abi: str = "win64") -> str:
    """
    Compute a deterministic SHA-256 fingerprint of a `TestVector`'s exact
    **materialized Unicorn execution state** (`materialize_vector_state`),
    eliminating representation mismatches:
      - `BufferSpec(b"abc", addr=None)` and `BufferSpec(b"abc", addr=0x60000000)`
        materialize to the exact same `(arg_vals, mem_regions)` -> SAME fingerprint.
      - Aliasing `args=["b", "b"]` -> `arg_vals=(0x60000000, 0x60000000)` vs distinct
        `args=["b1", "b2"]` -> `arg_vals=(0x60000000, 0x60001000)` -> DIFFERENT fingerprints.
      - `tv.name`, `tv.watch_addrs`, and arbitrary `tv.buffers` key names are ignored.
    """
    mat = materialize_vector_state(tv, abi=abi)
    mem_norm = [
        [addr, len(blob), hashlib.sha256(blob).hexdigest()]
        for addr, blob in mat.mem_regions
    ]
    payload = {
        "abi": mat.abi,
        "arg_vals": list(mat.arg_vals),
        "mem_regions": mem_norm,
        "mock_overrides": list(mat.mock_override_keys),
        "env_tag": env_tag,
    }
    return _hash_canonical_payload(payload)


# A legacy spec has two fields. New observations also carry per-argument bit masks.
ArgMasks = Sequence[Tuple[int, int]]
SeedSpec = Tuple[Sequence[Tuple[int, int]], Sequence[int]] | Tuple[Sequence[Tuple[int, int]], Sequence[int], ArgMasks]


def effective_input_fingerprint(
    tv: TestVector,
    *,
    observed_mem_reads: Sequence[Tuple[int, int]] = (),
    observed_arg_indices: Optional[Sequence[int]] = None,
    observed_mock_events: Sequence[Tuple[Any, ...]] = (),
    abi: str = "win64",
    env_tag: str = "",
    allow_unobserved_arg_fallback: bool = False,
    observed_arg_masks: ArgMasks = (),
    base_mem_reader: Optional[Callable[[int, int], Optional[bytes]]] = None,
) -> str:
    """
    Compute the SHA-256 fingerprint of ONLY the inputs actually OBSERVED (read-before-write)
    during reference execution of `tv`:
      - Arguments restricted strictly to `observed_arg_indices`.
      - Refuses `observed_arg_indices=None` by default (`allow_unobserved_arg_fallback=False`)
        so incomplete/aborted argument tracking can NEVER silently degrade into an all-args
        fingerprint masquerading as complete effective dedup!
      - Materialized buffer/global memory restricted to ONLY bytes intersecting
        `observed_mem_reads` (bytes read before any write!).
      - Mock overrides restricted STRICTLY to `observed_mock_events` (per-vector overrides
        that were ACTUALLY INVOKED during execution — uncalled declared mocks NEVER alter
        the effective fingerprint!).
    """
    mat = materialize_vector_state(tv, abi=abi)
    if observed_arg_indices is None:
        if not allow_unobserved_arg_fallback:
            raise ValueError(
                "effective_input_fingerprint requires explicit observed_arg_indices "
                "(incomplete observation must fail closed rather than fall back to all args)"
            )
        eff_args = [[i, v] for i, v in enumerate(mat.arg_vals)]
    else:
        masks = dict(observed_arg_masks)
        eff_args = [
            [i, mat.arg_vals[i] & masks.get(i, -1)]
            for i in sorted(set(int(x) for x in observed_arg_indices if 0 <= int(x) < len(mat.arg_vals)))
        ]

    # Collect exact byte slices from `mat.mem_regions` covered by `observed_mem_reads`
    read_byte_addrs: Set[int] = set()
    for r_va, r_sz in observed_mem_reads:
        for off in range(max(0, int(r_sz))):
            read_byte_addrs.add(int(r_va) + off)

    eff_mem: List[List[Any]] = []
    if read_byte_addrs:
        if base_mem_reader is None:
            for base_va, blob in mat.mem_regions:
                end_va = base_va + len(blob)
                hit_addrs = sorted(a for a in read_byte_addrs if base_va <= a < end_va)
                if not hit_addrs:
                    continue
                # Group contiguous observed byte runs
                run_start = hit_addrs[0]
                run_prev = run_start
                for a in hit_addrs[1:]:
                    if a == run_prev + 1:
                        run_prev = a
                    else:
                        sl = blob[run_start - base_va : run_prev + 1 - base_va]
                        eff_mem.append([run_start, len(sl), hashlib.sha256(sl).hexdigest()])
                        run_start = a
                        run_prev = a
                sl = blob[run_start - base_va : run_prev + 1 - base_va]
                eff_mem.append([run_start, len(sl), hashlib.sha256(sl).hexdigest()])
        else:
            # Canonical byte resolution across `mat.mem_regions` (overrides) + `base_mem_reader`
            # (default PE image bytes) so vectors relying on default `.data` match identical
            # explicit `globals_init` overrides while staying distinct from differing values!
            sorted_addrs = sorted(read_byte_addrs)
            runs: List[Tuple[int, int]] = []
            rs = sorted_addrs[0]
            rp = rs
            for a in sorted_addrs[1:]:
                if a == rp + 1:
                    rp = a
                else:
                    runs.append((rs, rp + 1))
                    rs = a
                    rp = a
            runs.append((rs, rp + 1))
            for r_lo, r_hi in runs:
                sub_start: Optional[int] = None
                sub_buf = bytearray()
                base_slice = base_mem_reader(r_lo, r_hi - r_lo)
                for off_i, a in enumerate(range(r_lo, r_hi)):
                    b_val: Optional[int] = None
                    for base_va, blob in mat.mem_regions:
                        if base_va <= a < base_va + len(blob):
                            b_val = blob[a - base_va]
                            break
                    if b_val is None and base_slice is not None and off_i < len(base_slice):
                        b_val = base_slice[off_i]
                    if b_val is not None:
                        if sub_start is None:
                            sub_start = a
                        sub_buf.append(b_val)
                    elif sub_start is not None:
                        eff_mem.append([sub_start, len(sub_buf), hashlib.sha256(bytes(sub_buf)).hexdigest()])
                        sub_start = None
                        sub_buf.clear()
                if sub_start is not None:
                    eff_mem.append([sub_start, len(sub_buf), hashlib.sha256(bytes(sub_buf)).hexdigest()])

    norm_mock_events = [list(ev) for ev in observed_mock_events]
    payload = {
        "abi": mat.abi,
        "eff_args": eff_args,
        "eff_mem": eff_mem,
        "observed_mock_events": norm_mock_events,
        "env_tag": env_tag,
    }
    return _hash_canonical_payload(payload)


@dataclass
class VectorSplitAudit:
    regression_vectors: List[TestVector]
    unseen_holdout_vectors: List[TestVector]
    overlap_pairs: List[Tuple[str, str, str]]  # (seed_name, eval_name, fingerprint)
    duplicate_eval_pairs: List[Tuple[str, str, str]]  # (first_eval_name, dup_eval_name, fingerprint)
    effective_overlap_pairs: List[Tuple[str, str, str]] = field(default_factory=list)
    effective_duplicate_pairs: List[Tuple[str, str, str]] = field(default_factory=list)
    regression_indices: List[int] = field(default_factory=list)
    unseen_holdout_indices: List[int] = field(default_factory=list)
    unaudited_vectors: List[TestVector] = field(default_factory=list)
    unaudited_indices: List[int] = field(default_factory=list)
    regression_groups: List[List[int]] = field(default_factory=list)
    unseen_holdout_groups: List[List[int]] = field(default_factory=list)
    unaudited_groups: List[List[int]] = field(default_factory=list)
    evidence_level: str = HoldoutEvidenceLevel.STATIC_ONLY
    effective_dedup_complete: bool = False
    effective_audit_incomplete_reasons: List[str] = field(default_factory=list)

    @property
    def has_seed_overlap(self) -> bool:
        return len(self.overlap_pairs) > 0 or len(self.effective_overlap_pairs) > 0

    @property
    def warnings(self) -> List[str]:
        out: List[str] = []
        for s_nm, e_nm, fp in self.overlap_pairs:
            out.append(f"eval vector {e_nm!r} duplicates seed {s_nm!r} (fp={fp[:12]})")
        for s_nm, e_nm, fp in self.effective_overlap_pairs:
            out.append(f"eval vector {e_nm!r} has identical observed execution inputs to seed {s_nm!r} (eff_fp={fp[:12]})")
        for f_nm, d_nm, fp in self.duplicate_eval_pairs:
            out.append(f"eval vector {d_nm!r} duplicates earlier eval vector {f_nm!r} (fp={fp[:12]})")
        for f_nm, d_nm, fp in self.effective_duplicate_pairs:
            out.append(f"eval vector {d_nm!r} has identical observed execution inputs to earlier eval {f_nm!r} (eff_fp={fp[:12]})")
        for rsn in self.effective_audit_incomplete_reasons:
            out.append(f"effective_dedup_incomplete: {rsn}")
        return out

    def to_dict(self) -> Dict[str, Any]:
        return {
            "evidence_level": self.evidence_level,
            "regression_count": len(self.regression_vectors),
            "unseen_holdout_count": len(self.unseen_holdout_vectors),
            "unaudited_count": len(self.unaudited_vectors),
            "regression_names": [v.name for v in self.regression_vectors],
            "unseen_holdout_names": [v.name for v in self.unseen_holdout_vectors],
            "unaudited_names": [v.name for v in self.unaudited_vectors],
            "overlap_pairs": [
                {"seed": s, "eval": e, "fingerprint": fp[:16]} for s, e, fp in self.overlap_pairs
            ],
            "effective_overlap_pairs": [
                {"seed": s, "eval": e, "fingerprint": fp[:16]} for s, e, fp in self.effective_overlap_pairs
            ],
            "duplicate_eval_pairs": [
                {"first": f, "duplicate": d, "fingerprint": fp[:16]} for f, d, fp in self.duplicate_eval_pairs
            ],
            "effective_duplicate_pairs": [
                {"first": f, "duplicate": d, "fingerprint": fp[:16]} for f, d, fp in self.effective_duplicate_pairs
            ],
            "effective_dedup_complete": self.effective_dedup_complete,
            "effective_audit_incomplete_reasons": list(self.effective_audit_incomplete_reasons),
            "warnings": self.warnings,
        }


def partition_seed_and_holdout(
    seeds: Sequence[TestVector],
    eval_vectors: Sequence[TestVector],
    env_tag: str = "",
    abi: str = "win64",
    seed_effective_fps: Optional[Sequence[Optional[str]]] = None,
    eval_effective_fps: Optional[Sequence[Optional[str]]] = None,
    seed_observed_specs: Optional[Sequence[Optional[SeedSpec]]] = None,
    effective_audit_incomplete_reasons: Sequence[str] = (),
    eval_reference_error_indices: Optional[Sequence[int]] = None,
    eval_observed_mock_events: Optional[Sequence[Sequence[Tuple[Any, ...]]]] = None,
    require_observed_dedup: bool = False,
    base_mem_reader: Optional[Callable[[int, int], Optional[bytes]]] = None,
) -> VectorSplitAudit:
    """
    Order-invariant partitioning of `eval_vectors` separating three distinct questions:
      1. Static initial-state equality (`vector_fingerprint`).
      2. Dynamic read-before-write observed equality (`effective_input_fingerprint` + projection).
      3. Evidence level (`HoldoutEvidenceLevel`: `dynamic_observed` vs `static_only` vs `incomplete`).

    Groups equivalent eval vectors via Union-Find over `(static_fp, effective_fp)` so
    equivalence classes are 100% invariant to `eval_vectors` ordering.
    When `require_observed_dedup=True` (enforced by `evaluate_verification_outcomes`),
    ONLY `HoldoutEvidenceLevel.DYNAMIC_OBSERVED` may populate `unseen_holdout_vectors`;
    otherwise non-regression groups go into `unaudited_vectors` (`unseen_holdout_count=0`).
    """
    seed_fps: Dict[str, str] = {}
    seed_eff_map: Dict[str, str] = {}
    proj_profiles: Dict[Tuple[Any, ...], Dict[str, str]] = {}
    inc_reasons_raw: List[str] = [str(r) for r in effective_audit_incomplete_reasons if r]
    ref_err_idx_set: Set[int] = {int(i) for i in (eval_reference_error_indices or ())}

    for sv in seeds:
        fp = vector_fingerprint(sv, env_tag=env_tag, abi=abi)
        seed_fps.setdefault(fp, sv.name)

    if seed_effective_fps is None and eval_effective_fps is None:
        if inc_reasons_raw:
            evidence_level = HoldoutEvidenceLevel.INCOMPLETE
        else:
            evidence_level = HoldoutEvidenceLevel.STATIC_ONLY
            if require_observed_dedup:
                inc_reasons_raw.append("missing_dynamic_observation(seed_and_eval_effective_fps_omitted)")
    else:
        if seed_effective_fps is None:
            inc_reasons_raw.append("missing_seed_effective_fps(seed_effective_fps_is_None)")
        else:
            if len(seed_effective_fps) < len(seeds):
                inc_reasons_raw.append(
                    f"missing_seed_effective_fps(provided={len(seed_effective_fps)},seeds={len(seeds)})"
                )
            for idx_s, sv in enumerate(seeds):
                if idx_s < len(seed_effective_fps):
                    sefp = seed_effective_fps[idx_s]
                    if not sefp:
                        inc_reasons_raw.append(f"seed_effective_fp_missing({sv.name})")
                    else:
                        seed_eff_map.setdefault(sefp, sv.name)
                        if seed_observed_specs is not None:
                            spec = seed_observed_specs[idx_s] if idx_s < len(seed_observed_specs) else None
                            if spec is None or spec[1] is None:
                                inc_reasons_raw.append(f"seed_observed_spec_incomplete({sv.name})")
                            else:
                                obs_m, obs_a = spec[:2]
                                prof_key = (
                                    tuple((int(a), int(sz)) for a, sz in obs_m),
                                    tuple(int(x) for x in obs_a),
                                    tuple(spec[2]) if len(spec) > 2 else (),
                                )
                                proj_profiles.setdefault(prof_key, {}).setdefault(sefp, sv.name)

        if eval_effective_fps is None:
            inc_reasons_raw.append("missing_eval_effective_fps(eval_effective_fps_is_None)")
        else:
            if len(eval_effective_fps) < len(eval_vectors):
                inc_reasons_raw.append(
                    f"missing_eval_effective_fps(provided={len(eval_effective_fps)},evals={len(eval_vectors)})"
                )
            for idx_e, ev in enumerate(eval_vectors):
                if idx_e in ref_err_idx_set:
                    continue
                if idx_e < len(eval_effective_fps) and not eval_effective_fps[idx_e]:
                    inc_reasons_raw.append(f"eval_effective_fp_missing({ev.name})")

        evidence_level = (
            HoldoutEvidenceLevel.DYNAMIC_OBSERVED
            if len(inc_reasons_raw) == 0
            else HoldoutEvidenceLevel.INCOMPLETE
        )

    inc_reasons = list(dict.fromkeys(inc_reasons_raw))
    dedup_complete = (evidence_level == HoldoutEvidenceLevel.DYNAMIC_OBSERVED)
    can_certify_holdout = (
        evidence_level == HoldoutEvidenceLevel.DYNAMIC_OBSERVED
        or (not require_observed_dedup and evidence_level == HoldoutEvidenceLevel.STATIC_ONLY)
    )

    n_ev = len(eval_vectors)
    eval_static_fps: List[str] = [vector_fingerprint(ev, env_tag=env_tag, abi=abi) for ev in eval_vectors]
    eval_eff_list: List[Optional[str]] = [
        (eval_effective_fps[i] if (eval_effective_fps is not None and i < len(eval_effective_fps)) else None)
        for i in range(n_ev)
    ]

    # Order-invariant Union-Find equivalence grouping over `(static_fp, effective_fp)`
    parent = list(range(n_ev))

    def _find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def _union(a: int, b: int) -> None:
        ra, rb = _find(a), _find(b)
        if ra != rb:
            if ra < rb:
                parent[rb] = ra
            else:
                parent[ra] = rb

    # A static key only lists override names. It cannot distinguish two calls
    # returning different values. Never let this edge merge observed mock groups.
    fp_first_idx: Dict[str, int] = {}
    efp_first_idx: Dict[str, int] = {}
    dup_eval_pairs: List[Tuple[str, str, str]] = []
    eff_dup_pairs: List[Tuple[str, str, str]] = []

    for i in range(n_ev):
        fp = eval_static_fps[i]
        efp = eval_eff_list[i]
        if not eval_vectors[i].mock_overrides or eval_effective_fps is None:
            f_i = fp_first_idx.setdefault(fp, i)
            if f_i != i:
                dup_eval_pairs.append((eval_vectors[f_i].name, eval_vectors[i].name, fp))
                _union(f_i, i)
        if efp:
            if efp in efp_first_idx:
                f_i = efp_first_idx[efp]
                if _find(f_i) != _find(i):
                    eff_dup_pairs.append((eval_vectors[f_i].name, eval_vectors[i].name, efp))
                    _union(f_i, i)
            else:
                efp_first_idx[efp] = i

    groups_by_root: Dict[int, List[int]] = {}
    for i in range(n_ev):
        groups_by_root.setdefault(_find(i), []).append(i)

    def _match_seed_by_projection(ev: TestVector, mock_evs: Sequence[Tuple[Any, ...]]) -> Optional[Tuple[str, str]]:
        for (obs_m, obs_a, masks), fp_to_name in proj_profiles.items():
            pfp = effective_input_fingerprint(
                ev,
                observed_mem_reads=obs_m,
                observed_arg_indices=obs_a,
                observed_mock_events=mock_evs,
                observed_arg_masks=masks,
                abi=abi,
                env_tag=env_tag,
                base_mem_reader=base_mem_reader,
            )
            if pfp in fp_to_name:
                return fp_to_name[pfp], pfp
        return None

    reg_vecs: List[TestVector] = []
    holdout_vecs: List[TestVector] = []
    unaudited_vecs: List[TestVector] = []
    reg_indices: List[int] = []
    holdout_indices: List[int] = []
    unaudited_indices: List[int] = []
    reg_groups: List[List[int]] = []
    holdout_groups: List[List[int]] = []
    unaudited_groups: List[List[int]] = []
    overlap_pairs: List[Tuple[str, str, str]] = []
    eff_overlap_pairs: List[Tuple[str, str, str]] = []

    for root in sorted(groups_by_root.keys()):
        g_idxs = groups_by_root[root]
        rep_idx = g_idxs[0]
        rep_ev = eval_vectors[rep_idx]

        # Classify equivalence class order-invariantly: regression if ANY member matches a seed!
        matched_static: Optional[Tuple[str, str, str]] = None
        matched_eff: Optional[Tuple[str, str, str]] = None
        for idx_m in g_idxs:
            ev_m = eval_vectors[idx_m]
            fp_m = eval_static_fps[idx_m]
            efp_m = eval_eff_list[idx_m]
            if fp_m in seed_fps and not (ev_m.mock_overrides and efp_m):
                matched_static = (seed_fps[fp_m], ev_m.name, fp_m)
                break
            if efp_m and efp_m in seed_eff_map:
                matched_eff = (seed_eff_map[efp_m], ev_m.name, efp_m)
                break
            if proj_profiles and (not ev_m.mock_overrides or eval_observed_mock_events is not None):
                m_evs = (
                    eval_observed_mock_events[idx_m]
                    if (eval_observed_mock_events is not None and idx_m < len(eval_observed_mock_events))
                    else ()
                )
                proj_hit = _match_seed_by_projection(ev_m, m_evs)
                if proj_hit is not None:
                    matched_eff = (proj_hit[0], ev_m.name, proj_hit[1])
                    break

        if matched_static is not None:
            overlap_pairs.append(matched_static)
            reg_vecs.append(rep_ev)
            reg_indices.append(rep_idx)
            reg_groups.append(g_idxs)
        elif matched_eff is not None:
            eff_overlap_pairs.append(matched_eff)
            reg_vecs.append(rep_ev)
            reg_indices.append(rep_idx)
            reg_groups.append(g_idxs)
        elif can_certify_holdout:
            holdout_vecs.append(rep_ev)
            holdout_indices.append(rep_idx)
            holdout_groups.append(g_idxs)
        else:
            unaudited_vecs.append(rep_ev)
            unaudited_indices.append(rep_idx)
            unaudited_groups.append(g_idxs)

    return VectorSplitAudit(
        regression_vectors=reg_vecs,
        unseen_holdout_vectors=holdout_vecs,
        overlap_pairs=overlap_pairs,
        duplicate_eval_pairs=dup_eval_pairs,
        effective_overlap_pairs=eff_overlap_pairs,
        effective_duplicate_pairs=eff_dup_pairs,
        regression_indices=reg_indices,
        unseen_holdout_indices=holdout_indices,
        unaudited_vectors=unaudited_vecs,
        unaudited_indices=unaudited_indices,
        regression_groups=reg_groups,
        unseen_holdout_groups=holdout_groups,
        unaudited_groups=unaudited_groups,
        evidence_level=evidence_level,
        effective_dedup_complete=dedup_complete,
        effective_audit_incomplete_reasons=inc_reasons,
    )


def _classify_group_status(passed: int, cand_failed: int, ref_errors: int) -> str:
    if cand_failed > 0:
        return OracleStatus.FAILED
    if passed == 0 and ref_errors > 0:
        return OracleStatus.INCONCLUSIVE
    if passed == 0 and ref_errors == 0:
        return OracleStatus.NOT_RUN
    if ref_errors > 0:
        return OracleStatus.PARTIAL
    return OracleStatus.PASSED


def _aggregate_equiv_outcome(outcomes_by_idx: Sequence[str], group_indices: Sequence[int]) -> str:
    """
    Order-invariant fail-closed outcome aggregation across duplicate vectors in one
    equivalence class: `candidate_failed` > `reference_error` > `passed`.
    """
    statuses = {outcomes_by_idx[i] for i in group_indices}
    if "candidate_failed" in statuses:
        return "candidate_failed"
    if "reference_error" in statuses:
        return "reference_error"
    return "passed" if statuses == {"passed"} else "candidate_failed"


def evaluate_verification_outcomes(
    *,
    verify_enabled: bool,
    obj_available: bool,
    training_seeds: Sequence[TestVector],
    compared_vectors: Sequence[TestVector],
    diff_report: Optional[DiffReport],
    probe_ref_error_vectors: Sequence[Tuple[TestVector, str]] = (),
    abi: str = "win64",
    env_tag: str = "",
    seed_effective_fps: Optional[Sequence[Optional[str]]] = None,
    compared_effective_fps: Optional[Sequence[Optional[str]]] = None,
    seed_observed_specs: Optional[Sequence[Optional[SeedSpec]]] = None,
    compared_observed_mock_events: Optional[Sequence[Sequence[Tuple[Any, ...]]]] = None,
    effective_audit_incomplete_reasons: Sequence[str] = (),
    require_observed_dedup: bool = True,
    base_mem_reader: Optional[Callable[[int, int], Optional[bytes]]] = None,
) -> Dict[str, Any]:
    """
    Single unified verification outcome & status evaluator (P0.4 / P1 / P2):
      - Validates `diff_report` internal consistency (never invents PASS when `total`/`passed`/`failed`
        contradict `compared_vectors` or `per_vector_outcomes`/`failures`).
      - Merges pre-filtered `probe_ref_error_vectors` and `diff_report.per_vector_outcomes`
        into ONE canonical indexed vector stream.
      - Groups duplicate eval vectors order-invariantly via Union-Find and aggregates each
        group's outcome with fail-closed precedence (`candidate_failed > reference_error > passed`).
      - Enforces `require_observed_dedup=True` by default: `generalization_verified=True` requires
        `HoldoutEvidenceLevel.DYNAMIC_OBSERVED` across BOTH training seeds AND eval vectors!
    """
    if not verify_enabled:
        return {
            "oracle_status": OracleStatus.NOT_RUN,
            "generalization_verified": False,
            "effective_dedup_complete": False,
            "evidence_level": HoldoutEvidenceLevel.STATIC_ONLY,
            "unseen_holdout_count": None,
            "attempted_total": 0,
            "vector_split_audit": None,
            "verify_summary": None,
        }
    if not obj_available or diff_report is None:
        return {
            "oracle_status": OracleStatus.INCONCLUSIVE,
            "generalization_verified": False,
            "effective_dedup_complete": False,
            "evidence_level": HoldoutEvidenceLevel.INCOMPLETE,
            "unseen_holdout_count": None,
            "attempted_total": len(compared_vectors) + len(probe_ref_error_vectors),
            "vector_split_audit": None,
            "verify_summary": None,
        }

    # Do not reconstruct missing results from the absence of failures.
    dr_inconsistencies = diff_report.consistency_errors(compared_vectors)
    all_eval_vecs = list(compared_vectors)
    all_eval_eff_fps = list(compared_effective_fps) if compared_effective_fps is not None else None
    all_eval_mock_events = list(compared_observed_mock_events) if compared_observed_mock_events is not None else None
    audit_reasons = list(effective_audit_incomplete_reasons)
    if dr_inconsistencies:
        outcomes_by_idx = ["candidate_failed"] * len(compared_vectors)
        audit_reasons.append("invalid_diff_report")
    else:
        outcomes_by_idx = [row["status"] for row in diff_report.per_vector_outcomes]
        for i, (tv, row) in enumerate(zip(compared_vectors, diff_report.per_vector_outcomes)):
            if row["status"] == "reference_error":
                continue
            # External callers may pass precomputed fingerprints. They cannot
            # override a failed observation or contradict the reference trace.
            if all_eval_eff_fps is not None:
                if row.get("input_observation_complete") is not True or row.get("observed_arg_indices") is None:
                    audit_reasons.append(f"eval_observation_incomplete({tv.name})")
                elif i < len(all_eval_eff_fps):
                    actual = effective_input_fingerprint(
                        tv, abi=abi, env_tag=env_tag, observed_arg_indices=row["observed_arg_indices"],
                        observed_arg_masks=row.get("observed_arg_masks", ()),
                        observed_mem_reads=row.get("observed_mem_reads", ()),
                        observed_mock_events=row.get("observed_mock_events", ()),
                        base_mem_reader=base_mem_reader,
                    )
                    if actual != all_eval_eff_fps[i]:
                        audit_reasons.append(f"eval_fingerprint_mismatch({tv.name})")

    for p_tv, _err in probe_ref_error_vectors:
        all_eval_vecs.append(p_tv)
        if all_eval_eff_fps is not None:
            all_eval_eff_fps.append(None)
        if all_eval_mock_events is not None:
            all_eval_mock_events.append(())
        outcomes_by_idx.append("reference_error")

    ref_err_indices = [i for i, st in enumerate(outcomes_by_idx) if st == "reference_error"]
    split_obj = partition_seed_and_holdout(
        training_seeds,
        all_eval_vecs,
        env_tag=env_tag,
        abi=abi,
        seed_effective_fps=seed_effective_fps,
        eval_effective_fps=all_eval_eff_fps,
        seed_observed_specs=seed_observed_specs,
        effective_audit_incomplete_reasons=audit_reasons,
        eval_reference_error_indices=ref_err_indices,
        eval_observed_mock_events=all_eval_mock_events,
        require_observed_dedup=require_observed_dedup,
        base_mem_reader=base_mem_reader,
    )

    # Tally outcomes order-invariantly across equivalence classes!
    total_passed = sum(1 for st in outcomes_by_idx if st == "passed")
    total_cand_failed = sum(1 for st in outcomes_by_idx if st == "candidate_failed")
    total_ref_err = sum(1 for st in outcomes_by_idx if st == "reference_error")

    reg_outcomes = [_aggregate_equiv_outcome(outcomes_by_idx, g) for g in split_obj.regression_groups]
    reg_passed = sum(1 for st in reg_outcomes if st == "passed")
    reg_cand_failed = sum(1 for st in reg_outcomes if st == "candidate_failed")
    reg_ref_err = sum(1 for st in reg_outcomes if st == "reference_error")
    reg_total = len(reg_outcomes)

    hold_outcomes = [_aggregate_equiv_outcome(outcomes_by_idx, g) for g in split_obj.unseen_holdout_groups]
    hold_passed = sum(1 for st in hold_outcomes if st == "passed")
    hold_cand_failed = sum(1 for st in hold_outcomes if st == "candidate_failed")
    hold_ref_err = sum(1 for st in hold_outcomes if st == "reference_error")
    hold_total = len(hold_outcomes)

    unaudited_outcomes = [_aggregate_equiv_outcome(outcomes_by_idx, g) for g in split_obj.unaudited_groups]
    unaudited_passed = sum(1 for st in unaudited_outcomes if st == "passed")
    unaudited_cand_failed = sum(1 for st in unaudited_outcomes if st == "candidate_failed")
    unaudited_ref_err = sum(1 for st in unaudited_outcomes if st == "reference_error")
    unaudited_total = len(unaudited_outcomes)

    reg_status = _classify_group_status(reg_passed, reg_cand_failed, reg_ref_err)
    hold_status = _classify_group_status(hold_passed, hold_cand_failed, hold_ref_err)

    # Unified order-invariant overall oracle status
    if dr_inconsistencies or total_cand_failed > 0:
        oracle_status = OracleStatus.FAILED
    elif total_passed == 0:
        oracle_status = OracleStatus.INCONCLUSIVE
    elif total_ref_err > 0:
        # Order-invariant: check aggregated non-regression group passes (`hold_passed` or `unaudited_passed` when static)
        # If ZERO holdout groups passed cleanly, verdict is INCONCLUSIVE; otherwise PARTIAL.
        if hold_passed == 0:
            oracle_status = OracleStatus.INCONCLUSIVE
        else:
            oracle_status = OracleStatus.PARTIAL
    else:
        oracle_status = OracleStatus.PASSED

    effective_dedup_ok = split_obj.effective_dedup_complete
    if dr_inconsistencies:
        hold_status = OracleStatus.FAILED
    elif not effective_dedup_ok:
        if unaudited_cand_failed > 0 or hold_cand_failed > 0:
            hold_status = OracleStatus.FAILED
        elif unaudited_total > 0 or hold_total > 0:
            hold_status = OracleStatus.INCONCLUSIVE

    generalization_verified = (
        not dr_inconsistencies
        and oracle_status == OracleStatus.PASSED
        and split_obj.evidence_level == HoldoutEvidenceLevel.DYNAMIC_OBSERVED
        and effective_dedup_ok
        and hold_total > 0
        and hold_passed == hold_total
        and hold_cand_failed == 0
        and hold_ref_err == 0
        and unaudited_total == 0
        and total_ref_err == 0
    )
    attempted_total = len(all_eval_vecs)
    verify_summary = {
        "evidence_level": split_obj.evidence_level,
        "compared_passed": diff_report.passed,
        "compared_total": diff_report.total,
        "attempted_total": attempted_total,
        "reference_error_count": total_ref_err,
        "candidate_failure_count": total_cand_failed,
        "diff_report_inconsistencies": list(dr_inconsistencies),
        "regression_passed": reg_passed,
        "regression_total": reg_total,
        "regression_reference_errors": reg_ref_err,
        "regression_status": reg_status,
        "holdout_passed": hold_passed,
        "holdout_total": hold_total,
        "holdout_reference_errors": hold_ref_err,
        "holdout_status": hold_status,
        "unaudited_passed": unaudited_passed,
        "unaudited_total": unaudited_total,
        "unaudited_reference_errors": unaudited_ref_err,
        "effective_dedup_complete": effective_dedup_ok,
        "effective_audit_incomplete_reasons": list(split_obj.effective_audit_incomplete_reasons),
        "training_seed_count": len(training_seeds),
        "summary_text": (
            (f"{total_passed}/{attempted_total} verified" if not dr_inconsistencies else "invalid verification report")
            + (f", {total_ref_err} inconclusive (reference_error)" if total_ref_err else "")
            + (f", {total_cand_failed} failed" if total_cand_failed else "")
            + (f", diff_report_inconsistent={len(dr_inconsistencies)}" if dr_inconsistencies else "")
            + (f", effective_dedup={split_obj.evidence_level.upper()}(unaudited={unaudited_total})" if not effective_dedup_ok else "")
            + f" [reg={reg_passed}/{reg_total}, holdout={hold_passed}/{hold_total}]"
        ),
    }
    return {
        "oracle_status": oracle_status,
        "generalization_verified": generalization_verified,
        "evidence_level": split_obj.evidence_level,
        "effective_dedup_complete": effective_dedup_ok,
        "effective_audit_incomplete_reasons": list(split_obj.effective_audit_incomplete_reasons),
        "diff_report_inconsistencies": list(dr_inconsistencies),
        "unseen_holdout_count": hold_total,
        "attempted_total": attempted_total,
        "vector_split_audit": split_obj.to_dict(),
        "verify_summary": verify_summary,
    }


# ---------------------------------------------------------------------------
# 4. P0.2 — Recovery Scope & Oracle Status Classification
# ---------------------------------------------------------------------------

def classify_oracle_status(
    verify_enabled: bool,
    diff_report: Optional[DiffReport],
    obj_available: bool = True,
    extra_reference_errors: Sequence[Dict[str, Any]] = (),
    unseen_holdout_count: Optional[int] = None,
) -> str:
    """
    Unified status classifier (`passed`, `partial`, `failed`, `not_run`, `inconclusive`).
    Behaves identically whether reference errors occurred during pre-probing
    (`extra_reference_errors`) or directly inside `diff_report.reference_errors`.
    """
    if not verify_enabled:
        return OracleStatus.NOT_RUN
    if not obj_available or diff_report is None:
        return OracleStatus.INCONCLUSIVE
    if diff_report.consistency_errors():
        return OracleStatus.FAILED
    if diff_report.total == 0:
        return OracleStatus.INCONCLUSIVE

    n_ref_direct = len(diff_report.reference_errors)
    n_ref_extra = len(extra_reference_errors)
    n_ref_total = n_ref_direct + n_ref_extra

    n_cand_fail = diff_report.failed - n_ref_direct
    n_passed = diff_report.passed
    if n_cand_fail > 0:
        return OracleStatus.FAILED
    if n_passed == 0:
        return OracleStatus.INCONCLUSIVE
    if n_ref_total > 0:
        # If unseen_holdout_count is explicitly 0 (or zero holdouts passed), return INCONCLUSIVE;
        # otherwise some valid holdouts passed alongside partial reference errors -> PARTIAL!
        if unseen_holdout_count is not None and unseen_holdout_count == 0:
            return OracleStatus.INCONCLUSIVE
        if n_passed > 0 and unseen_holdout_count is not None and unseen_holdout_count > 0:
            return OracleStatus.PARTIAL
        return OracleStatus.INCONCLUSIVE
    if diff_report.passed == diff_report.total and diff_report.all_passed:
        return OracleStatus.PASSED
    return OracleStatus.FAILED


def classify_recovery_scope(
    *,
    obj_available: bool,
    trace_complete: bool,
    unsupported_insns: Sequence[str],
    partial_guards: int,
    uncovered_bails: int,
    unguarded_jccs: int = 0,
    has_open_dispatch_bail: bool = False,
    truncated_vips: Sequence[int] = (),
    unterminated_callbacks: Sequence[int] = (),
    stopped_at_stop_vas: Sequence[int] = (),
    independence_status: str = IndependenceStatus.UNKNOWN,
    is_trace_only_unroll: bool = False,
) -> Tuple[str, str, List[str]]:
    """
    Classify `(recovery_scope, unsupported_impact, gap_reasons)` strictly by
    semantic completeness properties rather than lifter mode names (K06 / P0.2 / R05 / R10).
    """
    gaps: List[str] = []
    if not obj_available:
        gaps.append("no_compiled_artifact")
        return RecoveryScope.FAILED, UnsupportedImpact.BREAKING, gaps

    unsup_impact = UnsupportedImpact.NONE
    if unsupported_insns:
        unsup_impact = UnsupportedImpact.UNKNOWN
        gaps.append(f"unsupported_insns={len(unsupported_insns)}")

    hard_partial = False
    if not trace_complete:
        gaps.append("trace_incomplete")
        hard_partial = True
    if truncated_vips:
        gaps.append(f"truncated_vips={len(truncated_vips)}")
        hard_partial = True
    if unterminated_callbacks:
        gaps.append(f"unterminated_callbacks={len(unterminated_callbacks)}")
        hard_partial = True
    if stopped_at_stop_vas:
        sv_s = ",".join(hex(int(v)) for v in stopped_at_stop_vas[:4])
        gaps.append(f"stop_va_prefix_truncated({sv_s})")
        hard_partial = True
    if partial_guards > 0:
        gaps.append(f"partial_guards={partial_guards}")
        hard_partial = True
    if uncovered_bails > 0:
        gaps.append(f"uncovered_bails={uncovered_bails}")
        hard_partial = True
    if has_open_dispatch_bail:
        gaps.append("open_dispatch_bail")
        hard_partial = True
    if independence_status == IndependenceStatus.DELEGATES_TO_ORIGINAL:
        gaps.append("delegates_to_original_code")
        hard_partial = True
    if unguarded_jccs > 0:
        gaps.append(f"unguarded_native_jccs={unguarded_jccs}")

    if hard_partial or unsupported_insns:
        return RecoveryScope.PARTIAL, unsup_impact, gaps
    if unguarded_jccs > 0 or is_trace_only_unroll:
        return RecoveryScope.TRACE_ONLY, unsup_impact, gaps
    return RecoveryScope.COMPLETE, unsup_impact, []


# ---------------------------------------------------------------------------
# 5. R10 — Artifact Independence Audit (Detect Delegation & Unknown Call Provenance)
# ---------------------------------------------------------------------------

_IR_DEFINE_SYM_RE = re.compile(r"^\s*define\s+[^@]*@([A-Za-z0-9_.\-$]+)\s*\(", re.MULTILINE)
_IR_CALL_TARGET_RE = re.compile(r"\bcall\s+[^@\n]*@([A-Za-z0-9_.\-$]+)\s*\(")
_IR_INTTOPTR_CALL_RE = re.compile(r"\bcall\s+[^\n]*inttoptr\s*\(\s*i64\s+(-?\d+)\s+to\s+ptr\s*\)")
_IR_INDIRECT_CALL_RE = re.compile(
    r"\bcall\s+(?:[a-z0-9_]+\s+)*(?:void|i\d+|ptr|float|double|<[^>]+>|\{[^}]+\})\s+(%[A-Za-z0-9_.\-$]+)\s*\("
)
_IR_INTTOPTR_MEM_RE = re.compile(r"\b(?:load|store)\s+[^\n]*inttoptr\s*\(\s*i64\s+(-?\d+)\s+to\s+ptr\s*\)")


def audit_artifact_independence(
    opt_ll: str,
    orig_protected_ranges: Sequence[Tuple[int, int]],
    allowed_external_names: Optional[Set[str]] = None,
    orig_entry_va: Optional[int] = None,
) -> Tuple[str, List[str]]:
    """
    Audit whether lifted LLVM IR actually recovered target logic independently,
    delegates back into original protected code, or contains external/indirect calls
    of unproven origin (P1.1 / R10).

    Classification priority:
      1. `DELEGATES_TO_ORIGINAL`: direct VA call or `@sub_<hex>` call inside
         `orig_protected_ranges` or targeting `orig_entry_va`.
      2. `UNKNOWN`: indirect SSA call (`call ... %fn_ptr(...)`), unverified direct VA
         call (`call ... inttoptr (i64 <va> to ptr)`), or call to any `@sym` NOT in
         `allowed_external_names` (and not a defined module function / `llvm.*` / `__artex_*`).
      3. `SHARED_DATA_ONLY`: hardcoded `load`/`store` via `inttoptr (i64 <va> to ptr)`
         with zero unknown/delegated calls.
      4. `INDEPENDENT`: zero delegation, zero unknown/indirect calls, zero hardcoded
         external memory pointers.
    """
    delegation_reasons: List[str] = []
    unknown_reasons: List[str] = []
    allowed = set(allowed_external_names or ())
    defined_syms = set(_IR_DEFINE_SYM_RE.findall(opt_ll))

    def _in_protected(va: int) -> bool:
        if orig_entry_va is not None and va == orig_entry_va:
            return True
        for lo, hi in orig_protected_ranges:
            if lo <= va < hi:
                return True
        return False

    for m in _IR_INTTOPTR_CALL_RE.finditer(opt_ll):
        va = int(m.group(1)) & 0xFFFFFFFFFFFFFFFF
        if _in_protected(va):
            delegation_reasons.append(f"direct_call_into_original_range(0x{va:x})")
        else:
            unknown_reasons.append(f"unknown_direct_va_call(0x{va:x})")

    for m in _IR_CALL_TARGET_RE.finditer(opt_ll):
        sym = m.group(1)
        if sym in defined_syms or sym.startswith(("llvm.", "__artex_")):
            continue
        m_sub = re.match(r"^sub_([0-9a-fA-F]+)$", sym)
        if m_sub:
            va = int(m_sub.group(1), 16)
            if _in_protected(va):
                delegation_reasons.append(f"delegated_call_to_original_symbol(@{sym})")
                continue
        if sym not in allowed:
            unknown_reasons.append(f"unknown_external_call(@{sym})")

    for m in _IR_INDIRECT_CALL_RE.finditer(opt_ll):
        callee_ssa = m.group(1)
        unknown_reasons.append(f"indirect_call_unknown_target({callee_ssa})")

    # F3: Detect dynamic `inttoptr i64 %ssa to ptr` tainted by integer constants inside
    # `orig_protected_ranges` (or `orig_entry_va`), e.g. VMP 3.5.0 unspecialized runtime
    # bytecode reads! Legitimate caller-pointer dereferences (`inttoptr %arg_rcx`) have no
    # protected-range constant taint and remain `INDEPENDENT`.
    if orig_protected_ranges or orig_entry_va is not None:
        ssa_tok_re = re.compile(r"%[A-Za-z0-9_.\-]+")
        int_lit_re = re.compile(r"(?<![A-Za-z0-9_.%])(-?\d+)(?![A-Za-z0-9_.])")
        dyn_itp_re = re.compile(r"^\s*(%[A-Za-z0-9_.\-]+)\s*=\s*inttoptr\s+i\d+\s+(%[A-Za-z0-9_.\-]+)\s+to\s+ptr\b")
        prot_tainted: Set[str] = set()
        prot_ptrs: Dict[str, str] = {}
        for ln in opt_ll.splitlines():
            s = ln.strip()
            if not s or s.startswith(";") or s.startswith(("define ", "declare ", "attributes ", "target ", "source_filename")):
                continue
            if "@__artex_vm_bail" in s or "@__artex_ind_jmp" in s:
                continue
            m_itp = dyn_itp_re.match(ln)
            if m_itp:
                p_dst, i_src = m_itp.groups()
                if i_src in prot_tainted:
                    prot_tainted.add(p_dst)
                    prot_ptrs[p_dst] = i_src
                continue
            if " = " in s:
                lhs, rhs = s.split(" = ", 1)
                lhs = lhs.strip()
                if any(tok in prot_tainted for tok in ssa_tok_re.findall(rhs)):
                    prot_tainted.add(lhs)
                    continue
                for num_m in int_lit_re.finditer(rhs):
                    try:
                        v = int(num_m.group(1)) & 0xFFFFFFFFFFFFFFFF
                    except ValueError:
                        continue
                    if v >= 0x10000 and _in_protected(v):
                        prot_tainted.add(lhs)
                        break
        if prot_ptrs:
            for p_ssa, src_ssa in sorted(prot_ptrs.items()):
                if re.search(rf"\b(?:load|store)\b[^;\n]*\bptr\s+{re.escape(p_ssa)}\b", opt_ll):
                    unknown_reasons.append(f"dynamic_inttoptr_from_protected_range({src_ssa})")

    if delegation_reasons:
        return IndependenceStatus.DELEGATES_TO_ORIGINAL, sorted(set(delegation_reasons))
    if unknown_reasons:
        return IndependenceStatus.UNKNOWN, sorted(set(unknown_reasons))

    if _IR_INTTOPTR_MEM_RE.search(opt_ll):
        return IndependenceStatus.SHARED_DATA_ONLY, []
    return IndependenceStatus.INDEPENDENT, []


# ---------------------------------------------------------------------------
# 6. P0.1 / R01–R03 — Exact Per-Function ID Reconciliation for Patch & On-Disk Checks
# ---------------------------------------------------------------------------

@dataclass
class PatchVerificationAudit:
    requested_ids: List[str]
    eligible_ids: List[str]
    produced_ids: List[str]
    checked_ids: List[str]
    passed_ids: List[str]
    failed_ids: List[str]
    missing_from_produced_ids: List[str]
    missing_from_checked_ids: List[str]
    duplicate_requested_ids: List[str]
    duplicate_eligible_ids: List[str]
    duplicate_produced_ids: List[str]
    duplicate_checked_ids: List[str]
    unexpected_eligible_ids: List[str]
    unexpected_produced_ids: List[str]
    unexpected_checked_ids: List[str]
    conflicting_skipped_ids: List[str]
    inconsistent_checked_records: List[Dict[str, str]]
    skipped_merged: List[Dict[str, str]]  # {"id", "func_name", "stage", "reason"}
    file_written: bool
    on_disk_status: str  # OnDiskStatus.*
    on_disk_all_passed: bool  # Strict boolean: True ONLY iff on_disk_status == PASSED
    summary_reason: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "requested_ids": list(self.requested_ids),
            "eligible_ids": list(self.eligible_ids),
            "produced_ids": list(self.produced_ids),
            "checked_ids": list(self.checked_ids),
            "passed_ids": list(self.passed_ids),
            "failed_ids": list(self.failed_ids),
            "missing_from_produced_ids": list(self.missing_from_produced_ids),
            "missing_from_checked_ids": list(self.missing_from_checked_ids),
            "duplicate_requested_ids": list(self.duplicate_requested_ids),
            "duplicate_eligible_ids": list(self.duplicate_eligible_ids),
            "duplicate_produced_ids": list(self.duplicate_produced_ids),
            "duplicate_checked_ids": list(self.duplicate_checked_ids),
            "unexpected_eligible_ids": list(self.unexpected_eligible_ids),
            "unexpected_produced_ids": list(self.unexpected_produced_ids),
            "unexpected_checked_ids": list(self.unexpected_checked_ids),
            "conflicting_skipped_ids": list(self.conflicting_skipped_ids),
            "inconsistent_checked_records": list(self.inconsistent_checked_records),
            "skipped_functions": list(self.skipped_merged),
            "counts": {
                "requested": len(self.requested_ids),
                "eligible": len(self.eligible_ids),
                "produced": len(self.produced_ids),
                "checked": len(self.checked_ids),
                "passed": len(self.passed_ids),
                "failed": len(self.failed_ids),
                "skipped": len(self.skipped_merged),
            },
            "file_written": self.file_written,
            "on_disk_status": self.on_disk_status,
            "on_disk_all_passed": self.on_disk_all_passed,
            "summary_reason": self.summary_reason,
        }


def _norm_func_id(fid: Any) -> str:
    if isinstance(fid, int):
        return hex(fid)
    s = str(fid).strip()
    if s.lower().startswith("0x"):
        try:
            return hex(int(s, 16))
        except ValueError:
            return s.lower()
    return s


def _dedup_and_find_dups(ids: Sequence[Any]) -> Tuple[List[str], List[str]]:
    seen: Set[str] = set()
    uniq: List[str] = []
    dups: List[str] = []
    for raw in ids:
        nid = _norm_func_id(raw)
        if nid in seen:
            if nid not in dups:
                dups.append(nid)
        else:
            seen.add(nid)
            uniq.append(nid)
    return uniq, dups


def reconcile_patch_verification(
    *,
    requested_ids: Sequence[Any],
    eligible_ids: Sequence[Any],
    produced_ids: Sequence[Any],
    on_disk_results: Sequence[Dict[str, Any]],
    facade_skipped: Sequence[Tuple[Any, str, str]] = (),
    patcher_skipped: Sequence[Tuple[Any, str, str]] = (),
    verify_on_disk_enabled: bool = True,
    file_written: bool = True,
    non_function_work_present: bool = False,
) -> PatchVerificationAudit:
    """
    Perform exact per-function ID reconciliation across requested -> eligible ->
    produced -> on-disk checked -> passed (P0.1 / R01 / R02 / R03).

    Enforces:
      - No duplicate IDs in ANY stage (`requested`, `eligible`, `produced`, `checked`).
      - Strict subset chain `passed ⊆ checked ⊆ produced ⊆ eligible ⊆ requested`.
      - Disjointness between `skipped` and `produced`/`checked`/`passed`.
      - Empty `requested_ids` with `non_function_work_present=True` -> `NOT_APPLICABLE`.
      - Empty `requested_ids` with no work or `verify_on_disk_enabled=False` -> `NOT_RUN`.
      - Lower-layer `patcher_skipped` entries are ALWAYS merged into `skipped_merged`.
      - `on_disk_all_passed` is True ONLY iff `on_disk_status == OnDiskStatus.PASSED`.
    """
    req_unique, dup_req = _dedup_and_find_dups(requested_ids)
    elig_unique, dup_elig = _dedup_and_find_dups(eligible_ids)
    prod_unique, dup_prod = _dedup_and_find_dups(produced_ids)

    # Merge skipped records from BOTH facade and lower PE patcher (R03)
    skipped_merged: List[Dict[str, str]] = []
    skipped_keys: Set[Tuple[str, str, str]] = set()
    for fid, fnm, rsn in facade_skipped:
        nid = _norm_func_id(fid)
        key = (nid, "facade", rsn)
        if key not in skipped_keys:
            skipped_keys.add(key)
            skipped_merged.append({"id": nid, "func_name": str(fnm), "stage": "facade", "reason": str(rsn)})
    for fid, fnm, rsn in patcher_skipped:
        nid = _norm_func_id(fid)
        key = (nid, "pe_patcher", rsn)
        if key not in skipped_keys:
            skipped_keys.add(key)
            skipped_merged.append({"id": nid, "func_name": str(fnm), "stage": "pe_patcher", "reason": str(rsn)})

    # Inspect on_disk_results with duplicate-ID detection (R02) AND strict internal row consistency!
    checked_seen: Dict[str, int] = {}
    checked_unique: List[str] = []
    dup_checked: List[str] = []
    passed_unique: List[str] = []
    failed_unique: List[str] = []
    inconsistent_records: List[Dict[str, str]] = []
    passed_map: Dict[str, bool] = {}

    def _is_strict_int(v: Any) -> bool:
        return isinstance(v, int) and not isinstance(v, bool)

    def _validate_checked_row(rid: str, row: Dict[str, Any]) -> Tuple[bool, Optional[str]]:
        raw_ap = row.get("all_passed", False)
        if not isinstance(raw_ap, bool):
            return False, f"all_passed_not_bool({raw_ap!r})"
        raw_tot = row.get("total", None)
        if not _is_strict_int(raw_tot) or raw_tot < 0:
            return False, f"invalid_total({raw_tot!r})"
        if "passed" not in row or row["passed"] is None:
            return False, f"missing_passed(passed={row.get('passed')!r}, total={raw_tot!r})"
        raw_pass = row["passed"]
        if not _is_strict_int(raw_pass) or raw_pass < 0 or raw_pass > raw_tot:
            return False, f"invalid_passed({raw_pass!r}/{raw_tot!r})"
        if raw_ap is True and raw_pass != raw_tot:
            return False, f"passed_total_mismatch(passed={raw_pass}, total={raw_tot}, all_passed=True)"
        if "failed" in row:
            raw_fail = row["failed"]
            if not _is_strict_int(raw_fail) or raw_fail < 0:
                return False, f"invalid_failed({raw_fail!r})"
            if (raw_pass + raw_fail) != raw_tot:
                return False, f"passed_plus_failed_mismatch({raw_pass}+{raw_fail}!={raw_tot})"
            if raw_ap is True and raw_fail > 0:
                return False, f"failed_nonzero_with_all_passed(failed={raw_fail})"
        if "oracle_status" in row:
            ost = row["oracle_status"]
            if not isinstance(ost, str):
                return False, f"invalid_oracle_status({ost!r})"
            if raw_ap is True and ost != OracleStatus.PASSED:
                return False, f"oracle_status_contradicts_all_passed(oracle_status={ost!r}, all_passed=True)"
            if ost != OracleStatus.PASSED:
                return False, None
        if "execution_success" in row:
            ex_ok = row["execution_success"]
            if not isinstance(ex_ok, bool):
                return False, f"execution_success_not_bool({ex_ok!r})"
            if raw_ap is True and not ex_ok:
                return False, "execution_success_false_with_all_passed"
        if "failures" in row and row["failures"]:
            if raw_ap is True:
                return False, f"nonempty_failures_with_all_passed(count={len(row['failures'])})"
            return False, None
        if "reference_errors" in row and row["reference_errors"]:
            if raw_ap is True:
                return False, f"nonempty_reference_errors_with_all_passed(count={len(row['reference_errors'])})"
            return False, None
        prov_ok_val: Optional[bool] = None
        if "provenance_ok" in row:
            prov_ok = row["provenance_ok"]
            if not isinstance(prov_ok, bool):
                return False, f"provenance_ok_not_bool({prov_ok!r})"
            prov_ok_val = prov_ok
            if raw_ap is True and not prov_ok:
                return False, "provenance_ok_false_with_all_passed"
            if not prov_ok:
                # Still check for contradicting positive provenance claims below before returning
                pass
        if "provenance_errors" in row and row["provenance_errors"]:
            if prov_ok_val is True:
                return False, f"nonempty_provenance_errors_contradicts_provenance_ok(count={len(row['provenance_errors'])})"
            if raw_ap is True:
                return False, f"nonempty_provenance_errors_with_all_passed(count={len(row['provenance_errors'])})"
            return False, None
        _PROV_COMP_KEYS = (
            "devirt_section_present",
            "entry_bytes_patched",
            "devirt_code_matches_obj",
            "devirt_entry_executed_all",
        )
        present_comp_keys = [k for k in _PROV_COMP_KEYS if k in row]
        for ck in present_comp_keys:
            cval = row[ck]
            if not isinstance(cval, bool):
                return False, f"{ck}_not_bool({cval!r})"
            if cval is False:
                if prov_ok_val is True:
                    return False, f"{ck}_false_contradicts_provenance_ok"
                if raw_ap is True:
                    return False, f"{ck}_false_with_all_passed"
                return False, None
        if present_comp_keys and prov_ok_val is True:
            missing_comp = [k for k in _PROV_COMP_KEYS if k not in row]
            if missing_comp:
                return False, f"incomplete_provenance_components(missing={missing_comp})"
        if "verify_env" in row and isinstance(row["verify_env"], dict) and "independent_on_disk_pe" in row["verify_env"]:
            ind_pe = row["verify_env"]["independent_on_disk_pe"]
            if not isinstance(ind_pe, bool):
                return False, f"independent_on_disk_pe_not_bool({ind_pe!r})"
            if ind_pe is False:
                if prov_ok_val is True:
                    return False, "independent_on_disk_pe_false_contradicts_provenance_ok"
                if raw_ap is True:
                    return False, "independent_on_disk_pe_false_with_all_passed"
                return False, None
            if ind_pe is True and prov_ok_val is False:
                return False, "independent_on_disk_pe_true_contradicts_provenance_ok_false"
        if prov_ok_val is False:
            return False, None
        if raw_ap is True and raw_tot == 0:
            return False, "zero_total_with_all_passed"
        ok = (raw_ap is True) and (raw_tot > 0) and (raw_pass == raw_tot)
        return ok, None

    for row in on_disk_results:
        rid = _norm_func_id(row.get("va", row.get("id", "")))
        checked_seen[rid] = checked_seen.get(rid, 0) + 1
        row_ok, incons_err = _validate_checked_row(rid, row)
        if incons_err is not None:
            inconsistent_records.append({"id": rid, "reason": incons_err})
        if checked_seen[rid] == 1:
            checked_unique.append(rid)
            passed_map[rid] = row_ok
        else:
            if rid not in dup_checked:
                dup_checked.append(rid)
            passed_map[rid] = passed_map[rid] and row_ok

    for rid in checked_unique:
        if passed_map[rid]:
            passed_unique.append(rid)
        else:
            failed_unique.append(rid)

    req_set = set(req_unique)
    elig_set = set(elig_unique)
    prod_set = set(prod_unique)
    checked_set = set(checked_unique)
    skipped_id_set = {s["id"] for s in skipped_merged}

    missing_from_produced = [rid for rid in req_unique if rid not in prod_set]
    missing_from_checked = [rid for rid in req_unique if rid not in checked_set]
    unexpected_eligible = [eid for eid in elig_unique if eid not in req_set]
    unexpected_produced = [pid for pid in prod_unique if (pid not in elig_set or pid not in req_set)]
    unexpected_checked = [cid for cid in checked_unique if (cid not in prod_set or cid not in req_set)]
    conflicting_skipped = sorted(skipped_id_set & (prod_set | checked_set | set(passed_unique)))

    has_any_dup = bool(dup_req or dup_elig or dup_prod or dup_checked)
    has_any_unexpected = bool(unexpected_eligible or unexpected_produced or unexpected_checked)

    # Determine strict status enum
    if not file_written:
        status = OnDiskStatus.FAILED
        reason = "output_file_not_written"
    elif has_any_dup:
        status = OnDiskStatus.FAILED
        reason = (
            f"duplicate_function_ids(req={dup_req}, elig={dup_elig}, "
            f"prod={dup_prod}, checked={dup_checked})"
        )
    elif has_any_unexpected:
        status = OnDiskStatus.FAILED
        reason = (
            f"unexpected_function_ids(elig={unexpected_eligible}, "
            f"prod={unexpected_produced}, checked={unexpected_checked})"
        )
    elif conflicting_skipped:
        status = OnDiskStatus.FAILED
        reason = f"conflicting_skipped_and_produced_ids({conflicting_skipped})"
    elif inconsistent_records:
        status = OnDiskStatus.FAILED
        reason = f"inconsistent_verification_records({inconsistent_records})"
    elif not req_unique:
        if non_function_work_present:
            status = OnDiskStatus.NOT_APPLICABLE
            reason = "no_functions_requested_non_function_patch_only"
        else:
            status = OnDiskStatus.NOT_RUN
            reason = "no_functions_requested"
    elif not verify_on_disk_enabled:
        status = OnDiskStatus.NOT_RUN
        reason = "verify_on_disk_disabled"
    elif not checked_unique:
        status = OnDiskStatus.FAILED if (req_unique and not prod_unique) else OnDiskStatus.NOT_RUN
        reason = "zero_functions_verified_on_disk"
    elif failed_unique:
        status = OnDiskStatus.FAILED
        reason = f"on_disk_mismatches({len(failed_unique)}/{len(req_unique)}: {failed_unique})"
    elif missing_from_produced or missing_from_checked:
        status = OnDiskStatus.PARTIAL
        reason = (
            f"incomplete_coverage(passed={len(passed_unique)}/{len(req_unique)}, "
            f"missing_produced={missing_from_produced}, missing_checked={missing_from_checked})"
        )
    elif set(passed_unique) == req_set and len(passed_unique) == len(req_unique):
        status = OnDiskStatus.PASSED
        reason = f"all_verified({len(passed_unique)}/{len(req_unique)})"
    else:
        status = OnDiskStatus.FAILED
        reason = "id_reconciliation_mismatch"

    return PatchVerificationAudit(
        requested_ids=req_unique,
        eligible_ids=elig_unique,
        produced_ids=prod_unique,
        checked_ids=checked_unique,
        passed_ids=passed_unique,
        failed_ids=failed_unique,
        missing_from_produced_ids=missing_from_produced,
        missing_from_checked_ids=missing_from_checked,
        duplicate_requested_ids=dup_req,
        duplicate_eligible_ids=dup_elig,
        duplicate_produced_ids=dup_prod,
        duplicate_checked_ids=dup_checked,
        unexpected_eligible_ids=unexpected_eligible,
        unexpected_produced_ids=unexpected_produced,
        unexpected_checked_ids=unexpected_checked,
        conflicting_skipped_ids=conflicting_skipped,
        inconsistent_checked_records=inconsistent_records,
        skipped_merged=skipped_merged,
        file_written=file_written,
        on_disk_status=status,
        on_disk_all_passed=(status == OnDiskStatus.PASSED),
        summary_reason=reason,
    )


# ---------------------------------------------------------------------------
# 7. R14 — Content-Addressed Cache Validation
# ---------------------------------------------------------------------------

def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def compute_cache_key(
    *,
    input_hashes: Dict[str, str],
    config: Dict[str, Any],
    toolchain_version: str = "",
    schema_version: str = "v1",
) -> str:
    payload = {
        "schema_version": schema_version,
        "toolchain_version": toolchain_version,
        "input_hashes": dict(sorted(input_hashes.items())),
        "config": config,
    }
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def save_validated_cache(
    meta_path: str,
    cache_key: str,
    payload: Dict[str, Any],
    artifact_paths: Optional[Dict[str, str]] = None,
) -> None:
    artifact_hashes = {
        k: sha256_file(p) for k, p in (artifact_paths or {}).items() if os.path.exists(p)
    }
    doc = {
        "cache_key": cache_key,
        "saved_at_unix": round(time.time(), 3),
        "artifact_hashes": artifact_hashes,
        "payload": payload,
    }
    os.makedirs(os.path.dirname(os.path.abspath(meta_path)), exist_ok=True)
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(doc, f, indent=2, sort_keys=True)


def load_validated_cache(
    meta_path: str,
    expected_cache_key: str,
    artifact_paths: Optional[Dict[str, str]] = None,
) -> Tuple[bool, Optional[Dict[str, Any]], str]:
    """
    Validate a cache metadata file against `expected_cache_key` and optional
    on-disk artifact SHA-256 hashes (P1.2 / R14).
    Returns `(is_valid, payload_or_None, reason)`.
    """
    if not os.path.exists(meta_path):
        return False, None, "cache_missing"
    try:
        doc = json.load(open(meta_path, "r", encoding="utf-8"))
    except Exception as exc:
        return False, None, f"cache_corrupt({exc})"
    stored_key = doc.get("cache_key")
    if stored_key != expected_cache_key:
        return False, None, f"cache_key_mismatch(stored={stored_key!r}, expected={expected_cache_key!r})"
    stored_hashes = doc.get("artifact_hashes", {})
    for k, p in (artifact_paths or {}).items():
        if not os.path.exists(p):
            return False, None, f"cached_artifact_missing({k})"
        if k in stored_hashes and sha256_file(p) != stored_hashes[k]:
            return False, None, f"cached_artifact_hash_mismatch({k})"
    return True, doc.get("payload"), "cache_valid"


# ---------------------------------------------------------------------------
# 8. P1.2 / R11–R13 / R15 — Strict Machine-Readable Benchmark Suite Runner
# ---------------------------------------------------------------------------

@dataclass
class CaseRecord:
    case_id: str
    status: str  # CaseStatus.*
    elapsed_s: float = 0.0
    role: str = CaseRole.TARGET
    interface: str = "module"  # "module" | "default_api" | "agent"
    assistance: str = "default"  # "default" | "assisted"
    required: bool = True
    reason: str = ""
    metrics: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "case_id": self.case_id,
            "status": self.status,
            "elapsed_s": round(self.elapsed_s, 3),
            "role": self.role,
            "interface": self.interface,
            "assistance": self.assistance,
            "required": self.required,
            "reason": self.reason,
            "metrics": dict(self.metrics),
        }


class SuiteSkip(Exception):
    """Raise inside a benchmark case to mark an explicit `SKIP` with reason."""


class SuiteTimeout(Exception):
    """Raise inside a benchmark case to mark an explicit `TIMEOUT` with reason."""


class SuiteUnsupported(Exception):
    """Raise inside a benchmark case to mark an explicit `UNSUPPORTED` with reason."""


class SuiteInvalidFixture(Exception):
    """Raise inside a benchmark case to mark an explicit `INVALID_FIXTURE` with reason."""


@dataclass
class SuiteSummary:
    suite_name: str
    records: List[CaseRecord]
    evaluator_reliable: bool
    evaluator_warnings: List[str]
    target_passed: int
    target_total: int
    control_passed: int
    control_total: int
    status_counts: Dict[str, int]
    all_required_passed: bool
    elapsed_s: float

    def format_banner(self) -> str:
        """
        Generate an honest summary banner derived STRICTLY from `records`.
        NEVER claims `ALL PASSED` if any required case was skipped, failed, timed out,
        unsupported, or if the evaluator failed its integrity check (P1.2 / R12 / R13).
        """
        if not self.evaluator_reliable:
            return (
                f"INVALIDATED SUITE [{self.suite_name}]: evaluator reliability check failed "
                f"({'; '.join(self.evaluator_warnings)})"
            )
        parts = [f"{k}={v}" for k, v in sorted(self.status_counts.items()) if v > 0]
        counts_str = ", ".join(parts) if parts else "empty"
        ctrl_str = f" | controls={self.control_passed}/{self.control_total}" if self.control_total else ""
        if self.all_required_passed:
            return (
                f"ALL {self.target_passed}/{self.target_total} TARGET CASES PASSED "
                f"[{self.suite_name}]{ctrl_str} in {self.elapsed_s:.2f}s ({counts_str})"
            )
        return (
            f"INCOMPLETE/FAILED [{self.suite_name}]: targets={self.target_passed}/{self.target_total}"
            f"{ctrl_str} in {self.elapsed_s:.2f}s ({counts_str})"
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "suite_name": self.suite_name,
            "evaluator_reliable": self.evaluator_reliable,
            "evaluator_warnings": list(self.evaluator_warnings),
            "target_passed": self.target_passed,
            "target_total": self.target_total,
            "control_passed": self.control_passed,
            "control_total": self.control_total,
            "status_counts": dict(self.status_counts),
            "all_required_passed": self.all_required_passed,
            "elapsed_s": round(self.elapsed_s, 3),
            "banner": self.format_banner(),
            "cases": [r.to_dict() for r in self.records],
        }


class SuiteRunner:
    """
    Machine-readable benchmark/regression runner enforcing:
      - Exact per-case records (R12)
      - Separation of target cases vs control cases (R15)
      - Separation of module vs default API vs agent interface results (R11)
      - Planted-failure + assertion-mode evaluator integrity check (R13)
    """

    def __init__(
        self,
        suite_name: str,
        require_python_asserts: bool = False,
        planted_failure_probe: Optional[Callable[[], bool]] = None,
    ):
        self.suite_name = suite_name
        self.require_python_asserts = require_python_asserts
        self.planted_failure_probe = planted_failure_probe
        self.records: List[CaseRecord] = []
        self._t0 = time.time()

    def run_case(
        self,
        case_id: str,
        fn: Callable[[], Optional[Dict[str, Any]]],
        *,
        role: str = CaseRole.TARGET,
        interface: str = "module",
        assistance: str = "default",
        required: bool = True,
    ) -> CaseRecord:
        t0 = time.time()
        try:
            metrics = fn() or {}
            rec = CaseRecord(
                case_id=case_id,
                status=CaseStatus.PASS,
                elapsed_s=time.time() - t0,
                role=role,
                interface=interface,
                assistance=assistance,
                required=required,
                metrics=metrics,
            )
        except SuiteSkip as exc:
            rec = CaseRecord(
                case_id=case_id,
                status=CaseStatus.SKIP,
                elapsed_s=time.time() - t0,
                role=role,
                interface=interface,
                assistance=assistance,
                required=required,
                reason=str(exc) or "skipped",
            )
        except SuiteTimeout as exc:
            rec = CaseRecord(
                case_id=case_id,
                status=CaseStatus.TIMEOUT,
                elapsed_s=time.time() - t0,
                role=role,
                interface=interface,
                assistance=assistance,
                required=required,
                reason=str(exc) or "timeout",
            )
        except SuiteUnsupported as exc:
            rec = CaseRecord(
                case_id=case_id,
                status=CaseStatus.UNSUPPORTED,
                elapsed_s=time.time() - t0,
                role=role,
                interface=interface,
                assistance=assistance,
                required=required,
                reason=str(exc) or "unsupported",
            )
        except SuiteInvalidFixture as exc:
            rec = CaseRecord(
                case_id=case_id,
                status=CaseStatus.INVALID_FIXTURE,
                elapsed_s=time.time() - t0,
                role=role,
                interface=interface,
                assistance=assistance,
                required=required,
                reason=str(exc) or "invalid_fixture",
            )
        except (CheckFailure, AssertionError) as exc:
            rec = CaseRecord(
                case_id=case_id,
                status=CaseStatus.FAIL,
                elapsed_s=time.time() - t0,
                role=role,
                interface=interface,
                assistance=assistance,
                required=required,
                reason=str(exc) or "check_failed",
            )
        except Exception as exc:
            rec = CaseRecord(
                case_id=case_id,
                status=CaseStatus.ERROR,
                elapsed_s=time.time() - t0,
                role=role,
                interface=interface,
                assistance=assistance,
                required=required,
                reason=f"{type(exc).__name__}: {exc}",
            )
        self.records.append(rec)
        return rec

    def add_record(self, rec: CaseRecord) -> None:
        self.records.append(rec)

    def summarize(self) -> SuiteSummary:
        warnings: List[str] = []
        reliable = True

        if self.require_python_asserts and not runtime_assertions_enabled():
            reliable = False
            warnings.append("python_assertions_disabled_under_dash_O")

        # Always verify `require_check` actually raises `CheckFailure` under current runtime (`python` or `python -O`)
        _rc_caught = False
        try:
            require_check(False, "suite_runner_require_check_self_probe")
        except CheckFailure:
            _rc_caught = True
        if not _rc_caught:
            reliable = False
            warnings.append("require_check_self_probe_not_caught")

        if self.planted_failure_probe is not None:
            try:
                caught = bool(self.planted_failure_probe())
            except Exception as exc:
                caught = False
                warnings.append(f"planted_failure_probe_crashed({exc})")
            if not caught:
                reliable = False
                warnings.append("planted_failure_was_not_caught")

        counts: Dict[str, int] = {}
        for r in self.records:
            counts[r.status] = counts.get(r.status, 0) + 1

        # Separate targets from controls (R15): controls NEVER inflate devirt target numerator!
        targets = [r for r in self.records if r.role == CaseRole.TARGET]
        controls = [r for r in self.records if r.role != CaseRole.TARGET]

        valid_targets = [r for r in targets if r.status != CaseStatus.INVALID_FIXTURE]
        target_passed = sum(1 for r in valid_targets if r.status == CaseStatus.PASS)
        target_total = len(valid_targets)

        control_passed = sum(1 for r in controls if r.status == CaseStatus.PASS)
        control_total = len(controls)

        req_cases = [r for r in self.records if r.required]
        all_req_ok = (
            reliable
            and len(req_cases) > 0
            and all(r.status == CaseStatus.PASS for r in req_cases)
        )

        return SuiteSummary(
            suite_name=self.suite_name,
            records=list(self.records),
            evaluator_reliable=reliable,
            evaluator_warnings=warnings,
            target_passed=target_passed,
            target_total=target_total,
            control_passed=control_passed,
            control_total=control_total,
            status_counts=counts,
            all_required_passed=all_req_ok,
            elapsed_s=time.time() - self._t0,
        )


def sanitize_host_path(path: Optional[str]) -> str:
    """
    Strip machine-local directory prefixes (e.g. `C:\\Users\\...` or `D:\\...`) from
    paths before embedding into portable benchmark manifests (P1.2).
    """
    if not path:
        return ""
    return os.path.basename(str(path).replace("\\", "/"))


def build_interface_comparison_table(records: Sequence[CaseRecord]) -> Dict[str, Dict[str, str]]:
    """
    Build a per-case comparison matrix across `module`, `default_api`, and `agent`
    interfaces without EVER copying a PASS from one column into another (P0.3 / R11).
    """
    table: Dict[str, Dict[str, str]] = {}
    for r in records:
        row = table.setdefault(
            r.case_id,
            {"module": "NOT_MEASURED", "default_api": "NOT_MEASURED", "agent": "NOT_MEASURED"},
        )
        row[r.interface] = r.status
    return table
