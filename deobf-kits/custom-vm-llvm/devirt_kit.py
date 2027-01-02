"""
devirt_kit.py — High-level Agent Facade & CLI for `custom-vm-llvm`.

Wraps the full fail-closed devirtualization workflow into a single self-diagnosing
entry point so an agent (or human analyst) never needs to hand-wire 200 lines of
glue code:

    PE load / optional Unicorn EP unpack
      -> ConcolicLifter (auto VMP import thunk + static CRT memset/memcpy detection + CalleeSummary)
      -> optimize_ir_fixpoint + Level-1/Level-2 stack compaction
      -> DifferentialOracle(smart_api_args=True)
      -> CleanlinessReport (with exact escape_causes diagnostics)
      -> Fail-closed selective PE `.devirt` patching + on-disk verification + IDA script

Python API:
    sess = DevirtSession.from_pe("sample.exe", unpack_ep=True)
    rep = sess.lift_function(0x140014370, func_name="check_file", strict_jcc_guards=True)
    print(rep.to_json())
    patch_summary = sess.patch_pe("sample_devirt.exe", [rep], verify_on_disk=True)

CLI usage:
    python devirt_kit.py probe <pe_path> --va 0x140014370 [--unpack-ep]
    python devirt_kit.py lift  <pe_path> --va 0x140014370 [--name fn] [--mode auto|unroll|multi] \\
                               [--strict-jcc-guards] [--callee-summary sub_14000ea60:3:r1=512] \\
                               [--ir-out out.ll] [--json]
    python devirt_kit.py patch <pe_path> --out out_devirt.exe --spec plan.json [--verify-on-disk]
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import sys
import time
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

import pefile

_KIT_DIR = os.path.dirname(os.path.abspath(__file__))
if _KIT_DIR not in sys.path:
    sys.path.insert(0, _KIT_DIR)

from caller_key_slice import (
    build_msvc_string_sso_buf,
    build_msvc_wstring_sso_buf,
    build_win32_concolic_mocks,
)
from cfg_lifter import CFGLifter, ExternalCallSpec, LiftResult, compile_ll_to_coff_obj
from concolic_lifter import (
    ConcolicLifter,
    ConcolicLiftResult,
    _infer_leaf_callee_arity,
    _make_crt_memop_mock,
    _probe_static_crt_memop,
    _probe_text_vmp_import_thunk,
    _trace_execution_steps,
    build_vmp_string_decrypt_mock,
    find_min_rdtsc_seed,
    find_optimal_rdtsc_schedule,
)
from vip_cfg_lifter import (
    VIPCFGLifter,
    VIPCFGLiftResult,
    _partition_traces_into_vip_cfg,
    _trace_with_dispatch_snaps,
    detect_vip_register,
    detect_vip_registers,
)
from ir_passes import (
    _WIN32_NONCAPTURING_APIS,
    CalleeSummary,
    CleanlinessReport,
    analyze_ir_cleanliness,
    has_cobra,
    has_gamba,
)
from diff_oracle import (
    BufferSpec,
    CodeImage,
    DEFAULT_STUB_BASE,
    DifferentialOracle,
    DiffReport,
    MockFn,
    RDTSCSpec,
    TestVector,
)
from eval_harness import (
    IndependenceStatus,
    OnDiskStatus,
    OracleStatus,
    RecoveryScope,
    SeedSpec,
    UnsupportedImpact,
    audit_artifact_independence,
    classify_oracle_status,
    classify_recovery_scope,
    effective_input_fingerprint,
    evaluate_verification_outcomes,
    partition_seed_and_holdout,
    reconcile_patch_verification,
    vector_fingerprint,
)
from pe_devirt_patcher import (
    DevirtPatchSpec,
    discover_vmp_import_callsites,
    materialize_unpacked_pe_bytes,
    patch_pe_with_devirt_section,
)


def parse_callee_summary_spec(spec: str) -> Tuple[str, CalleeSummary]:
    """
    Parse a compact CLI/agent summary spec:
      "<name>:<arity>[:<tokens>]"
    Tokens (comma-separated):
      - `r<arg>=<bytes>`   -> read_bounds[arg] = bytes (e.g. `r1=512`)
      - `w<arg>=<bytes>`   -> write_bounds[arg] = bytes (e.g. `w0=256`)
      - `rsz<ptr>=<len>`   -> size_arg_for_read[ptr] = len (e.g. `rsz1=2`)
      - `wsz<ptr>=<len>`   -> size_arg_for_write[ptr] = len (e.g. `wsz0=2`)
      - `captures`         -> captures=True
      - `crt=memset|memcpy|memmove`
    Example: `sub_14000ea60:3:r1=512,w0=32` or `sub_140072e00:3:wsz0=2,crt=memset`
    """
    parts = [p.strip() for p in spec.split(":")]
    if len(parts) < 2 or not parts[0]:
        raise ValueError(f"Invalid callee summary spec {spec!r}; expected '<name>:<arity>[:<tokens>]'")
    name = parts[0].lstrip("@")
    arity = int(parts[1], 0)
    read_b: Dict[int, int] = {}
    write_b: Dict[int, int] = {}
    rsz: Dict[int, int] = {}
    wsz: Dict[int, int] = {}
    captures = False
    crt_kind = ""
    if len(parts) >= 3 and parts[2]:
        for tok in parts[2].split(","):
            tok = tok.strip()
            if not tok:
                continue
            if tok == "captures":
                captures = True
            elif tok.startswith("crt="):
                crt_kind = tok.split("=", 1)[1].strip().lower()
            elif tok.startswith("rsz") and "=" in tok:
                k, v = tok[3:].split("=", 1)
                rsz[int(k)] = int(v)
            elif tok.startswith("wsz") and "=" in tok:
                k, v = tok[3:].split("=", 1)
                wsz[int(k)] = int(v)
            elif tok.startswith("r") and "=" in tok:
                k, v = tok[1:].split("=", 1)
                read_b[int(k)] = int(v, 0)
            elif tok.startswith("w") and "=" in tok:
                k, v = tok[1:].split("=", 1)
                write_b[int(k)] = int(v, 0)
            else:
                raise ValueError(f"Unknown callee summary token {tok!r} in {spec!r}")
    return name, CalleeSummary(
        arity=arity,
        read_bounds=read_b,
        write_bounds=write_b,
        captures=captures,
        size_arg_for_read=rsz,
        size_arg_for_write=wsz,
        crt_kind=crt_kind,
    )


def _run_key(tv: TestVector, abi: str) -> Tuple[Any, ...]:
    """In-process comparison cache key, never a measure of holdout novelty."""
    return (
        vector_fingerprint(tv, abi=abi), tv.max_insns,
        tuple(sorted((k, id(fn)) for k, fn in tv.mock_overrides.items())),
        tuple(sorted((key, tuple(val)) for key, val in tv.watch_addrs.items())), tuple(tv.buffers),
        tuple(i for i, arg in enumerate(tv.args) if isinstance(arg, BufferSpec)),
    )


def parse_seed_spec(spec: str, idx: int = 0) -> TestVector:
    """
    Parse a compact CLI seed vector:
      comma-separated args where each arg is:
        - `buf:<size>` (zero buffer)
        - `wstr:<text>` (MSVC SSO std::wstring buffer)
        - `astr:<text>` (MSVC SSO std::string buffer)
        - `<int>` (hex or decimal integer)
    Example: `wstr:C:\\a,wstr:C:\\b,0,0` or `buf:0x1000,buf:0x1000,0,0`
    """
    args: List[Any] = []
    for raw in spec.split(","):
        tok = raw.strip()
        if not tok:
            continue
        if tok.startswith("buf:"):
            sz = int(tok[4:], 0)
            args.append(BufferSpec(bytes(sz)))
        elif tok.startswith("wstr:"):
            args.append(BufferSpec(build_msvc_wstring_sso_buf(tok[5:], 0x100)))
        elif tok.startswith("astr:"):
            args.append(BufferSpec(build_msvc_string_sso_buf(tok[5:].encode("utf-8"), 0x100)))
        else:
            args.append(int(tok, 0))
    while len(args) < 4:
        args.append(0)
    return TestVector(f"seed_{idx}", args)


def _extract_coff_func_code_and_reloc_mask(obj_bytes: bytes, func_name: str) -> Tuple[bytes, Set[int]]:
    """
    Independently parse an AMD64 COFF `.obj` to extract `(func_code_bytes, reloc_byte_offsets)`
    relative to `func_name`'s entry so on-disk PE provenance can verify that the machine code
    at `devirt_va` actually matches the freshly compiled `.obj` (modulo relocated immediates),
    catching unmodified PEs AND stale `.devirt` PEs from earlier builds!
    """
    machine, num_sec, _, sym_off, num_syms, opt_sz, _ = struct.unpack_from("<HHIIIHH", obj_bytes, 0)
    if machine != 0x8664:
        raise ValueError(f"Expected AMD64 COFF (0x8664), got 0x{machine:x}")
    sec_tbl = 20 + opt_sz
    sections: List[Dict[str, Any]] = []
    for i in range(num_sec):
        off = sec_tbl + i * 40
        vsize, _, raw_sz, raw_ptr, rel_ptr, _, num_rel, _, _ = struct.unpack_from("<IIIIIIHHI", obj_bytes, off + 8)
        data = obj_bytes[raw_ptr : raw_ptr + raw_sz] if (raw_ptr and raw_sz) else b""
        sections.append({"index": i + 1, "data": data, "rel_ptr": rel_ptr, "num_rel": num_rel})

    str_tbl = sym_off + num_syms * 18
    target_sec: Optional[int] = None
    target_val: int = 0
    idx = 0
    while idx < num_syms:
        soff = sym_off + idx * 18
        sname_raw = obj_bytes[soff : soff + 8]
        val, sec_num, _, _, aux = struct.unpack_from("<IhHBB", obj_bytes, soff + 8)
        zero, str_off = struct.unpack_from("<II", sname_raw, 0)
        if zero == 0:
            end = obj_bytes.find(b"\x00", str_tbl + str_off)
            sname = obj_bytes[str_tbl + str_off : end].decode(errors="ignore")
        else:
            sname = sname_raw.rstrip(b"\x00").decode(errors="ignore")
        if sec_num > 0 and (sname == func_name or sname == f"_{func_name}"):
            target_sec = sec_num
            target_val = val
            break
        idx += 1 + aux

    if target_sec is None or target_sec < 1 or target_sec > len(sections):
        raise KeyError(f"Symbol {func_name!r} not found in COFF .obj")
    sec = sections[target_sec - 1]
    code_bytes = sec["data"][target_val:]
    reloc_mask: Set[int] = set()
    for r_i in range(sec["num_rel"]):
        roff = sec["rel_ptr"] + r_i * 10
        r_va, _sym_i, r_type = struct.unpack_from("<IIH", obj_bytes, roff)
        rel_pos = r_va - target_val
        if rel_pos < 0 or rel_pos >= len(code_bytes):
            continue
        # AMD64 COFF relocation widths: ADDR64 (1) = 8B; ADDR32/ADDR32NB/REL32..REL32_5 (2..9) = 4B
        width = 8 if r_type == 1 else 4
        for b_i in range(width):
            if rel_pos + b_i < len(code_bytes):
                reloc_mask.add(rel_pos + b_i)
    return code_bytes, reloc_mask


def _read_va_bytes_from_image(img: CodeImage, va: int, size: int) -> bytes:
    for seg_va, seg_b in img.segments:
        if seg_va <= va and va + size <= seg_va + len(seg_b):
            off = va - seg_va
            return seg_b[off : off + size]
    return b""


def _audit_on_disk_pe_provenance(
    *,
    out_pe_path: str,
    orig_img: CodeImage,
    disk_img: CodeImage,
    orig_va: int,
    devirt_va: int,
    expected_devirt_sec_va: int,
    obj_bytes: bytes,
    func_name: str,
    expected_section_name: str = ".devirt",
) -> Dict[str, Any]:
    """
    Independent on-disk PE artifact provenance audit (P0):
      1. Confirms the appended executable `.devirt` (or non-colliding `.devirtN`)
         section exists in `out_pe_path` on disk and contains `devirt_va`
         (matching `expected_devirt_sec_va` when specified, even if an earlier
         section already carried the name `.devirt`).
      2. Confirms the entry bytes at `orig_va` on disk were ACTUALLY patched (differ
         from `orig_img` AND decode as a detour jump targeting `devirt_va` for `E9`).
      3. Confirms the non-relocated machine code bytes at `devirt_va` on disk match
         the freshly compiled COFF `obj_bytes` byte-for-byte (rejecting both untouched
         original PEs and stale `.devirt` PEs from earlier builds!).
    """
    errors: List[str] = []
    devirt_sec_present = False
    entry_bytes_patched = False
    devirt_code_matches_obj = False

    # 1. Structural `.devirt` section check via independent `pefile.PE` readback
    pe_d = None
    try:
        pe_d = pefile.PE(out_pe_path, fast_load=True)
        ib = pe_d.OPTIONAL_HEADER.ImageBase
        target_name = expected_section_name or ".devirt"
        dev_secs = [
            s for s in pe_d.sections
            if s.Name.rstrip(b"\x00").decode(errors="ignore") == target_name
        ]
        if not dev_secs and target_name != ".devirt":
            dev_secs = [
                s for s in pe_d.sections
                if s.Name.rstrip(b"\x00").decode(errors="ignore").startswith(".devirt")
            ]
        dev_sec = None
        if dev_secs:
            if expected_devirt_sec_va:
                dev_sec = next(
                    (s for s in dev_secs if (ib + s.VirtualAddress) == expected_devirt_sec_va),
                    None,
                )
            if dev_sec is None:
                dev_sec = next(
                    (
                        s for s in dev_secs
                        if (ib + s.VirtualAddress)
                        <= devirt_va
                        < (ib + s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData))
                    ),
                    None,
                )
            if dev_sec is None:
                dev_sec = dev_secs[-1]
        if dev_sec is None:
            errors.append("missing_devirt_section_on_disk")
        else:
            sec_lo = ib + dev_sec.VirtualAddress
            sec_sz = max(dev_sec.Misc_VirtualSize, dev_sec.SizeOfRawData)
            sec_hi = sec_lo + sec_sz
            is_exec = bool(dev_sec.Characteristics & 0x20000000)
            if not is_exec:
                errors.append("devirt_section_not_executable")
            elif expected_devirt_sec_va and sec_lo != expected_devirt_sec_va:
                errors.append(f"devirt_section_va_mismatch(disk=0x{sec_lo:x},expected=0x{expected_devirt_sec_va:x})")
            elif not (sec_lo <= devirt_va < sec_hi):
                errors.append(f"devirt_va_outside_section(devirt_va=0x{devirt_va:x},sec=[0x{sec_lo:x},0x{sec_hi:x}))")
            else:
                devirt_sec_present = True
    except Exception as exc:
        errors.append(f"pe_readback_error({exc})")
    finally:
        if pe_d is not None:
            pe_d.close()

    # 2. Entry detour byte check at `orig_va`: MUST differ from original and jump to `devirt_va`
    orig_entry_b = _read_va_bytes_from_image(orig_img, orig_va, 14)
    disk_entry_b = _read_va_bytes_from_image(disk_img, orig_va, 14)
    if not disk_entry_b:
        errors.append(f"orig_va_unmapped_on_disk(0x{orig_va:x})")
    elif disk_entry_b[0] == 0xE9 and len(disk_entry_b) >= 5:
        if orig_entry_b and disk_entry_b[:5] == orig_entry_b[:5]:
            errors.append(f"entry_bytes_unchanged_at_orig_va(0x{orig_va:x})")
        else:
            rel32 = struct.unpack_from("<i", disk_entry_b, 1)[0]
            jmp_tgt = (orig_va + 5 + rel32) & 0xFFFFFFFFFFFFFFFF
            if jmp_tgt == devirt_va:
                entry_bytes_patched = True
            else:
                errors.append(f"entry_jmp_target_mismatch(got=0x{jmp_tgt:x},expected=0x{devirt_va:x})")
    elif len(disk_entry_b) >= 14 and disk_entry_b[:6] == b"\xFF\x25\x00\x00\x00\x00":
        if orig_entry_b and len(orig_entry_b) >= 14 and disk_entry_b[:14] == orig_entry_b[:14]:
            errors.append(f"entry_bytes_unchanged_at_orig_va(0x{orig_va:x})")
        else:
            abs_tgt = struct.unpack_from("<Q", disk_entry_b, 6)[0]
            if abs_tgt == devirt_va:
                entry_bytes_patched = True
            else:
                errors.append(f"entry_abs_jmp_target_mismatch(got=0x{abs_tgt:x},expected=0x{devirt_va:x})")
    elif orig_entry_b and disk_entry_b[:5] == orig_entry_b[:5]:
        errors.append(f"entry_bytes_unchanged_at_orig_va(0x{orig_va:x})")
    else:
        errors.append(f"entry_not_recognized_detour(bytes={disk_entry_b[:6].hex()})")

    # 3. On-disk code bytes at `devirt_va` match freshly compiled COFF `.obj` (modulo relocations)
    try:
        exp_code, reloc_mask = _extract_coff_func_code_and_reloc_mask(obj_bytes, func_name)
        if not exp_code:
            errors.append("empty_expected_coff_code")
        else:
            disk_code = _read_va_bytes_from_image(disk_img, devirt_va, len(exp_code))
            if len(disk_code) != len(exp_code):
                errors.append(f"devirt_code_unmapped_or_truncated(got={len(disk_code)},want={len(exp_code)})")
            else:
                mismatches = [
                    i for i in range(len(exp_code))
                    if i not in reloc_mask and disk_code[i] != exp_code[i]
                ]
                if mismatches:
                    errors.append(
                        f"devirt_code_mismatch_vs_obj(first_off={mismatches[0]},count={len(mismatches)}/{len(exp_code)})"
                    )
                else:
                    devirt_code_matches_obj = True
    except Exception as exc:
        errors.append(f"coff_code_audit_error({exc})")

    return {
        "devirt_section_present": devirt_sec_present,
        "entry_bytes_patched": entry_bytes_patched,
        "devirt_code_matches_obj": devirt_code_matches_obj,
        "errors": errors,
    }


def _clone_image(base: CodeImage, entry_va: int) -> CodeImage:
    return CodeImage(
        base.segments,
        entry_va=entry_va,
        iat_stubs=base.iat_stubs,
        ro_ranges=base.ro_ranges,
        rwx_exec_ranges=base.rwx_exec_ranges,
        image_base=base.image_base,
        sys_exports=base.sys_exports,
        oep_va=base.oep_va,
        exec_sections=base.exec_sections,
        spoof_cpuid=base.spoof_cpuid,
    )


@dataclass
class DevirtFunctionReport:
    va: int
    func_name: str
    mode: str
    lift_time_s: float
    steps_lifted: int
    opt_ir_insns: int
    paths_lifted: int
    auto_discovered_seeds: int
    vm_jccs_guarded: int
    partial_guards: int
    uncovered_bails: int
    verified: bool
    diff_passed: int
    diff_total: int
    avg_orig_insns: float
    avg_cand_insns: float
    reduction_pct: float
    diff_failures: List[str]
    patch_eligible: bool
    skip_reason: str
    cleanliness: Optional[CleanlinessReport]
    discovered_callees: Dict[int, str]
    callee_summaries: Dict[str, CalleeSummary]
    ir_path: Optional[str] = None
    trace_complete: bool = True
    trace_error: str = ""
    unsupported_insns: List[str] = field(default_factory=list)
    unsupported_impact: str = UnsupportedImpact.NONE
    unguarded_jccs: int = 0
    unguarded_jcc_vas: List[int] = field(default_factory=list)
    oracle_status: str = OracleStatus.NOT_RUN
    recovery_scope: str = RecoveryScope.COMPLETE
    scope_gaps: List[str] = field(default_factory=list)
    independence_status: str = IndependenceStatus.UNKNOWN
    independence_reasons: List[str] = field(default_factory=list)
    execution_success: bool = False
    reference_errors: List[Dict[str, Any]] = field(default_factory=list)
    attempted_verify_vectors: int = 0
    generalization_verified: bool = False
    verify_summary: Optional[Dict[str, Any]] = None
    vector_split_audit: Optional[Dict[str, Any]] = None
    blocking_reasons: List[Dict[str, str]] = field(default_factory=list)
    verify_env: Dict[str, Any] = field(default_factory=dict)
    selected_backend: str = ""
    vip_reg: Optional[str] = None
    rolling_key_reg: Optional[str] = None
    natural_loops: List[Dict[str, Any]] = field(default_factory=list)
    fixpoint_converged: Optional[bool] = None
    fixpoint_phase_status: Dict[str, str] = field(default_factory=dict)
    unsupported_records: List[Dict[str, str]] = field(default_factory=list)
    lift_result: Optional[Any] = field(default=None, repr=False)
    diff_report: Optional[DiffReport] = field(default=None, repr=False)
    verify_vectors: List[TestVector] = field(default_factory=list, repr=False)
    seed_replay_vectors: List[TestVector] = field(default_factory=list, repr=False)
    stop_vas: Optional[set] = field(default=None, repr=False)
    stopped_at_stop_vas: List[int] = field(default_factory=list)
    fixed_rdtsc: Optional[int] = field(default=None, repr=False)
    mock_overrides: Dict[str, MockFn] = field(default_factory=dict, repr=False)
    address_mock_overrides: Dict[int, Tuple[str, MockFn]] = field(default_factory=dict, repr=False)

    def to_dict(self) -> Dict[str, Any]:
        cr = self.cleanliness
        return {
            "va": hex(self.va),
            "func_name": self.func_name,
            "mode": self.mode,
            "selected_backend": self.selected_backend or self.mode,
            "vip_reg": self.vip_reg,
            "rolling_key_reg": self.rolling_key_reg,
            "natural_loops": list(self.natural_loops),
            "fixpoint_converged": self.fixpoint_converged,
            "fixpoint_phase_status": dict(self.fixpoint_phase_status),
            "lift_time_s": round(self.lift_time_s, 3),
            "steps_lifted": self.steps_lifted,
            "opt_ir_insns": self.opt_ir_insns,
            "paths_lifted": self.paths_lifted,
            "auto_discovered_seeds": self.auto_discovered_seeds,
            "vm_jccs_guarded": self.vm_jccs_guarded,
            "partial_guards": self.partial_guards,
            "uncovered_bails": self.uncovered_bails,
            "trace_complete": self.trace_complete,
            "trace_error": self.trace_error,
            "stopped_at_stop_vas": [hex(v) for v in self.stopped_at_stop_vas],
            "unsupported_insns_count": len(self.unsupported_insns),
            "unsupported_insns_sample": list(self.unsupported_insns[:10]),
            "unsupported_records_sample": list(self.unsupported_records[:10]),
            "unsupported_impact": self.unsupported_impact,
            "unguarded_jccs": self.unguarded_jccs,
            "unguarded_jcc_vas": [hex(v) for v in self.unguarded_jcc_vas[:16]],
            # `verified` is retained for backwards compatibility and strictly reflects
            # `oracle_status == "passed"` (tested vectors matched); consult `recovery_scope`
            # and `independence_status` before claiming full semantic recovery!
            "verified": self.verified,
            "oracle_status": self.oracle_status,
            "recovery_scope": self.recovery_scope,
            "scope_gaps": list(self.scope_gaps),
            "independence_status": self.independence_status,
            "independence_reasons": list(self.independence_reasons),
            "execution_success": self.execution_success,
            "diff_passed": self.diff_passed,
            "diff_total": self.diff_total,
            "attempted_verify_vectors": self.attempted_verify_vectors,
            "generalization_verified": self.generalization_verified,
            "verify_summary": self.verify_summary,
            "avg_orig_insns": round(self.avg_orig_insns, 1),
            "avg_cand_insns": round(self.avg_cand_insns, 1),
            "reduction_pct": round(self.reduction_pct, 2),
            "diff_failures": list(self.diff_failures),
            "reference_errors": list(self.reference_errors),
            "vector_split_audit": self.vector_split_audit,
            "blocking_reasons": list(self.blocking_reasons),
            "verify_env": dict(self.verify_env),
            "patch_eligible": self.patch_eligible,
            "skip_reason": self.skip_reason,
            "cleanliness": (
                {
                    "clean": cr.clean,
                    "opt_ir_insns": cr.opt_ir_insns,
                    "total_stores": cr.total_stores,
                    "stack_allocas": [[nm, sz] for nm, sz in cr.stack_allocas],
                    "remaining_memset_bytes": cr.remaining_memset_bytes,
                    "leaked_vmp_addr_stores": cr.leaked_vmp_addr_stores,
                    "stack_escaped": cr.stack_escaped,
                    "escape_causes": list(cr.escape_causes),
                    "uncovered_guards": cr.uncovered_guards,
                    "summary": cr.summary(),
                }
                if cr is not None
                else None
            ),
            "discovered_callees": {hex(k): v for k, v in sorted(self.discovered_callees.items())},
            "callee_summaries": {
                k: {
                    "arity": v.arity,
                    "read_bounds": v.read_bounds,
                    "write_bounds": v.write_bounds,
                    "captures": v.captures,
                    "crt_kind": v.crt_kind,
                }
                for k, v in sorted(self.callee_summaries.items())
            },
            "ir_path": self.ir_path,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)


class DevirtSession:
    """
    Reusable fail-closed devirtualization session over one PE binary (packed or unpacked).
    """

    def __init__(
        self,
        image: CodeImage,
        pe_path: Optional[str] = None,
        unpacked_raw_img: Optional[bytes] = None,
        abi: str = "win64",
        mock_handlers: Optional[Dict[str, MockFn]] = None,
        callee_summaries: Optional[Dict[str, CalleeSummary]] = None,
        api_arities: Optional[Dict[str, int]] = None,
    ):
        self.image = image
        self.pe_path = pe_path
        self.unpacked_raw_img = unpacked_raw_img
        self.abi = abi
        self.mock_handlers: Dict[str, MockFn] = (
            dict(mock_handlers) if mock_handlers is not None else build_win32_concolic_mocks()
        )
        self.callee_summaries: Dict[str, CalleeSummary] = dict(callee_summaries or {})
        self.api_arities: Dict[str, int] = dict(api_arities or {})
        # Sync explicit `api_arities` <-> `callee_summaries` so both emitter and oracle agree!
        # Fail-closed: bare `api_arities` only constrains argument count, NEVER memory effects!
        # Setting `captures=True` guarantees LLVM never stamps `memory(inaccessiblemem: read)`
        # and DSE/coalescing/compaction never assume zero stack reads/writes on out-param callees.
        norm_sums = {k.lower().lstrip("@"): k for k in self.callee_summaries}
        for k, ar in self.api_arities.items():
            kl = k.lower().lstrip("@")
            if kl not in norm_sums:
                self.callee_summaries[k] = CalleeSummary(arity=int(ar), captures=True)
                norm_sums[kl] = k
        for k, cs in self.callee_summaries.items():
            if k not in self.api_arities and cs.arity >= 0:
                self.api_arities[k] = int(cs.arity)

    @classmethod
    def from_pe(
        cls,
        pe_path: str,
        unpack_ep: bool = False,
        stop_on_text: bool = True,
        spoof_cpuid: bool = True,
        abi: str = "win64",
        extra_mocks: Optional[Dict[str, MockFn]] = None,
        callee_summaries: Optional[Dict[str, CalleeSummary]] = None,
        api_arities: Optional[Dict[str, int]] = None,
        ep_timeout_s: int = 120,
    ) -> "DevirtSession":
        """Load an x64 PE from disk (optionally running static Unicorn EP unpacking)."""
        if unpack_ep:
            img = CodeImage.from_pe_after_ep(
                pe_path,
                target_entry_va=0,
                stop_on_text=stop_on_text,
                spoof_cpuid=spoof_cpuid,
                timeout_s=ep_timeout_s,
            )
            unpacked_raw = img.segments[0][1] if img.segments else None
        else:
            img = CodeImage.from_pe(pe_path, entry_va=0)
            img.spoof_cpuid = spoof_cpuid
            unpacked_raw = None

        mocks = build_win32_concolic_mocks()
        if extra_mocks:
            mocks.update(extra_mocks)
        return cls(
            image=img,
            pe_path=pe_path,
            unpacked_raw_img=unpacked_raw,
            abi=abi,
            mock_handlers=mocks,
            callee_summaries=callee_summaries,
            api_arities=api_arities,
        )

    def _build_callee_mocks(
        self,
        discovered: Dict[int, str],
        summaries: Dict[str, CalleeSummary],
        extra_mocks: Optional[Dict[str, MockFn]] = None,
    ) -> Tuple[Dict[str, MockFn], Dict[int, Tuple[str, MockFn]]]:
        cand_mocks = dict(self.mock_handlers)
        if extra_mocks:
            cand_mocks.update(extra_mocks)
        addr_mocks: Dict[int, Tuple[str, MockFn]] = {}
        norm_sums = {k.lower(): v for k, v in summaries.items()}
        for va, snm in discovered.items():
            cs = norm_sums.get(snm.lower())
            if snm in cand_mocks:
                fn = cand_mocks[snm]
            elif cs is not None and not cs.returns_value:
                from unicorn import x86_const as _uc_x86
                fn = lambda _u, _a, _s, _rax=_uc_x86.UC_X86_REG_RAX: _u.reg_read(_rax)
                cand_mocks[snm] = fn
            elif cs is not None and cs.crt_kind in ("memset", "memcpy", "memmove"):
                fn = _make_crt_memop_mock(cs.crt_kind)
                cand_mocks[snm] = fn
            else:
                def _default_arg0(_u, a, _s):
                    return a[0] if (a and 0x10000 <= a[0] < 0x7FFFFFFFFFFF) else 0
                fn = _default_arg0
                cand_mocks[snm] = fn
            # NEVER place IAT / synthetic COFF stub addresses (`DEFAULT_STUB_BASE` range)
            # into `addr_mocks`: `cand_raw` allocates its own COFF stubs in that exact
            # range (possibly in a different symbol order!), so an address mock there
            # would hijack and swap external APIs on the candidate image!
            if va in self.image.iat_stubs or (DEFAULT_STUB_BASE <= va < DEFAULT_STUB_BASE + 0x40000):
                continue
            addr_mocks[va] = (snm, fn)
        # Also bind any `self.image.sys_exports` whose short/full name has an explicit
        # mock handler (or default Win32 mock) so holdout branches reaching an unvisited
        # system DLL export never fault on an unmapped DLL address during verification!
        for sva, full_nm in self.image.sys_exports.items():
            if sva in addr_mocks or sva in self.image.iat_stubs or (DEFAULT_STUB_BASE <= sva < DEFAULT_STUB_BASE + 0x40000):
                continue
            snm = full_nm.split("!")[-1]
            fn = cand_mocks.get(full_nm) or cand_mocks.get(snm)
            if fn is not None:
                addr_mocks[sva] = (snm, fn)
        return cand_mocks, addr_mocks

    def probe_va(self, va: int, max_steps: int = 50_000) -> Dict[str, Any]:
        """Quickly classify a target VA (VMP import thunk, static CRT memop, leaf, or VM trace)."""
        vm_ranges = [(lo, hi) for nm, lo, hi in self.image.exec_sections if nm.lower() != ".text"]
        vmp_imp = _probe_text_vmp_import_thunk(self.image, va, vm_ranges)
        crt_kind = _probe_static_crt_memop(self.image, va, abi=self.abi)
        leaf_arity, leaf_non_deref = _infer_leaf_callee_arity(self.image, va, abi=self.abi)

        img_fn = _clone_image(self.image, va)
        seed = TestVector("probe", [BufferSpec(bytes(0x1000)), BufferSpec(bytes(0x1000)), 0, 0], max_insns=max_steps)
        disc: Dict[int, str] = {}
        auto_s: Dict[str, CalleeSummary] = {}
        steps, _, wpages, rv, err = _trace_execution_steps(
            img_fn,
            va,
            seed,
            abi=self.abi,
            mock_handlers=self.mock_handlers,
            auto_outline_vm_exits=True,
            max_steps=max_steps,
            discovered_callees=disc,
            auto_callee_summaries=auto_s,
        )
        return {
            "va": hex(va),
            "vmp_import_thunk": {"api_va": hex(vmp_imp[0]), "api_name": vmp_imp[1]} if vmp_imp else None,
            "static_crt_memop": crt_kind,
            "leaf_arity": leaf_arity,
            "leaf_non_deref": leaf_non_deref,
            "trace_steps": len(steps),
            "trace_ok": (err == ""),
            "trace_error": err,
            "trace_ret": hex(rv),
            "written_pages": len(wpages),
            "discovered_callees": {hex(k): v for k, v in sorted(disc.items())},
            "auto_crt_summaries": {k: v.crt_kind for k, v in sorted(auto_s.items())},
            "mba_backends": {"cobra": has_cobra(), "gamba": has_gamba(), "simba_z3": True},
        }

    def default_verify_vectors(
        self,
        img_fn: CodeImage,
        orc: DifferentialOracle,
        seeds: Sequence[TestVector],
        max_insns: int = 250_000,
        ref_errors_out: Optional[List[Dict[str, Any]]] = None,
        ref_error_vectors_out: Optional[List[Tuple[TestVector, str]]] = None,
    ) -> List[TestVector]:
        """
        Build genuinely discriminating verification vectors deduplicated by
        materialized execution-state fingerprint (P0.4):
          - Respects seed argument shape: integer seeds get diverse integer holdouts
            (negative, zero, small/large scalars), while buffer seeds get distinct
            non-overlapping buffer addresses AND distinct contents so even a scalar
            identity function (`f(x) = x`) sees distinct register values!
          - Any candidate on which the original reference function fails is recorded
            in `ref_errors_out` / `ref_error_vectors_out` rather than silently disappearing.
        """
        cands = list(seeds)
        if len(cands) < 3:
            ref_seed = seeds[0] if seeds else None
            has_buf_arg = (
                ref_seed is not None
                and any(
                    isinstance(a, BufferSpec) or (isinstance(a, str) and a in ref_seed.buffers)
                    for a in ref_seed.args
                )
            )
            if ref_seed is not None and ref_seed.args and not has_buf_arg:
                arity = len(ref_seed.args)
                mask = 0xFFFFFFFFFFFFFFFF if self.abi in ("win64", "sysv64") else 0xFFFFFFFF
                scal_vals = [7, 13, 1, 2, 5, 9]
                int_presets = [
                    ("auto_zero", [0] * arity),
                    ("auto_scalars", [scal_vals[i] if i < len(scal_vals) else (i + 3) for i in range(arity)]),
                    ("auto_neg", [((-5 - i * 3) & mask) for i in range(arity)]),
                ]
                for nm, vals in int_presets:
                    cands.append(TestVector(nm, vals, max_insns=max_insns))
            elif ref_seed is not None and ref_seed.args and has_buf_arg:
                # Preserve exact per-position argument types (buffers vs integers vs named buffer refs)
                # so `[buf, int]` functions (e.g. `sum(arr, n)`) NEVER receive a pointer `0x60022000`
                # in their integer length parameter while still testing distinct addresses & bytes!
                wpath = ("C:\\Temp\\probe.bin\x00".encode("utf-16le") + bytes(0x1000))[:0x1000]
                alt_buf = (b"REARTEX_PROBE_ALT_01\x00" + bytes(0x1000))[:0x1000]
                num_pat_1 = (struct.pack("<8i", 3, 7, 11, 19, 23, 29, 31, 37) * 16)[:0x1000]
                num_pat_2 = (struct.pack("<8i", -5, 13, 42, 7, 100, -1, 17, 64) * 16)[:0x1000]

                # Compute safe element bound from smallest buffer in `ref_seed`
                buf_sizes: List[int] = []
                for a in ref_seed.args:
                    if isinstance(a, BufferSpec):
                        buf_sizes.append(a.size if a.size is not None else len(a.initial))
                    elif isinstance(a, str) and a in ref_seed.buffers:
                        bs = ref_seed.buffers[a]
                        buf_sizes.append(bs.size if bs.size is not None else len(bs.initial))
                min_buf_sz = min(buf_sizes) if buf_sizes else 64
                max_safe_cnt = max(1, min(min_buf_sz // 8, 8))
                is_classic_win32_4arg = (
                    len(ref_seed.args) == 4
                    and isinstance(ref_seed.args[0], BufferSpec)
                    and isinstance(ref_seed.args[1], BufferSpec)
                    and not isinstance(ref_seed.args[2], (BufferSpec, str))
                    and not isinstance(ref_seed.args[3], (BufferSpec, str))
                    and (ref_seed.args[0].size or len(ref_seed.args[0].initial)) >= 0x1000
                )

                def _make_buf_for_preset(bs: BufferSpec, p_idx: int, slot_idx: int, base_va: int) -> BufferSpec:
                    sz = bs.size if bs.size is not None else max(len(bs.initial), 64)
                    addr = base_va + slot_idx * 0x2000
                    if p_idx == 0:
                        data = bytes(min(sz, 0x1000))
                    elif p_idx == 1:
                        pat = alt_buf if (sz >= 0x1000 and slot_idx == 0) else (bytes(sz) if (is_classic_win32_4arg and slot_idx == 1) else num_pat_1)
                        data = pat[:sz]
                    else:
                        pat = wpath if (sz >= 0x1000 and slot_idx == 0) else (bytes(sz) if (is_classic_win32_4arg and slot_idx == 1) else num_pat_2)
                        data = pat[:sz]
                    return BufferSpec(data, size=sz, addr=addr)

                def _make_int_for_preset(seed_int: int, p_idx: int, arg_idx: int) -> int:
                    if is_classic_win32_4arg:
                        presets_w = [(0, 0), (1, 2), (7, 11)]
                        return presets_w[p_idx][0 if arg_idx == 2 else 1]
                    if p_idx == 0:
                        return 0
                    if 0 <= seed_int <= 64:
                        # Likely a count, capacity, opcode, or small threshold — stay safely in-bounds!
                        v1 = max(1, min(seed_int // 2 if seed_int >= 2 else (2 if seed_int == 1 else 1), max_safe_cnt))
                        v2 = max(1, min((seed_int - 1) if seed_int > 2 else (seed_int + 1), max_safe_cnt))
                        if v2 == v1:
                            v2 = min(v1 + 1, max_safe_cnt)
                        return v1 if p_idx == 1 else v2
                    return (1 + arg_idx) if p_idx == 1 else (3 + arg_idx * 2)

                preset_specs = [
                    ("auto_zero", 0, 0x60020000),
                    ("auto_scalars", 1, 0x60040000),
                    ("auto_wpath", 2, 0x60060000),
                ]
                for pname, p_idx, base_va in preset_specs:
                    p_bufs: Dict[str, BufferSpec] = {}
                    slot_cursor = 0
                    for bname, bspec in ref_seed.buffers.items():
                        p_bufs[bname] = _make_buf_for_preset(bspec, p_idx, slot_cursor, base_va)
                        slot_cursor += 1
                    p_args: List[Any] = []
                    for ai, a in enumerate(ref_seed.args):
                        if isinstance(a, BufferSpec):
                            p_args.append(_make_buf_for_preset(a, p_idx, slot_cursor, base_va))
                            slot_cursor += 1
                        elif isinstance(a, str) and a in p_bufs:
                            p_args.append(a)
                        else:
                            p_args.append(_make_int_for_preset(int(a), p_idx, ai))
                    cands.append(TestVector(pname, p_args, buffers=p_bufs, max_insns=max_insns))
            else:
                # Fallback when no seed was supplied: Win32-style 2-buffer + 2-scalar probes
                wpath = ("C:\\Temp\\probe.bin\x00".encode("utf-16le") + bytes(0x1000))[:0x1000]
                alt_buf = (b"REARTEX_PROBE_ALT_01\x00" + bytes(0x1000))[:0x1000]
                cands.extend([
                    TestVector(
                        "auto_zero",
                        [
                            BufferSpec(bytes(0x1000), addr=0x60020000),
                            BufferSpec(bytes(0x1000), addr=0x60022000),
                            0,
                            0,
                        ],
                        max_insns=max_insns,
                    ),
                    TestVector(
                        "auto_scalars",
                        [
                            BufferSpec(alt_buf, addr=0x60040000),
                            BufferSpec(bytes(0x1000), addr=0x60042000),
                            1,
                            2,
                        ],
                        max_insns=max_insns,
                    ),
                    TestVector(
                        "auto_wpath",
                        [
                            BufferSpec(wpath, addr=0x60060000),
                            BufferSpec(bytes(0x1000), addr=0x60062000),
                            7,
                            11,
                        ],
                        max_insns=max_insns,
                    ),
                ])
        good: List[TestVector] = []
        seen_fps: Set[Tuple[Any, ...]] = set()
        for tv in cands:
            fp = _run_key(tv, self.abi)
            if fp in seen_fps:
                continue
            seen_fps.add(fp)
            r = orc.run_one(img_fn, tv)
            if r.ok:
                good.append(tv)
            else:
                if ref_errors_out is not None:
                    ref_errors_out.append({"vector": tv.name, "stage": "default_vector_probe", "error": r.error})
                if ref_error_vectors_out is not None:
                    ref_error_vectors_out.append((tv, r.error))
        return good

    def lift_function(
        self,
        va: int,
        func_name: Optional[str] = None,
        seeds: Optional[Sequence[TestVector]] = None,
        mode: str = "auto",  # "auto" | "unroll" | "multi" | "vip_cfg" | "static_cfg"
        strict_jcc_guards: bool = True,
        guard_vm_jcc: bool = True,
        auto_discover_branches: bool = True,
        max_branches: int = 6,
        max_steps: int = 250_000,
        chunk_steps: int = 4000,
        callee_summaries: Optional[Dict[str, CalleeSummary]] = None,
        mock_overrides: Optional[Dict[str, MockFn]] = None,
        stop_vas: Optional[Iterable[int]] = None,
        allow_api_return_flipping: bool = True,
        verify: bool = True,
        verify_vectors: Optional[Sequence[TestVector]] = None,
        smart_api_args: bool = True,
        save_ir_path: Optional[str] = None,
        max_compile_ir_insns: int = 25_000,
        fixed_rdtsc: Optional[Any] = None,  # None | int | Sequence[int] | "auto"
        vip_reg: Optional[Any] = None,  # None | str | Sequence[str]
        rolling_key_reg: Optional[str] = None,
        auto_detect_rolling_key: bool = True,
        allow_multi_vip: bool = True,
        auto_vip_cfg: bool = True,
        auto_static_cfg_fallback: bool = True,
        external_calls: Optional[Dict[int, ExternalCallSpec]] = None,
        address_mocks: Optional[Dict[int, Tuple[str, MockFn]]] = None,
        string_decrypt_overrides: Optional[Dict[int, Tuple[str, Dict[int, bytes]]]] = None,
        parallel_seeds: str = "auto",
        effective_seed_audit_limit: int = 256,
        reg_track_unique_pc_limit: int = 65_536,
    ) -> DevirtFunctionReport:
        """
        Unified high-level lifting facade (P0.3) supporting ALL kit backends through
        ONE fail-closed verification, cleanliness, independence, and patch-eligibility gate:
          - `mode="auto"` (default): runs guarded multi-branch concolic lifting with Z3
            discovery; when incomplete (`uncovered_bails > 0`) and `auto_discover_branches=True`,
            automatically promotes cyclic VM loops to `VIPCFGLifter` (feeding all Z3-discovered
            seeds into it!) or direct-CFG native loops to `CFGLifter` when strictly more complete.
          - `mode="vip_cfg"`: directly invokes `VIPCFGLifter` (cyclic VIP loop recovery).
          - `mode="static_cfg"`: directly invokes `CFGLifter` (static multi-branch/loop CFG).
          - `mode="multi"` / `mode="unroll"`: directly invokes `ConcolicLifter`.
        """
        if mode not in ("auto", "unroll", "multi", "vip_cfg", "static_cfg"):
            raise ValueError(f"Unsupported lift mode: {mode!r}")

        t0 = time.time()
        fname = func_name or f"devirt_{va:x}"
        eff_seeds = list(seeds) if seeds else [
            TestVector("s0", [BufferSpec(bytes(0x1000)), BufferSpec(bytes(0x1000)), 0, 0], max_insns=max_steps)
        ]
        eff_mocks = {**self.mock_handlers, **(mock_overrides or {})}
        eff_sums = {**self.callee_summaries, **(callee_summaries or {})}
        img_fn = _clone_image(self.image, va)
        stop_set = set(stop_vas) if stop_vas else None
        eff_vm_r = [(lo, hi) for nm, lo, hi in self.image.exec_sections if nm.lower() != ".text"]
        if not eff_vm_r:
            eff_vm_r = list(self.image.rwx_exec_ranges)

        eff_str_addr_mocks: Dict[int, Tuple[str, MockFn]] = {}
        if address_mocks:
            for d_va, (d_name, d_fn) in address_mocks.items():
                eff_str_addr_mocks[int(d_va)] = (str(d_name), d_fn)
        if string_decrypt_overrides:
            for d_va, (d_name, d_map) in string_decrypt_overrides.items():
                eff_str_addr_mocks[int(d_va)] = (
                    str(d_name),
                    build_vmp_string_decrypt_mock(d_map),
                )

        eff_rdtsc: RDTSCSpec = None
        if fixed_rdtsc == "auto":
            eff_rdtsc, _ = find_optimal_rdtsc_schedule(
                img_fn,
                va,
                eff_seeds[0],
                abi=self.abi,
                mock_handlers=eff_mocks,
                address_mocks=eff_str_addr_mocks or None,
                auto_outline_vm_exits=True,
                probe_max_steps=max_steps,
            )
        elif isinstance(fixed_rdtsc, (list, tuple)):
            eff_rdtsc = [int(x) for x in fixed_rdtsc]
        elif fixed_rdtsc is not None:
            eff_rdtsc = int(fixed_rdtsc)

        static_known_arities: Dict[str, int] = {}

        def _auto_build_static_external_calls() -> Dict[int, ExternalCallSpec]:
            ext: Dict[int, ExternalCallSpec] = {}
            _void_preserve_rax_names = {
                "__security_check_cookie",
                "_security_check_cookie",
                "__chkstk",
                "_chkstk",
                "___chkstk_ms",
                "__GSHandlerCheck",
            }
            norm_sums_static = {k.lower(): v for k, v in eff_sums.items()}
            norm_api_arities = {k.lower(): int(v) for k, v in self.api_arities.items()}
            str_override_vas = {int(v) for v in (string_decrypt_overrides or {}).keys()}

            def _resolve_static_arity(sym_name: str, default_n: int = 4) -> Tuple[int, bool]:
                low = sym_name.lower()
                cs_s = norm_sums_static.get(low)
                ret_v = (
                    cs_s.returns_value
                    if cs_s is not None
                    else (sym_name not in _void_preserve_rax_names and low not in _void_preserve_rax_names)
                )
                if low in norm_api_arities:
                    return norm_api_arities[low], ret_v
                if cs_s is not None and cs_s.arity >= 0:
                    return int(cs_s.arity), ret_v
                if low in _WIN32_NONCAPTURING_APIS:
                    return int(_WIN32_NONCAPTURING_APIS[low][0]), ret_v
                return default_n, ret_v

            for iva, full in (img_fn.iat_stubs or {}).items():
                snm = full.split("!")[-1]
                n_a, rv_a = _resolve_static_arity(snm, 4)
                ext[iva] = ExternalCallSpec(name=snm, num_args=n_a, returns_value=rv_a)
            for sva, full in (img_fn.sys_exports or {}).items():
                snm = full.split("!")[-1]
                n_a, rv_a = _resolve_static_arity(snm, 4)
                ext.setdefault(sva, ExternalCallSpec(name=snm, num_args=n_a, returns_value=rv_a))
            for d_va, (d_name, _) in eff_str_addr_mocks.items():
                # Genuine `string_decrypt_overrides` take 1 arg (encrypted string ptr);
                # arbitrary `address_mocks` (e.g. VM-wrapped Win32 APIs like Process32NextW)
                # MUST consult `api_arities` / `callee_summaries` / Win32 table and default to 4!
                d_def = 1 if d_va in str_override_vas else 4
                n_a, rv_a = _resolve_static_arity(d_name, d_def)
                ext[d_va] = ExternalCallSpec(name=d_name, num_args=n_a, returns_value=rv_a)
                static_known_arities[d_name] = n_a
            # Auto-register direct `.text` callees & detect MSVC __security_check_cookie / __chkstk
            # byte signatures so `mode="static_cfg"` never clobbers RAX or fails on unmapped calls!
            _chkstk_gs10_re = re.compile(rb"\x65[\x48\x4c]\x8b[\x04\x0c\x14\x1c\x24\x2c\x34\x3c]\x25\x10\x00\x00\x00")
            text_bounds = [(lo, hi) for nm, lo, hi in img_fn.exec_sections if nm.lower() == ".text"]
            if text_bounds and img_fn.segments:
                t_lo, t_hi = text_bounds[0]
                for seg_va, seg_b in img_fn.segments:
                    if seg_va <= t_lo and seg_va + len(seg_b) >= t_hi:
                        def _is_cookie_body(body_b: bytes) -> bool:
                            return (
                                body_b.startswith(b"\x48\x3b\x0d")
                                and b"\x48\xc1\xc1\x10" in body_b[:32]
                            )

                        def _is_chkstk_body(body_b: bytes) -> bool:
                            if not _chkstk_gs10_re.search(body_b[:64]):
                                return False
                            return (
                                b"\x4c\x2b\xd0" in body_b[:48]
                                or b"\x66\x41\x81\xe2\x00\xf0" in body_b[:64]
                                or b"\x41\xc6\x03\x00" in body_b[:64]
                            )

                        # Scan `.pdata` entries if available in the PE headers
                        try:
                            _pe_hdr = pefile.PE(data=seg_b, fast_load=True)
                            if len(_pe_hdr.OPTIONAL_HEADER.DATA_DIRECTORY) > 3:
                                _ed = _pe_hdr.OPTIONAL_HEADER.DATA_DIRECTORY[3]
                                if _ed.VirtualAddress and _ed.Size >= 12:
                                    _po0 = _ed.VirtualAddress
                                    _po1 = min(_po0 + _ed.Size, len(seg_b))
                                    for _po in range(_po0, _po1 - 11, 12):
                                        _br, _er, _ = struct.unpack_from("<III", seg_b, _po)
                                        if not (_br and _er > _br):
                                            continue
                                        _fva = seg_va + _br
                                        if _fva == va or not (t_lo <= _fva < t_hi) or _fva in ext:
                                            continue
                                        _body = seg_b[_br : min(_br + 64, len(seg_b))]
                                        # Follow a single `E9 rel32` jump thunk for cookie/chkstk wrappers.
                                        _target_body = _body
                                        if len(_body) >= 5 and _body[0] == 0xE9:
                                            _rel = struct.unpack_from("<i", _body, 1)[0]
                                            _tbr = _br + 5 + _rel
                                            if 0 <= _tbr < len(seg_b):
                                                _target_body = seg_b[_tbr : min(_tbr + 64, len(seg_b))]
                                        is_cookie = _is_cookie_body(_body) or _is_cookie_body(_target_body)
                                        is_chkstk = _is_chkstk_body(_body) or _is_chkstk_body(_target_body)
                                        if is_cookie:
                                            _cname = f"sub_{_fva:x}"
                                            ext[_fva] = ExternalCallSpec(
                                                name=_cname, num_args=1, returns_value=False
                                            )
                                            static_known_arities[_cname] = 1
                                        elif is_chkstk:
                                            ext[_fva] = ExternalCallSpec(
                                                name="__chkstk", num_args=0, returns_value=False
                                            )
                                            static_known_arities["__chkstk"] = 0
                                        else:
                                            _cname = f"sub_{_fva:x}"
                                            n_a, rv_a = _resolve_static_arity(_cname, 4)
                                            ext[_fva] = ExternalCallSpec(
                                                name=_cname, num_args=n_a, returns_value=rv_a
                                            )
                        except Exception:
                            pass
                        break
            if external_calls:
                ext.update(external_calls)
            return ext

        def _run_vip_cfg(seed_list: Sequence[TestVector]) -> VIPCFGLiftResult:
            vl = VIPCFGLifter(
                img_fn,
                abi=self.abi,
                mock_handlers=eff_mocks,
                address_mocks=eff_str_addr_mocks or None,
                auto_outline_vm_exits=True,
                callee_summaries=eff_sums,
                fixed_rdtsc=eff_rdtsc,
            )
            return vl.lift_vip_cfg(
                va,
                seeds=seed_list,
                func_name=fname,
                vip_reg=vip_reg,
                rolling_key_reg=rolling_key_reg,
                auto_detect_rolling_key=auto_detect_rolling_key,
                allow_multi_vip=allow_multi_vip,
                optimize=True,
                run_mba_pass=True,
                compile_obj=False,
                max_steps=max_steps,
                chunk_steps=chunk_steps,
                strict_dispatch_guards=True,
                bail_marker_call=True,
                stop_vas=stop_set,
            )

        static_ext_calls_used: List[Dict[int, ExternalCallSpec]] = [{}]
        static_vmp_thunk_map: Dict[int, Tuple[int, str]] = {}

        def _run_static_cfg() -> LiftResult:
            eff_ext = _auto_build_static_external_calls()
            # Auto-resolve direct calls into VMP import thunks and Win64 leaf `.text` callees
            # (which have no `.pdata` entry) via static CFG discovery!
            try:
                from capstone import x86_const as _cs_x86
                cfg_probe = CFGLifter(
                    img_fn,
                    abi=self.abi,
                    external_calls=eff_ext,
                    entry_arg_count=max(len(tv.args) for tv in eff_seeds),
                )
                blocks = cfg_probe.discover_cfg(va)
                seen_call_tgts: Set[int] = set()
                for bb in blocks.values():
                    for ins in bb.insns:
                        if (
                            ins.mnemonic.lower() == "call"
                            and ins.operands
                            and ins.operands[0].type == _cs_x86.X86_OP_IMM
                        ):
                            tgt = int(ins.operands[0].imm) & 0xFFFFFFFFFFFFFFFF
                            if tgt not in eff_ext and tgt not in seen_call_tgts:
                                seen_call_tgts.add(tgt)
                                resolved = (
                                    _probe_text_vmp_import_thunk(img_fn, tgt, eff_vm_r)
                                    if eff_vm_r
                                    else None
                                )
                                if resolved is not None:
                                    api_va, full_api = resolved
                                    snm = full_api.split("!")[-1]
                                    eff_ext[tgt] = ExternalCallSpec(
                                        name=snm,
                                        num_args=self.api_arities.get(snm, 4),
                                        returns_value=True,
                                    )
                                    static_vmp_thunk_map[tgt] = (api_va, snm)
                                elif any(lo <= tgt < hi for nm, lo, hi in img_fn.exec_sections if nm.lower() == ".text"):
                                    # Win64 leaf `.text` callees have no `.pdata` entry; still register them!
                                    eff_ext[tgt] = ExternalCallSpec(
                                        name=f"sub_{tgt:x}",
                                        num_args=4,
                                        returns_value=True,
                                    )
            except Exception:
                pass
            static_ext_calls_used[0] = eff_ext
            cfg_l = CFGLifter(
                img_fn,
                abi=self.abi,
                external_calls=eff_ext,
                entry_arg_count=max(len(tv.args) for tv in eff_seeds),
            )
            return cfg_l.lift_function(
                va,
                func_name=fname,
                optimize=True,
                run_mba_pass=True,
                compile_obj=False,
            )

        lres: Any = None
        selected_backend = ""

        if mode == "vip_cfg" or (mode == "auto" and vip_reg is not None):
            lres = _run_vip_cfg(eff_seeds)
            selected_backend = "vip_cfg"
        elif mode == "static_cfg":
            lres = _run_static_cfg()
            selected_backend = "static_cfg"
        else:
            # P0.3 Tier 1 & Tier 2 fast structural pre-checks in `mode="auto"` (only when
            # `auto_discover_branches=True` and `stop_vas is None`):
            # Avoid burning 30-50s trying to unroll an unbounded cyclic VM or native loop
            # when a fast 5ms dispatch/loop probe proves a cyclic backend handles it natively!
            tried_vip = False
            tried_cfg = False
            if mode == "auto" and auto_discover_branches and stop_set is None and (auto_vip_cfg or auto_static_cfg_fallback):
                try:
                    probe_cap = min(max_steps, 50_000)
                    q_traces = [
                        _trace_with_dispatch_snaps(
                            img_fn, va, sv, abi=self.abi, mock_handlers=eff_mocks,
                            max_steps=probe_cap, auto_outline_vm_exits=True,
                            fixed_rdtsc=eff_rdtsc,
                        )
                        for sv in eff_seeds
                    ]
                    valid_q = [qt for qt in q_traces if qt.steps and qt.termination_kind == "return"]
                    if auto_vip_cfg and valid_q:
                        cand_vip_regs = (
                            detect_vip_registers(img_fn, valid_q)
                            if allow_multi_vip
                            else ([vr] if (vr := detect_vip_register(img_fn, valid_q)) else [])
                        )
                        if cand_vip_regs:
                            ro_all_q = list(img_fn.ro_ranges) + list(img_fn.rwx_exec_ranges)
                            _, _, _, _, q_nat_loops, _, q_trunc = _partition_traces_into_vip_cfg(
                                valid_q,
                                (cand_vip_regs if len(cand_vip_regs) >= 2 else cand_vip_regs[0]),
                                ro_all_q,
                                fuse_straight_line=False,
                            )
                            if q_nat_loops and not q_trunc:
                                tried_vip = True
                                vres = _run_vip_cfg(eff_seeds)
                                if vres.trace_complete and not vres.truncated_vips and vres.open_bail_count == 0:
                                    lres = vres
                                    selected_backend = "vip_cfg"
                    if lres is None and auto_static_cfg_fallback and valid_q:
                        # Native loop without indirect VM dispatches? Try direct static CFG!
                        has_ind_disp = any(bool(qt.dispatch_indices) for qt in valid_q)
                        has_native_revisit = any(
                            len(qt.steps) > len({st.va for st in qt.steps})
                            for qt in valid_q
                        )
                        if not has_ind_disp and has_native_revisit:
                            tried_cfg = True
                            cres = _run_static_cfg()
                            if not cres.has_unresolved_indirect and not cres.unsupported_insns and cres.opt_ll:
                                lres = cres
                                selected_backend = "static_cfg"
                except Exception:
                    pass

            if lres is None:
                cl = ConcolicLifter(
                    img_fn,
                    abi=self.abi,
                    mock_handlers=eff_mocks,
                    address_mocks=eff_str_addr_mocks or None,
                    auto_outline_vm_exits=True,
                    callee_summaries=eff_sums,
                    fixed_rdtsc=eff_rdtsc,
                )
                use_multi = (mode == "multi") or (mode == "auto" and (auto_discover_branches or len(eff_seeds) > 1))
                if use_multi:
                    lres = cl.lift_concolic_multi_branch(
                        va,
                        seeds=eff_seeds,
                        func_name=fname,
                        stop_vas=stop_set,
                        strict_jcc_guards=strict_jcc_guards,
                        guard_vm_jcc=guard_vm_jcc,
                        auto_discover_branches=auto_discover_branches,
                        max_branches=max_branches,
                        compile_obj=False,
                        max_steps=max_steps,
                        chunk_steps=chunk_steps,
                        allow_api_return_flipping=allow_api_return_flipping,
                        callee_summaries=eff_sums,
                        parallel_seeds=parallel_seeds,
                    )
                else:
                    lres = cl.lift_concolic_unroll(
                        va,
                        seeds=eff_seeds,
                        func_name=fname,
                        stop_vas=stop_set,
                        strict_jcc_guards=strict_jcc_guards,
                        guard_vm_jcc=guard_vm_jcc,
                        bail_marker_call=bool(strict_jcc_guards or guard_vm_jcc),
                        compile_obj=False,
                        max_steps=max_steps,
                        chunk_steps=chunk_steps,
                        callee_summaries=eff_sums,
                    )
                selected_backend = lres.mode

                # P0.3 Post-Concolic Fallback: if multi-branch still has open bails, promote
                # to `VIPCFGLifter` (feeding all Z3-discovered seeds — including retrying if
                # Tier-1 tried `vip_cfg` on fewer seeds and saw open bails!) or `CFGLifter`
                # when strictly more complete!
                if (
                    mode == "auto"
                    and auto_discover_branches
                    and stop_set is None
                    and len(lres.uncovered_bails) > 0
                ):
                    promoted = False
                    vip_seeds: List[TestVector] = []
                    seen_vs: Set[Tuple[Any, ...]] = set()
                    for sv in list(eff_seeds) + list(getattr(lres, "seeds_used", None) or ()):
                        fp_s = _run_key(sv, self.abi)
                        if fp_s not in seen_vs:
                            seen_vs.add(fp_s)
                            vip_seeds.append(sv)
                    if auto_vip_cfg and (not tried_vip or len(vip_seeds) > len(eff_seeds)):
                        try:
                            vres = _run_vip_cfg(vip_seeds)
                            if (
                                vres.trace_complete
                                and not vres.truncated_vips
                                and len(vres.unsupported_insns) <= len(lres.unsupported_insns)
                                and vres.open_bail_count < len(lres.uncovered_bails)
                                and (len(vres.natural_loops) > 0 or vres.open_bail_count == 0)
                            ):
                                lres = vres
                                selected_backend = "vip_cfg"
                                promoted = True
                        except Exception:
                            pass

                    if not promoted and auto_static_cfg_fallback and not tried_cfg:
                        try:
                            cres = _run_static_cfg()
                            if (
                                not cres.has_unresolved_indirect
                                and not cres.unsupported_insns
                                and cres.opt_ll
                            ):
                                lres = cres
                                selected_backend = "static_cfg"
                        except Exception:
                            pass

        dt = time.time() - t0
        ir_saved: Optional[str] = None
        if save_ir_path:
            os.makedirs(os.path.dirname(os.path.abspath(save_ir_path)), exist_ok=True)
            with open(save_ir_path, "w", encoding="utf-8") as f:
                f.write(lres.opt_ll)
            ir_saved = save_ir_path

        # Normalize backend-specific attributes cleanly into unified fields
        is_vip = isinstance(lres, VIPCFGLiftResult)
        is_cfg = isinstance(lres, LiftResult)
        fp_obj = getattr(lres, "fixpoint", None)
        opt_ir_cnt = fp_obj.opt_insns if fp_obj is not None else -1
        compile_skip_reason = ""
        if opt_ir_cnt > max_compile_ir_insns:
            compile_skip_reason = f"ir_too_large_to_compile({opt_ir_cnt}>{max_compile_ir_insns})"
        else:
            try:
                lres.obj_bytes = compile_ll_to_coff_obj(lres.opt_ll)
            except Exception as exc:
                compile_skip_reason = f"compile_failed({exc})"

        lres_callees = dict(getattr(lres, "discovered_callees", None) or {})
        if is_cfg and static_ext_calls_used[0] and lres.opt_ll:
            for cva, cspec in static_ext_calls_used[0].items():
                if cspec.name.lower() in {"__chkstk", "_chkstk", "___chkstk_ms"}:
                    continue
                if f"@{cspec.name}(" in lres.opt_ll:
                    if cva in static_vmp_thunk_map:
                        api_va, snm = static_vmp_thunk_map[cva]
                        lres_callees.setdefault(api_va, snm)
                    else:
                        lres_callees.setdefault(cva, cspec.name)
        lres_sums = dict(getattr(lres, "callee_summaries", None) or {})
        merged_sums = {**eff_sums, **lres_sums}

        if is_vip:
            l_mode = "vip_cfg"
            l_steps = lres.steps_traced
            l_paths = len(lres.seeds_used) or len(eff_seeds)
            l_auto_seeds = max(0, len(lres.seeds_used) - len(eff_seeds))
            l_vm_jccs = len(lres.branch_vips)
            l_partial_guards = lres.open_bail_count
            l_uncovered_cnt = lres.open_bail_count
            l_trace_complete = bool(lres.trace_complete and not lres.truncated_vips)
            l_trace_error = lres.trace_error
            l_unsupported = list(lres.unsupported_insns)
            l_unsupported_recs = list(getattr(lres, "unsupported_records", None) or [])
            l_unguarded_jccs = int(getattr(lres, "unguarded_jccs", 0))
            l_unguarded_vas: List[int] = list(getattr(lres, "unguarded_jcc_vas", None) or [])
            l_has_open_dispatch_bail = bool(lres.has_open_dispatch_bail)
            l_truncated_vips = list(lres.truncated_vips)
            l_is_trace_only = (l_unguarded_jccs > 0)
            cr = analyze_ir_cleanliness(
                lres.opt_ll, vm_ranges=eff_vm_r, uncovered_guards=l_uncovered_cnt, callee_summaries=merged_sums
            )
            l_vip_reg: Optional[str] = lres.vip_reg
            l_rkey_reg: Optional[str] = lres.rolling_key_reg
            l_nat_loops = list(lres.natural_loops)
        elif is_cfg:
            l_mode = "static_cfg"
            l_steps = lres.insn_count
            l_paths = lres.block_count
            l_auto_seeds = 0
            l_vm_jccs = 0
            l_partial_guards = 0
            l_uncovered_cnt = 0
            l_trace_complete = (not lres.has_unresolved_indirect)
            l_trace_error = "unresolved_indirect_jump" if lres.has_unresolved_indirect else ""
            l_unsupported = list(lres.unsupported_insns)
            l_unsupported_recs = list(getattr(lres, "unsupported_records", None) or [])
            l_unguarded_jccs = 0
            l_unguarded_vas = []
            l_has_open_dispatch_bail = False
            l_truncated_vips = []
            l_is_trace_only = False
            cr = analyze_ir_cleanliness(
                lres.opt_ll, vm_ranges=eff_vm_r, uncovered_guards=0, callee_summaries=merged_sums
            )
            l_vip_reg = None
            l_rkey_reg = None
            l_nat_loops = []
        else:
            l_mode = lres.mode
            l_steps = lres.steps_lifted
            l_paths = lres.paths_lifted
            l_auto_seeds = lres.auto_discovered_seeds
            l_vm_jccs = lres.vm_jccs_guarded
            l_partial_guards = lres.partial_guards
            l_uncovered_cnt = len(lres.uncovered_bails)
            l_trace_complete = bool(lres.trace_complete)
            l_trace_error = lres.trace_error
            l_unsupported = list(lres.unsupported_insns)
            l_unsupported_recs = list(getattr(lres, "unsupported_records", None) or [])
            l_unguarded_jccs = lres.unguarded_jccs
            l_unguarded_vas = list(lres.unguarded_jcc_vas)
            l_has_open_dispatch_bail = False
            l_truncated_vips = []
            l_is_trace_only = (l_unguarded_jccs > 0 or (not strict_jcc_guards and not guard_vm_jcc))
            cr = lres.cleanliness
            l_vip_reg = None
            l_rkey_reg = None
            l_nat_loops = []
        l_stopped_stop_vas: Set[int] = set(getattr(lres, "stopped_at_stop_vas", None) or ())
        drep: Optional[DiffReport] = None
        used_vecs: List[TestVector] = []
        probe_ref_errors: List[Dict[str, Any]] = []
        probe_ref_error_vecs: List[Tuple[TestVector, str]] = []
        ref_errors: List[Dict[str, Any]] = []
        vector_split_dict: Optional[Dict[str, Any]] = None
        verify_summary: Optional[Dict[str, Any]] = None
        unseen_holdout_cnt: Optional[int] = None
        generalization_verified = False
        attempted_verify = 0
        oracle_status = OracleStatus.NOT_RUN if not verify else OracleStatus.INCONCLUSIVE
        verify_env: Dict[str, Any] = {
            "abi": self.abi,
            "smart_api_args": bool(smart_api_args),
            "fixed_rdtsc": eff_rdtsc,
            "candidate_shares_original_segments": True,
            "mock_names": sorted(eff_mocks.keys()),
        }
        # P0.4: Collect ALL seeds used to construct the artifact — both initial user seeds
        # AND every Z3 auto-discovered / stitched seed (`lres.seeds_used`) — so an auto-discovered
        # counterexample (e.g. `auto_b1`) is NEVER miscounted as an unseen holdout input!
        seed_replays: List[TestVector] = []
        seed_failures: List[Dict[str, Any]] = []
        all_training_seeds: List[TestVector] = []
        seen_train_fps: Set[Tuple[Any, ...]] = set()
        for sv in list(eff_seeds) + list(getattr(lres, "seeds_used", None) or ()):
            fp = _run_key(sv, self.abi)
            if fp not in seen_train_fps:
                seen_train_fps.add(fp)
                all_training_seeds.append(sv)

        if verify and lres.obj_bytes is not None:
            # Pick a COFF load base guaranteed disjoint from `self.image.segments` (and
            # Unicorn's fixed heap/stub/buffer/stack/TEB regions) so `self.image` NEVER
            # overwrites `cand_raw` when verifying COFF `.obj` fixtures mapped at 0x400000!
            cand_base = 0x10000000
            for probe_base in (0x10000000, 0x30000000, 0x40000000, 0x48000000, 0x80000000, 0x90000000):
                p_lo, p_hi = probe_base, probe_base + 0x04000000
                if not any(
                    not (seg_va + len(seg_b) <= p_lo or seg_va >= p_hi)
                    for seg_va, seg_b in self.image.segments
                ):
                    cand_base = probe_base
                    break
            cand_raw = CodeImage.from_coff_obj(lres.obj_bytes, fname, base_va=cand_base)
            # Map `self.image.segments` FIRST and `cand_raw.segments` SECOND so candidate
            # code/data always owns its disjoint address range cleanly.
            cand = CodeImage(
                list(self.image.segments) + list(cand_raw.segments),
                entry_va=cand_raw.entry_va,
                iat_stubs=cand_raw.iat_stubs,
                ro_ranges=list(self.image.ro_ranges) + list(cand_raw.ro_ranges),
                spoof_cpuid=self.image.spoof_cpuid,
            )
            # Ensure `string_decrypt_overrides` / `address_mocks` handlers are merged
            # BEFORE `_build_callee_mocks` inserts `_default_arg0` fallbacks, while still
            # allowing explicit `mock_overrides` to take highest priority.
            merged_extra_mocks: Dict[str, MockFn] = {
                d_name: d_fn for d_name, d_fn in eff_str_addr_mocks.values()
            }
            if mock_overrides:
                merged_extra_mocks.update(mock_overrides)
            cand_mocks, addr_mocks = self._build_callee_mocks(
                lres_callees, merged_sums, merged_extra_mocks or None
            )
            if is_cfg and static_ext_calls_used[0]:
                from unicorn import x86_const as _uc_x86
                _void_preserve_mock = lambda u, _a, _s: u.reg_read(_uc_x86.UC_X86_REG_RAX)
                for cva, cspec in static_ext_calls_used[0].items():
                    if (
                        not cspec.returns_value
                        and cva in lres_callees
                        and (not mock_overrides or cspec.name not in mock_overrides)
                    ):
                        cand_mocks[cspec.name] = _void_preserve_mock
                        addr_mocks[cva] = (cspec.name, _void_preserve_mock)
            if eff_str_addr_mocks:
                addr_mocks = {**addr_mocks, **eff_str_addr_mocks}
                for d_name, d_fn in eff_str_addr_mocks.values():
                    if not mock_overrides or d_name not in mock_overrides:
                        cand_mocks[d_name] = d_fn
            verify_env["mock_names"] = sorted(cand_mocks.keys())
            verify_env["address_mock_count"] = len(addr_mocks)
            eff_api_arities = dict(self.api_arities)
            for k_sa, v_sa in static_known_arities.items():
                eff_api_arities.setdefault(k_sa, v_sa)
            for k_cs, v_cs in merged_sums.items():
                if k_cs not in eff_api_arities and v_cs.arity >= 0:
                    eff_api_arities[k_cs] = int(v_cs.arity)
            orc = DifferentialOracle(
                abi=self.abi,
                mock_handlers=cand_mocks,
                address_mocks=addr_mocks,
                api_arities=eff_api_arities or None,
                smart_api_args=smart_api_args,
                fixed_rdtsc=eff_rdtsc,
                stop_vas=stop_set,
            )
            used_vecs = (
                list(verify_vectors)
                if verify_vectors is not None
                else self.default_verify_vectors(
                    img_fn,
                    orc,
                    eff_seeds,
                    max_insns=max_steps,
                    ref_errors_out=probe_ref_errors,
                    ref_error_vectors_out=probe_ref_error_vecs,
                )
            )
            va_obs_mask = 0xFFFFFFFFFFFFFFFF if orc.is64 else 0xFFFFFFFF
            extra_obs_globals: List[Tuple[int, int]] = []
            for _tv_g in list(all_training_seeds) + list(used_vecs):
                for _g_va, _g_bytes in _tv_g.globals_init.items():
                    if _g_bytes:
                        _g_lo = int(_g_va) & va_obs_mask
                        extra_obs_globals.append((_g_lo, _g_lo + len(_g_bytes)))

            def _base_img_mem_reader(va_r: int, sz_r: int) -> Optional[bytes]:
                if sz_r <= 0:
                    return b""
                for seg_va, seg_b in img_fn.segments:
                    if seg_va <= va_r and va_r + sz_r <= seg_va + len(seg_b):
                        off_s = va_r - seg_va
                        return seg_b[off_s : off_s + sz_r]
                return None

            drep = orc.compare(
                img_fn,
                cand,
                used_vecs,
                track_inputs=True,
                reg_track_unique_pc_limit=reg_track_unique_pc_limit,
                extra_observed_ranges=extra_obs_globals,
            )
            ref_errors.extend(probe_ref_errors)
            if drep.reference_errors:
                ref_errors.extend(drep.reference_errors)
            if drep.stopped_at_stop_vas:
                l_stopped_stop_vas.update(drep.stopped_at_stop_vas)

            # Explicit test vectors select the scored population. They may not
            # remove the requirement to replay every distinct training input.
            # Keep the extra comparisons out of the caller's score denominator.
            by_run = {_run_key(tv, self.abi): row for tv, row in zip(used_vecs, drep.per_vector_outcomes)}
            missing = [sv for sv in all_training_seeds if _run_key(sv, self.abi) not in by_run]
            seed_replays = missing[:max(0, effective_seed_audit_limit)]
            replay_errors: List[str] = []
            if seed_replays:
                replay = orc.compare(img_fn, cand, seed_replays, track_inputs=True,
                                     reg_track_unique_pc_limit=reg_track_unique_pc_limit,
                                     extra_observed_ranges=extra_obs_globals)
                replay_errors = replay.consistency_errors(seed_replays)
                if not replay_errors:
                    by_run.update((_run_key(sv, self.abi), row)
                                  for sv, row in zip(seed_replays, replay.per_vector_outcomes))
                if replay.stopped_at_stop_vas:
                    l_stopped_stop_vas.update(replay.stopped_at_stop_vas)
                ref_errors.extend(dict(row, stage="seed_replay") for row in replay.reference_errors)

            compared_eff_fps: List[Optional[str]] = []
            compared_mock_events: List[Sequence[Tuple[Any, ...]]] = []
            seed_eff_fps: List[Optional[str]] = []
            seed_obs_specs: List[Optional[SeedSpec]] = []
            eff_audit_incomplete_reasons = [f"seed_report_invalid({reason})" for reason in replay_errors]
            modeled_args = max(4 if self.abi == "win64" else 6, max(len(tv.args) for tv in eff_seeds))

            def _observation(tv: TestVector, row: Dict[str, Any], role: str) -> Tuple[Optional[str], Optional[SeedSpec]]:
                if row.get("orig_ok") is not True:
                    if role == "seed":
                        eff_audit_incomplete_reasons.append(
                            f"seed_reference_exec_failed({tv.name}: {row.get('orig_error') or 'unknown'})"
                        )
                    return None, None
                indices = row.get("observed_arg_indices")
                if row.get("input_observation_complete") is not True or indices is None:
                    reason = row.get("input_observation_reason") or "missing observed arguments"
                    eff_audit_incomplete_reasons.append(f"{role}_observation_incomplete({tv.name}: {reason})")
                    return None, None
                if any(i >= modeled_args for i in indices):
                    eff_audit_incomplete_reasons.append(f"{role}_argument_outside_entry_signature({tv.name})")
                    return None, None
                reads = tuple(row.get("observed_mem_reads", ()))
                masks = tuple(row.get("observed_arg_masks", ()))
                eff = effective_input_fingerprint(
                    tv, abi=self.abi, observed_mem_reads=reads, observed_arg_indices=indices,
                    observed_arg_masks=masks, observed_mock_events=row.get("observed_mock_events", ()),
                    base_mem_reader=_base_img_mem_reader,
                )
                return eff, (reads, tuple(indices), masks)

            for tv, row in zip(used_vecs, drep.per_vector_outcomes):
                compared_eff_fps.append(_observation(tv, row, "eval")[0])
                compared_mock_events.append(row.get("observed_mock_events", ()))
            if len(seed_replays) < len(missing):
                eff_audit_incomplete_reasons.append(
                    f"training_seed_audit_limit_exceeded(seeds={len(all_training_seeds)},limit={effective_seed_audit_limit})"
                )
            seed_passed = 0
            for sv in all_training_seeds:
                row = by_run.get(_run_key(sv, self.abi))
                if row is None:
                    seed_eff_fps.append(None)
                    seed_obs_specs.append(None)
                    continue
                eff, spec = _observation(sv, row, "seed")
                seed_eff_fps.append(eff)
                seed_obs_specs.append(spec)
                if row.get("status") == "reference_error":
                    continue
                if (row.get("status") == "passed" and row.get("orig_ok") is True
                        and row.get("cand_ok") is True and not row.get("mismatches")):
                    seed_passed += 1
                else:
                    seed_failures.append({"vector": sv.name, "stage": "seed_replay",
                                          "mismatches": row.get("mismatches") or ["invalid seed outcome"]})

            eval_out = evaluate_verification_outcomes(
                verify_enabled=verify,
                obj_available=True,
                training_seeds=all_training_seeds,
                compared_vectors=used_vecs,
                diff_report=drep,
                probe_ref_error_vectors=probe_ref_error_vecs,
                abi=self.abi,
                seed_effective_fps=seed_eff_fps,
                compared_effective_fps=compared_eff_fps,
                seed_observed_specs=seed_obs_specs,
                compared_observed_mock_events=compared_mock_events,
                effective_audit_incomplete_reasons=eff_audit_incomplete_reasons,
                base_mem_reader=_base_img_mem_reader,
            )
            oracle_status = eval_out["oracle_status"]
            generalization_verified = eval_out["generalization_verified"]
            unseen_holdout_cnt = eval_out["unseen_holdout_count"]
            attempted_verify = eval_out["attempted_total"]
            vector_split_dict = eval_out["vector_split_audit"]
            verify_summary = eval_out["verify_summary"]
            verify_summary.update(seed_passed=seed_passed, seed_total=len(all_training_seeds),
                                  seed_failed=len(seed_failures), seed_replayed=len(seed_replays),
                                  seed_failures=seed_failures, seed_report_errors=replay_errors)
            if seed_passed != len(all_training_seeds):
                generalization_verified = False
                if seed_failures or replay_errors:
                    oracle_status = OracleStatus.FAILED
                elif oracle_status == OracleStatus.PASSED:
                    oracle_status = OracleStatus.INCONCLUSIVE
                verify_summary["summary_text"] += f" [seeds={seed_passed}/{len(all_training_seeds)}]"

        verified = (oracle_status == OracleStatus.PASSED)

        # Audit whether recovered IR delegates back into original VM/protected code (P1.1 / R10)
        vm_prot_ranges = [(lo, hi) for nm, lo, hi in self.image.exec_sections if nm.lower() != ".text"]
        if not vm_prot_ranges:
            vm_prot_ranges = list(self.image.rwx_exec_ranges)
        allowed_ext = set(lres_callees.values()) | set(merged_sums.keys()) | set(eff_mocks.keys())
        indep_status, indep_reasons = audit_artifact_independence(
            lres.opt_ll,
            orig_protected_ranges=vm_prot_ranges,
            allowed_external_names=allowed_ext,
            orig_entry_va=va,
        )

        # K06 / P0.2: Classify recovery scope by semantic completeness (unguarded Jccs, bails,
        # trace completeness, delegation) — NEVER by fragile mode name (`concolic_unroll` vs `concolic_chunked`)!
        all_stopped_stop_vas = sorted(l_stopped_stop_vas)
        recovery_scope, unsup_impact, scope_gaps = classify_recovery_scope(
            obj_available=(lres.obj_bytes is not None),
            trace_complete=l_trace_complete,
            unsupported_insns=l_unsupported,
            partial_guards=l_partial_guards,
            uncovered_bails=l_uncovered_cnt,
            unguarded_jccs=l_unguarded_jccs,
            has_open_dispatch_bail=l_has_open_dispatch_bail,
            truncated_vips=l_truncated_vips,
            stopped_at_stop_vas=all_stopped_stop_vas,
            independence_status=indep_status,
            is_trace_only_unroll=l_is_trace_only,
        )

        blocking: List[Dict[str, str]] = []

        def _block(code: str, detail: str) -> None:
            blocking.append({"code": code, "detail": detail})

        if lres.obj_bytes is None:
            _block("no_coff_obj", compile_skip_reason or "no_coff_obj")
        if not l_trace_complete:
            _block("trace_incomplete", f"trace_incomplete({l_trace_error or 'truncated'})")
        if all_stopped_stop_vas:
            sv_s = ",".join(hex(v) for v in all_stopped_stop_vas[:4])
            _block("stop_va_prefix_truncated", f"stop_va_prefix_truncated({sv_s})")
        if l_unsupported:
            _block("unsupported_insns", f"unsupported_insns={len(l_unsupported)}")
        if l_unguarded_jccs > 0 or recovery_scope == RecoveryScope.TRACE_ONLY:
            _block("trace_only", f"trace_only(unguarded_native_jccs={l_unguarded_jccs})")
        if seed_failures:
            _block("seed_mismatch", f"{len(seed_failures)} training inputs disagreed with the reference")
        if oracle_status != OracleStatus.PASSED:
            if verify_summary and not verify_summary.get("effective_dedup_complete", True):
                _block("effective_holdout_unaudited", ",".join(verify_summary["effective_audit_incomplete_reasons"]))
            if not verify:
                _block("verify_not_run", "verify_not_run")
            elif oracle_status == OracleStatus.INCONCLUSIVE:
                _block(
                    "diff_inconclusive",
                    f"diff_inconclusive(ref_errors={len(ref_errors)},holdouts={unseen_holdout_cnt},total={drep.total if drep else 0})",
                )
            elif oracle_status == OracleStatus.PARTIAL:
                _block(
                    "diff_partial",
                    f"diff_partial({drep.passed if drep else 0}/{attempted_verify}_verified,ref_errors={len(ref_errors)})",
                )
            elif not seed_failures or (drep and drep.failed):
                _block("diff_failed", f"diff_failed({drep.passed}/{drep.total})" if drep else "diff_not_run")
        elif not generalization_verified:
            if verify_summary and not verify_summary.get("effective_dedup_complete", True):
                _block(
                    "effective_holdout_unaudited",
                    "effective_holdout_unaudited("
                    + ",".join(verify_summary.get("effective_audit_incomplete_reasons", ()))
                    + ")",
                )
            else:
                _block(
                    "no_unseen_holdout",
                    f"no_unseen_holdout(regression_only={verify_summary['regression_passed']}/{verify_summary['regression_total']})"
                    if verify_summary
                    else "no_unseen_holdout",
                )
        if l_partial_guards > 0:
            _block("partial_guards", f"partial_guards={l_partial_guards}")
        if l_uncovered_cnt > 0 or l_has_open_dispatch_bail:
            _block("uncovered_bails", f"uncovered_bails={max(l_uncovered_cnt, 1)}")
        if indep_status == IndependenceStatus.DELEGATES_TO_ORIGINAL:
            _block("delegates_to_original", f"delegates_to_original({','.join(indep_reasons[:2])})")
        if cr is not None and not cr.clean:
            _block("dirty_ir", f"dirty_ir({','.join(cr.escape_causes[:2])})")

        eligible = (len(blocking) == 0)
        return DevirtFunctionReport(
            va=va,
            func_name=fname,
            mode=l_mode,
            lift_time_s=dt,
            steps_lifted=l_steps,
            opt_ir_insns=opt_ir_cnt,
            paths_lifted=l_paths,
            auto_discovered_seeds=l_auto_seeds,
            vm_jccs_guarded=l_vm_jccs,
            partial_guards=l_partial_guards,
            uncovered_bails=l_uncovered_cnt,
            verified=verified,
            diff_passed=drep.passed if drep else 0,
            diff_total=drep.total if drep else 0,
            avg_orig_insns=drep.avg_orig_insns if drep else 0.0,
            avg_cand_insns=drep.avg_cand_insns if drep else 0.0,
            reduction_pct=drep.reduction_pct if drep else 0.0,
            diff_failures=list(drep.failures) if drep else [],
            patch_eligible=eligible,
            skip_reason="; ".join(b["detail"] for b in blocking),
            cleanliness=cr,
            discovered_callees=lres_callees,
            callee_summaries=merged_sums,
            ir_path=ir_saved,
            trace_complete=l_trace_complete,
            trace_error=l_trace_error,
            unsupported_insns=l_unsupported,
            unsupported_impact=unsup_impact,
            unguarded_jccs=l_unguarded_jccs,
            unguarded_jcc_vas=l_unguarded_vas,
            oracle_status=oracle_status,
            recovery_scope=recovery_scope,
            scope_gaps=scope_gaps,
            independence_status=indep_status,
            independence_reasons=indep_reasons,
            execution_success=bool(drep.execution_success) if drep else False,
            reference_errors=ref_errors,
            attempted_verify_vectors=attempted_verify,
            generalization_verified=generalization_verified,
            verify_summary=verify_summary,
            vector_split_audit=vector_split_dict,
            blocking_reasons=blocking,
            verify_env=verify_env,
            selected_backend=selected_backend or l_mode,
            vip_reg=l_vip_reg,
            rolling_key_reg=l_rkey_reg,
            natural_loops=l_nat_loops,
            fixpoint_converged=(bool(fp_obj.converged) if fp_obj is not None and hasattr(fp_obj, "converged") else None),
            fixpoint_phase_status=dict(getattr(fp_obj, "phase_status", None) or {}),
            unsupported_records=l_unsupported_recs,
            lift_result=lres,
            diff_report=drep,
            verify_vectors=used_vecs,
            seed_replay_vectors=seed_replays,
            stop_vas=stop_set,
            stopped_at_stop_vas=all_stopped_stop_vas,
            fixed_rdtsc=eff_rdtsc,
            mock_overrides=dict(mock_overrides) if mock_overrides else {},
            address_mock_overrides=dict(eff_str_addr_mocks) if eff_str_addr_mocks else {},
        )

    def patch_pe(
        self,
        out_pe_path: str,
        reports: Sequence[DevirtFunctionReport],
        patch_vmp_imports: bool = True,
        rebuild_iat: bool = True,
        verify_on_disk: bool = True,
        smart_api_args: bool = True,
        allow_partial_guards: bool = False,
        ida_script_path: Optional[str] = None,
        manifest_path: Optional[str] = None,
        mock_overrides: Optional[Dict[str, MockFn]] = None,
    ) -> Dict[str, Any]:
        """
        Fail-closed selective PE `.devirt` patching + optional VMP import repair,
        on-disk differential verification, IDAPython annotation script, and JSON manifest.
        """
        if not self.pe_path:
            raise ValueError("DevirtSession.patch_pe requires a source pe_path")

        if self.unpacked_raw_img is not None and self.image.oep_va:
            base_pe_bytes = materialize_unpacked_pe_bytes(
                self.pe_path, self.unpacked_raw_img, self.image.oep_va
            )
        else:
            base_pe_bytes = open(self.pe_path, "rb").read()

        specs: List[DevirtPatchSpec] = []
        eligible_reps: List[DevirtFunctionReport] = []
        skipped_reps: List[Tuple[str, str, str]] = []
        waived_codes: Set[str] = {"partial_guards", "uncovered_bails"} if allow_partial_guards else set()

        def _evaluate_patch_gate(rep: DevirtFunctionReport) -> Tuple[bool, str]:
            """
            Strictly scope each exception flag to ONLY the exact condition it waives!
            `allow_partial_guards=True` waives ONLY `partial_guards` and `uncovered_bails` —
            NEVER `trace_incomplete`, `unsupported_insns`, `delegates_to_original`,
            `trace_only`, `dirty_ir`, or `diff_inconclusive`/`verify_not_run`.
            """
            unwaived: List[str] = []
            if rep.lift_result is None or rep.lift_result.obj_bytes is None:
                unwaived.append("no_coff_obj")
            if not rep.trace_complete:
                unwaived.append(f"trace_incomplete({rep.trace_error or 'truncated'})")
            if rep.stopped_at_stop_vas:
                sv_s = ",".join(hex(v) for v in rep.stopped_at_stop_vas[:4])
                unwaived.append(f"stop_va_prefix_truncated({sv_s})")
            if rep.unsupported_insns:
                unwaived.append(f"unsupported_insns={len(rep.unsupported_insns)}")
            if rep.unguarded_jccs > 0 or rep.recovery_scope == RecoveryScope.TRACE_ONLY:
                unwaived.append(f"trace_only(unguarded_native_jccs={rep.unguarded_jccs})")
            if not rep.verified or rep.oracle_status != OracleStatus.PASSED:
                unwaived.append(f"oracle_not_passed({rep.oracle_status})")
            if rep.independence_status == IndependenceStatus.DELEGATES_TO_ORIGINAL:
                unwaived.append("delegates_to_original")
            if rep.cleanliness is not None and not rep.cleanliness.clean:
                unwaived.append(f"dirty_ir({','.join(rep.cleanliness.escape_causes[:2])})")
            if not allow_partial_guards:
                if rep.partial_guards > 0:
                    unwaived.append(f"partial_guards={rep.partial_guards}")
                if rep.uncovered_bails > 0:
                    unwaived.append(f"uncovered_bails={rep.uncovered_bails}")
            # Also honor any explicit non-waived blocking reason recorded on the report
            for br in rep.blocking_reasons:
                code = br.get("code", "")
                if code and code not in waived_codes:
                    det = br.get("detail", code)
                    if det not in unwaived:
                        unwaived.append(det)
            if unwaived:
                return False, "; ".join(dict.fromkeys(unwaived))
            if not rep.patch_eligible and not allow_partial_guards:
                return False, rep.skip_reason or "ineligible"
            return True, ""

        for rep in reports:
            ok, block_msg = _evaluate_patch_gate(rep)
            if not ok or rep.lift_result is None or rep.lift_result.obj_bytes is None:
                skipped_reps.append((hex(rep.va), rep.func_name, block_msg or rep.skip_reason or "ineligible"))
                continue
            specs.append(
                DevirtPatchSpec(
                    orig_va=rep.va,
                    func_name=rep.func_name,
                    obj_bytes=rep.lift_result.obj_bytes,
                    verified=rep.verified,
                    uncovered_bails=rep.uncovered_bails,
                    partial_guards=rep.partial_guards,
                    callee_vas={nm: cva for cva, nm in rep.discovered_callees.items()},
                )
            )
            eligible_reps.append(rep)

        vmp_sites = []
        if patch_vmp_imports and self.image.sys_exports:
            vmp_sites = discover_vmp_import_callsites(base_pe_bytes, self.image.sys_exports)

        prep = patch_pe_with_devirt_section(
            base_pe_bytes,
            specs,
            iat_stubs=self.image.iat_stubs,
            sys_exports=self.image.sys_exports,
            allow_partial_guards=allow_partial_guards,
            allow_uncovered_bails=allow_partial_guards,
            vmp_import_sites=vmp_sites,
            rebuild_import_table=rebuild_iat and bool(vmp_sites or specs),
        )
        os.makedirs(os.path.dirname(os.path.abspath(out_pe_path)), exist_ok=True)
        with open(out_pe_path, "wb") as f:
            f.write(prep.output_pe_bytes)

        func_va_map: Dict[int, int] = {pf.orig_va: pf.devirt_va for pf in prep.patched_funcs}
        on_disk_results: List[Dict[str, Any]] = []
        if verify_on_disk and eligible_reps:
            disk_img = CodeImage.from_pe(out_pe_path, entry_va=0)
            disk_img.spoof_cpuid = self.image.spoof_cpuid
            for rep in eligible_reps:
                if rep.va not in func_va_map:
                    continue
                img_orig = _clone_image(self.image, rep.va)
                img_disk = _clone_image(disk_img, rep.va)
                disk_extra_mocks: Dict[str, MockFn] = {
                    d_name: d_fn for d_name, d_fn in (rep.address_mock_overrides or {}).values()
                }
                if rep.mock_overrides:
                    disk_extra_mocks.update(rep.mock_overrides)
                if mock_overrides:
                    disk_extra_mocks.update(mock_overrides)
                cand_mocks, addr_mocks = self._build_callee_mocks(
                    rep.discovered_callees, rep.callee_summaries, disk_extra_mocks or None
                )
                if rep.address_mock_overrides:
                    addr_mocks = {**addr_mocks, **rep.address_mock_overrides}
                    for d_name, d_fn in rep.address_mock_overrides.values():
                        if (not rep.mock_overrides or d_name not in rep.mock_overrides) and (
                            not mock_overrides or d_name not in mock_overrides
                        ):
                            cand_mocks[d_name] = d_fn
                disk_api_arities = dict(self.api_arities)
                for k_cs, v_cs in rep.callee_summaries.items():
                    if k_cs not in disk_api_arities and v_cs.arity >= 0:
                        disk_api_arities[k_cs] = int(v_cs.arity)
                orc = DifferentialOracle(
                    abi=self.abi,
                    mock_handlers=cand_mocks,
                    address_mocks=addr_mocks,
                    api_arities=disk_api_arities or None,
                    smart_api_args=smart_api_args,
                    fixed_rdtsc=rep.fixed_rdtsc,
                    stop_vas=rep.stop_vas,
                )
                disk_ref_errs: List[Dict[str, Any]] = []
                vecs = (rep.verify_vectors + rep.seed_replay_vectors) or self.default_verify_vectors(
                    img_orig, orc, [], ref_errors_out=disk_ref_errs
                )
                dev_va = func_va_map[rep.va]
                prov = _audit_on_disk_pe_provenance(
                    out_pe_path=out_pe_path,
                    orig_img=img_orig,
                    disk_img=img_disk,
                    orig_va=rep.va,
                    devirt_va=dev_va,
                    expected_devirt_sec_va=prep.devirt_section_va,
                    obj_bytes=rep.lift_result.obj_bytes,
                    func_name=rep.func_name,
                    expected_section_name=prep.devirt_section_name,
                )
                d_rep = orc.compare(
                    img_orig,
                    img_disk,
                    vecs,
                    cand_required_exec_vas=[dev_va],
                )
                if d_rep.reference_errors:
                    disk_ref_errs.extend(d_rep.reference_errors)
                devirt_exec_all = (
                    d_rep.total > 0
                    and len(d_rep.per_vector_outcomes) == d_rep.total
                    and all(dev_va in row.get("cand_hit_vas", ()) for row in d_rep.per_vector_outcomes)
                )
                prov_errors = list(prov["errors"])
                if not devirt_exec_all:
                    prov_errors.append(f"on_disk_execution_never_entered_devirt_va(0x{dev_va:x})")
                prov_ok = (
                    prov["devirt_section_present"]
                    and prov["entry_bytes_patched"]
                    and prov["devirt_code_matches_obj"]
                    and devirt_exec_all
                    and len(prov_errors) == 0
                )
                d_oracle_status = classify_oracle_status(
                    True, d_rep, obj_available=True, extra_reference_errors=disk_ref_errs
                )
                if not prov_ok:
                    d_oracle_status = OracleStatus.FAILED
                on_disk_results.append({
                    "va": hex(rep.va),
                    "devirt_va": hex(dev_va),
                    "func_name": rep.func_name,
                    "selected_backend": rep.selected_backend or rep.mode,
                    "recovery_scope": rep.recovery_scope,
                    "independence_status": rep.independence_status,
                    "oracle_status": d_oracle_status,
                    "execution_success": d_rep.execution_success,
                    "passed": d_rep.passed if prov_ok else 0,
                    "total": d_rep.total,
                    "all_passed": (d_oracle_status == OracleStatus.PASSED and prov_ok),
                    "provenance_ok": prov_ok,
                    "devirt_section_present": prov["devirt_section_present"],
                    "entry_bytes_patched": prov["entry_bytes_patched"],
                    "devirt_code_matches_obj": prov["devirt_code_matches_obj"],
                    "devirt_entry_executed_all": devirt_exec_all,
                    "provenance_errors": prov_errors,
                    "reduction_pct": round(d_rep.reduction_pct, 2),
                    "failures": list(d_rep.failures),
                    "reference_errors": disk_ref_errs,
                    "verify_env": {
                        "abi": self.abi,
                        "smart_api_args": bool(smart_api_args),
                        "fixed_rdtsc": rep.fixed_rdtsc,
                        "mock_names": sorted(cand_mocks.keys()),
                        "address_mock_count": len(addr_mocks),
                        "independent_on_disk_pe": prov_ok,
                    },
                })

        if ida_script_path:
            lines = [
                "# Auto-generated by custom-vm-llvm devirt_kit.py",
                "import ida_funcs, ida_name, ida_auto, idc",
            ]
            if self.image.oep_va:
                lines.append(f"ida_funcs.add_func({self.image.oep_va:#x})")
                lines.append(f"ida_name.set_name({self.image.oep_va:#x}, 'unpacked_OEP', ida_name.SN_NOWARN)")
            for orig_va, new_va in sorted(func_va_map.items()):
                r_match = next((r for r in eligible_reps if r.va == orig_va), None)
                nm = r_match.func_name if r_match else f"devirt_{orig_va:x}"
                lines.append(f"ida_funcs.add_func({new_va:#x})")
                lines.append(f"ida_name.set_name({new_va:#x}, {nm!r}, ida_name.SN_NOWARN)")
                lines.append(f"idc.set_cmt({orig_va:#x}, 'Patched -> .devirt {new_va:#x} ({nm})', 1)")
            lines.append("ida_auto.auto_wait()")
            lines.append("print('[devirt_kit] Annotations applied.')")
            os.makedirs(os.path.dirname(os.path.abspath(ida_script_path)), exist_ok=True)
            with open(ida_script_path, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")

        # P0.1 / R01–R03: Strict per-function ID reconciliation merging facade + patcher skips!
        recon = reconcile_patch_verification(
            requested_ids=[r.va for r in reports],
            eligible_ids=[r.va for r in eligible_reps],
            produced_ids=[pf.orig_va for pf in prep.patched_funcs],
            on_disk_results=on_disk_results,
            facade_skipped=skipped_reps,
            patcher_skipped=prep.skipped_funcs,
            verify_on_disk_enabled=verify_on_disk,
            file_written=os.path.exists(out_pe_path),
            non_function_work_present=bool(prep.patched_import_sites or prep.rebuilt_iat_slots),
        )

        summary = {
            "out_pe": out_pe_path,
            "file_written": recon.file_written,
            "out_size_bytes": len(prep.output_pe_bytes),
            "devirt_va": hex(prep.devirt_section_va),
            "devirt_size": prep.devirt_section_size,
            "patched_functions": {hex(k): hex(v) for k, v in sorted(func_va_map.items())},
            "skipped_functions": recon.skipped_merged,
            "patched_vmp_import_sites": len(prep.patched_import_sites),
            "rebuilt_iat_slots": len(prep.rebuilt_iat_slots),
            "on_disk_verification": on_disk_results,
            "on_disk_status": recon.on_disk_status,
            "on_disk_all_passed": recon.on_disk_all_passed,
            "verification_reconciliation": recon.to_dict(),
            "functions": [r.to_dict() for r in reports],
        }
        if manifest_path:
            os.makedirs(os.path.dirname(os.path.abspath(manifest_path)), exist_ok=True)
            with open(manifest_path, "w", encoding="utf-8") as f:
                json.dump(summary, f, indent=2)
        return summary

    def probe_vm(
        self,
        va: int,
        max_insns: int = 50_000,
        address_mocks: Optional[Dict[int, Tuple[str, MockFn]]] = None,
    ) -> Dict[str, Any]:
        """Run `vm_probe` handler-table discovery + Unicorn VM trace summary through `DevirtSession`."""
        from vm_probe import format_probe_summary, scan_handler_tables, trace_vm

        img_fn = _clone_image(self.image, va)
        tables = scan_handler_tables(self.pe_path) if self.pe_path and os.path.exists(self.pe_path) else []
        rep = trace_vm(
            img_fn,
            va,
            max_insns=max_insns,
            address_mocks=address_mocks,
            known_tables=tables,
        )
        return {
            "va": hex(va),
            "handler_tables_found": len(tables),
            "summary": format_probe_summary(rep),
        }

    @staticmethod
    def peel_ir(
        ll_text: str,
        params: Sequence[str] = (),
        run_unmask: bool = True,
    ) -> Dict[str, Any]:
        """
        Run `semantic_peel` structured DAG if-conversion, Boolean A2B/B2A gadget scan,
        fail-closed paired-mask collapsing, and optional sound SSA unmasking on LLVM IR.
        """
        from semantic_peel import (
            collapse_fp_linear_pairs,
            find_a2b_b2a_gadgets,
            if_convert_dag_to_1bb,
            sound_unmask_ir,
        )

        flat_ll = ll_text
        if_converted = False
        _bb_labels = re.findall(r"^[A-Za-z0-9_.$]+:\s*(?:;.*)?$", ll_text, flags=re.M)
        if len(_bb_labels) > 1:
            try:
                flat_ll, _ifc_rep = if_convert_dag_to_1bb(ll_text)
                if_converted = True
            except Exception:
                flat_ll = ll_text

        a2b_gadgets = find_a2b_b2a_gadgets(flat_ll)
        cur_ll = flat_ll
        peel_rep = None
        unmask_rep = None
        if params:
            cur_ll, peel_rep = collapse_fp_linear_pairs(cur_ll, params=list(params))
            if run_unmask:
                cur_ll, unmask_rep = sound_unmask_ir(cur_ll, params=list(params))
        return {
            "if_converted": if_converted,
            "a2b_b2a_gadgets": a2b_gadgets,
            "paired_mask_report": peel_rep,
            "unmask_report": unmask_rep,
            "opt_ll": cur_ll,
        }

    @staticmethod
    def compile_oracle(
        ll_modules: Dict[str, str],
        opt_level: str = "-O2",
        timeout_s: int = 90,
    ) -> Any:
        """Compile LLVM IR modules into a fast native `.dll`/`.so` oracle via `threaded_vm_cfg`."""
        from threaded_vm_cfg import compile_ll_to_shared_oracle

        return compile_ll_to_shared_oracle(ll_modules, opt_level=opt_level, timeout_s=timeout_s)


def _cli_main(argv: Optional[Sequence[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="devirt_kit.py",
        description="Agent-friendly fail-closed VM devirtualization facade & CLI.",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    # probe
    p_pr = sub.add_parser("probe", help="Classify a target VA (VMP import thunk, static CRT memop, leaf, or VM trace)")
    p_pr.add_argument("pe_path")
    p_pr.add_argument("--va", required=True, help="Target VA in hex (e.g. 0x140014370)")
    p_pr.add_argument("--unpack-ep", action="store_true")
    p_pr.add_argument("--max-steps", type=int, default=50_000)

    # lift
    p_lf = sub.add_parser("lift", help="Lift, verify (smart_api_args=True), and audit cleanliness of one VA")
    p_lf.add_argument("pe_path")
    p_lf.add_argument("--va", required=True)
    p_lf.add_argument("--name", default=None)
    p_lf.add_argument("--mode", choices=("auto", "unroll", "multi", "vip_cfg", "static_cfg"), default="auto")
    p_lf.add_argument("--vip-reg", default=None, help="Optional explicit VM IP register for vip_cfg mode (e.g. rsi)")
    p_lf.add_argument("--rolling-key-reg", default=None, help="Optional explicit rolling key register for vip_cfg mode")
    p_lf.add_argument("--unpack-ep", action="store_true")
    p_lf.add_argument("--strict-jcc-guards", action="store_true", default=True, help="Guard all single-sided native Jcc instructions (default: enabled)")
    p_lf.add_argument("--no-strict-jcc-guards", dest="strict_jcc_guards", action="store_false", help="Disable native Jcc guards (forces recovery_scope=trace_only when Jcc skipped)")
    p_lf.add_argument("--no-guard-vm-jcc", action="store_true")
    p_lf.add_argument("--no-auto-branches", action="store_true")
    p_lf.add_argument("--max-branches", type=int, default=6)
    p_lf.add_argument("--max-steps", type=int, default=250_000)
    p_lf.add_argument("--chunk-steps", type=int, default=4000)
    p_lf.add_argument("--seed", action="append", default=[], help="Seed spec e.g. 'wstr:C:\\a,wstr:C:\\b,0,0'")
    p_lf.add_argument("--callee-summary", action="append", default=[], help="e.g. 'sub_14000ea60:3:r1=512,w0=32'")
    p_lf.add_argument("--ir-out", default=None)
    p_lf.add_argument("--no-verify", action="store_true")
    p_lf.add_argument("--json", action="store_true")

    # patch
    p_pt = sub.add_parser("patch", help="Batch-lift and fail-closed patch functions from a JSON spec")
    p_pt.add_argument("pe_path")
    p_pt.add_argument("--out", required=True, help="Output devirtualized PE path")
    p_pt.add_argument("--spec", required=True, help="JSON plan with 'functions': [{va, name, mode, ...}]")
    p_pt.add_argument("--unpack-ep", action="store_true")
    p_pt.add_argument("--ir-dir", default=None)
    p_pt.add_argument("--ida-script", default=None)
    p_pt.add_argument("--manifest", default=None)
    p_pt.add_argument("--no-vmp-imports", action="store_true")
    p_pt.add_argument("--no-verify-on-disk", action="store_true")

    # vm-probe
    p_vp = sub.add_parser("vm-probe", help="Scan VM handler tables and summarize VM dispatch topology via vm_probe")
    p_vp.add_argument("pe_path")
    p_vp.add_argument("--va", required=True, help="Target VM entry VA in hex")
    p_vp.add_argument("--unpack-ep", action="store_true")
    p_vp.add_argument("--max-insns", type=int, default=50_000)

    # peel
    p_pl = sub.add_parser("peel", help="Run semantic_peel DAG if-conversion, A2B/B2A scan, and sound unmasking on an .ll file")
    p_pl.add_argument("ll_path", help="Input LLVM IR (.ll) file")
    p_pl.add_argument("--params", default="", help="Comma-separated SSA input params (e.g. %%k,%%seed)")
    p_pl.add_argument("--no-unmask", action="store_true")
    p_pl.add_argument("--out", default=None, help="Optional output path for peeled .ll")

    args = ap.parse_args(argv)

    if args.cmd == "vm-probe":
        sess = DevirtSession.from_pe(args.pe_path, unpack_ep=args.unpack_ep)
        out = sess.probe_vm(int(args.va, 0), max_insns=args.max_insns)
        print(out["summary"])
        return 0

    if args.cmd == "peel":
        raw_ll = open(args.ll_path, "r", encoding="utf-8").read()
        plist = [p.strip() for p in args.params.split(",") if p.strip()]
        res = DevirtSession.peel_ir(raw_ll, params=plist, run_unmask=(not args.no_unmask))
        if args.out:
            with open(args.out, "w", encoding="utf-8") as f:
                f.write(res["opt_ll"])
        print(json.dumps({
            "if_converted": res["if_converted"],
            "a2b_b2a_gadgets_count": len(res["a2b_b2a_gadgets"]) if isinstance(res["a2b_b2a_gadgets"], (list, dict)) else 0,
            "out_lines": len(res["opt_ll"].splitlines()),
            "saved": args.out,
        }, indent=2))
        return 0

    if args.cmd == "probe":
        sess = DevirtSession.from_pe(args.pe_path, unpack_ep=args.unpack_ep)
        out = sess.probe_va(int(args.va, 0), max_steps=args.max_steps)
        print(json.dumps(out, indent=2))
        return 0

    if args.cmd == "lift":
        sums = dict(parse_callee_summary_spec(s) for s in args.callee_summary)
        seeds = [parse_seed_spec(s, i) for i, s in enumerate(args.seed)] if args.seed else None
        sess = DevirtSession.from_pe(args.pe_path, unpack_ep=args.unpack_ep, callee_summaries=sums)
        rep = sess.lift_function(
            int(args.va, 0),
            func_name=args.name,
            seeds=seeds,
            mode=args.mode,
            strict_jcc_guards=args.strict_jcc_guards,
            guard_vm_jcc=(not args.no_guard_vm_jcc),
            auto_discover_branches=(not args.no_auto_branches),
            max_branches=args.max_branches,
            max_steps=args.max_steps,
            chunk_steps=args.chunk_steps,
            verify=(not args.no_verify),
            save_ir_path=args.ir_out,
            vip_reg=args.vip_reg,
            rolling_key_reg=args.rolling_key_reg,
        )
        if args.json:
            print(rep.to_json())
        else:
            cr_s = rep.cleanliness.summary() if rep.cleanliness else "n/a"
            print(
                f"{rep.func_name} ({rep.va:#x}) | mode={rep.mode} | optIR={rep.opt_ir_insns} "
                f"| oracle={rep.oracle_status} ({rep.diff_passed}/{rep.diff_total}, {rep.reduction_pct:+.2f}%) "
                f"| scope={rep.recovery_scope} | eligible={rep.patch_eligible} ({rep.skip_reason or 'OK'})"
            )
            print(f"  cleanliness: {cr_s}")
        if args.no_verify:
            return 0 if (rep.lift_result is not None and rep.lift_result.obj_bytes is not None) else 2
        return 0 if rep.oracle_status == OracleStatus.PASSED else 2

    if args.cmd == "patch":
        plan = json.load(open(args.spec, "r", encoding="utf-8"))
        global_sums = dict(parse_callee_summary_spec(s) for s in plan.get("callee_summaries", []))
        sess = DevirtSession.from_pe(args.pe_path, unpack_ep=args.unpack_ep, callee_summaries=global_sums)
        reps: List[DevirtFunctionReport] = []
        for item in plan.get("functions", []):
            va = int(str(item["va"]), 0)
            fn = item.get("name") or f"devirt_{va:x}"
            f_sums = dict(parse_callee_summary_spec(s) for s in item.get("callee_summaries", []))
            f_seeds = [parse_seed_spec(s, i) for i, s in enumerate(item.get("seeds", []))] or None
            ir_p = os.path.join(args.ir_dir, f"{fn}.ll") if args.ir_dir else None
            reps.append(
                sess.lift_function(
                    va,
                    func_name=fn,
                    seeds=f_seeds,
                    mode=item.get("mode", "auto"),
                    strict_jcc_guards=bool(item.get("strict_jcc_guards", True)),
                    guard_vm_jcc=bool(item.get("guard_vm_jcc", True)),
                    auto_discover_branches=bool(item.get("auto_discover_branches", True)),
                    max_branches=int(item.get("max_branches", 6)),
                    max_steps=int(item.get("max_steps", 250_000)),
                    chunk_steps=int(item.get("chunk_steps", 4000)),
                    callee_summaries=f_sums,
                    save_ir_path=ir_p,
                )
            )
        summary = sess.patch_pe(
            args.out,
            reps,
            patch_vmp_imports=(not args.no_vmp_imports),
            verify_on_disk=(not args.no_verify_on_disk),
            ida_script_path=args.ida_script,
            manifest_path=args.manifest,
        )
        print(json.dumps(summary, indent=2))
        if args.no_verify_on_disk:
            return 0 if summary["file_written"] else 2
        st = summary["on_disk_status"]
        if st == OnDiskStatus.PASSED:
            return 0
        if st == OnDiskStatus.NOT_APPLICABLE and summary["file_written"]:
            return 0
        return 2

    return 1


if __name__ == "__main__":
    raise SystemExit(_cli_main())
