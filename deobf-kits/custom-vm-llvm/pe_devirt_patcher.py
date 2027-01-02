"""
pe_devirt_patcher.py — Selective `.devirt` PE32+ Reconstruction & COFF Relocator
for REartex's private `deobf-kits/custom-vm-llvm/` toolkit.

Takes verified devirtualized AMD64 COFF `.obj` functions (compiled from collapsed
LLVM IR) and patches them cleanly back into an unpacked or native x86-64 PE binary:
  1. `materialize_unpacked_pe_bytes(orig_pe_path_or_bytes, unpacked_image, set_oep=True)`:
     Converts an in-memory `CodeImage` snapshot (from `CodeImage.from_pe_after_ep`)
     into a structurally valid on-disk PE32+ using 1:1 Scylla-style section mapping
     (`PointerToRawData == VirtualAddress`) with updated OEP.
  2. `patch_pe_with_devirt_section(pe_bytes, specs, ...)`:
     - Enforces a strict selectivity gate (`require_verified=True`, `allow_uncovered_bails=False`)
       so ONLY DifferentialOracle-verified, bail-free functions are patched.
     - Relocates each AMD64 COFF `.obj` (`.text`, `.rdata`/`.rodata`/`.data`,
       `ADDR64`, `ADDR32NB`, `REL32`, `REL32_1..5`) directly into a new `.devirt`
       executable section appended to the PE.
     - Resolves external calls cleanly:
         * `sub_<hex>` or explicit `callee_vas` within +/-2GB -> direct `call rel32`!
         * IAT slots in `iat_stubs` -> standard 6-byte `jmp qword ptr [rip + disp32]`
           thunk inside `.devirt` (recognized automatically by IDA Pro / Ghidra!).
         * Far 64-bit targets (> +/-2GB, e.g. resolved `sys_exports`) -> 14-byte
           `jmp qword ptr [rip+0]; dq target_va` trampoline inside `.devirt`.
     - Patches each original function entry (`orig_va`) with a 5-byte `E9 rel32`
       (or 14-byte indirect jump) jumping directly to its clean `.devirt` implementation.
     - Validates the emitted PE via `pefile.PE(data=...)`.

Zero host execution of target binaries.
"""

from __future__ import annotations

import os
import re
import struct
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

import pefile
import unicorn
from unicorn import x86_const as uc_x86

from diff_oracle import CodeImage


def _align_up(val: int, align: int) -> int:
    if align <= 1:
        return val
    return (val + align - 1) & ~(align - 1)


@dataclass
class DevirtPatchSpec:
    orig_va: int
    func_name: str
    obj_bytes: bytes
    callee_vas: Dict[str, int] = field(default_factory=dict)  # sym_name -> target VA
    verified: bool = True
    uncovered_bails: int = 0
    partial_guards: int = 0


@dataclass
class PatchedFuncInfo:
    orig_va: int
    devirt_va: int
    code_size: int
    func_name: str
    relocs_applied: int
    partial_guards: int = 0


@dataclass
class VMPImportSite:
    callsite_va: int     # VA of the `E8 rel32` instruction
    patch_va: int        # Start VA of the 6-byte span to patch (`callsite_va` or `callsite_va - 1`)
    patch_len: int       # Always 6 for clean `FF 15` / `FF 25` replacements
    kind: str            # "call_junk" | "push_call" | "push_call_tailjmp" | "call_junk_tailjmp"
    is_tail_jmp: bool    # True -> `FF 25 disp32` (`jmp [iat]`), False -> `FF 15 disp32` (`call [iat]`)
    stub_va: int         # Original VMP stub target VA
    api_va: int          # Resolved system export VA in `sys_exports`
    full_api: str        # e.g. "kernel32.dll!CreateFileW"
    dll_name: str        # e.g. "kernel32.dll"
    api_name: str        # e.g. "CreateFileW"
    pushed_reg: str = "" # Non-empty for Pattern B/C (`push reg; call stub`)


@dataclass
class PEPatchReport:
    output_pe_bytes: bytes
    devirt_section_va: int
    devirt_section_size: int
    patched_funcs: List[PatchedFuncInfo] = field(default_factory=list)
    skipped_funcs: List[Tuple[int, str, str]] = field(default_factory=list)  # (orig_va, name, reason)
    patched_import_sites: List[VMPImportSite] = field(default_factory=list)
    rebuilt_iat_slots: Dict[str, int] = field(default_factory=dict)  # "dll!api" -> real IAT slot VA
    rebuilt_dll_count: int = 0
    import_dir_rva: int = 0
    devirt_section_name: str = ".devirt"

    def write(self, out_path: str) -> None:
        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
        with open(out_path, "wb") as f:
            f.write(self.output_pe_bytes)


_VMP_IMP_REG_LIST: Tuple[Tuple[str, int], ...] = (
    ("rax", uc_x86.UC_X86_REG_RAX), ("rbx", uc_x86.UC_X86_REG_RBX),
    ("rcx", uc_x86.UC_X86_REG_RCX), ("rdx", uc_x86.UC_X86_REG_RDX),
    ("rsi", uc_x86.UC_X86_REG_RSI), ("rdi", uc_x86.UC_X86_REG_RDI),
    ("rbp", uc_x86.UC_X86_REG_RBP), ("r8", uc_x86.UC_X86_REG_R8),
    ("r9", uc_x86.UC_X86_REG_R9), ("r10", uc_x86.UC_X86_REG_R10),
    ("r11", uc_x86.UC_X86_REG_R11), ("r12", uc_x86.UC_X86_REG_R12),
    ("r13", uc_x86.UC_X86_REG_R13), ("r14", uc_x86.UC_X86_REG_R14),
    ("r15", uc_x86.UC_X86_REG_R15),
)
_PUSH1_REG_BY_OPCODE: Dict[int, str] = {
    0x50: "rax", 0x51: "rcx", 0x52: "rdx", 0x53: "rbx",
    0x54: "rsp", 0x55: "rbp", 0x56: "rsi", 0x57: "rdi",
}
_PUSH2_REX41_REG_BY_OPCODE: Dict[int, str] = {
    0x50: "r8", 0x51: "r9", 0x52: "r10", 0x53: "r11",
    0x54: "r12", 0x55: "r13", 0x56: "r14", 0x57: "r15",
}


def _collect_vmp_wiped_pdata_spans(
    pe: pefile.PE,
    mem_img: bytearray,
    ib: int,
    text_lo: int,
    text_hi: int,
    eff_vmp: Sequence[Tuple[int, int]],
) -> List[Tuple[int, int]]:
    """
    Identify `.text` `.pdata` `RUNTIME_FUNCTION` spans whose entry jumps directly
    into a VMP section (`E9 rel32`, `E8 rel32`, or `68 imm32; E9 rel32`).
    VMP 3.6+ wipes the original body of such functions and frequently reuses
    their interior bytes as `.text` code-cave import trampolines.
    """
    def _in_vmp(va: int) -> bool:
        return any(lo <= va < hi for lo, hi in eff_vmp)

    spans: List[Tuple[int, int]] = []
    if len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) <= 3:
        return spans
    exc = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
    if not exc.VirtualAddress or exc.Size < 12:
        return spans
    p_off = exc.VirtualAddress
    p_end = min(p_off + exc.Size, len(mem_img))
    for off in range(p_off, p_end - 11, 12):
        b_rva, e_rva, _ = struct.unpack_from("<III", mem_img, off)
        if b_rva == 0 or e_rva <= b_rva:
            continue
        b_va = ib + b_rva
        e_va = ib + e_rva
        if not (text_lo <= b_va < text_hi) or e_rva > len(mem_img):
            continue
        op0 = mem_img[b_rva]
        wiped = False
        if op0 in (0xE8, 0xE9) and b_rva + 5 <= len(mem_img):
            rel = struct.unpack_from("<i", mem_img, b_rva + 1)[0]
            if _in_vmp((b_va + 5 + rel) & 0xFFFFFFFFFFFFFFFF):
                wiped = True
        elif op0 == 0x68 and b_rva + 10 <= len(mem_img) and mem_img[b_rva + 5] == 0xE9:
            rel = struct.unpack_from("<i", mem_img, b_rva + 6)[0]
            if _in_vmp((b_va + 10 + rel) & 0xFFFFFFFFFFFFFFFF):
                wiped = True
        elif (
            (0x50 <= op0 <= 0x57 or op0 in (0x41, 0x68))
            and b_rva + 6 <= len(mem_img)
            and 0x9C in mem_img[b_rva + 1 : b_rva + 6]
        ):
            # In-place VMP Ultra function (`push reg/imm; pushfq; movabs ...`) whose
            # interior frequently doubles as `.text` code-cave import trampolines.
            wiped = True
        if wiped and (e_va - b_va) >= 10:
            spans.append((b_va, e_va))
    return spans


def discover_vmp_import_callsites(
    pe_bytes_or_path: Any,
    sys_exports: Dict[int, str],
    text_section_name: str = ".text",
    vmp_ranges: Optional[Sequence[Tuple[int, int]]] = None,
    exclude_spans: Optional[Sequence[Tuple[int, int]]] = None,
    max_stub_steps: int = 2500,
    include_text_caves: bool = True,
    skip_wiped_pdata_bodies: bool = True,
) -> List[VMPImportSite]:
    """
    Fast, 100%-sound VMP 3.x x64 Import-Protection Devirtualizer (~0.2s for 1,300+ stubs).

    Scans `.text` for every `E8 rel32` targeting a VMP executable section (or, when
    `include_text_caves=True`, targeting a `.text` code-cave inside a VMP-wiped
    `.pdata` function body) and verifies each stub in a range-hooked Unicorn x64
    sandbox against sentinel registers & stack slots, accepting ONLY mathematically
    exact 6-byte and 7-byte REX Win64 IAT replacement patterns:
      - 6-byte: `call_junk`, `push_call`, `push_call_tailjmp`, `call_junk_tailjmp`
      - 7-byte REX: `rex48_push1_call` (`48 50..57 E8`), `rex48_push1_tailjmp`,
        `push2_call` (`41 50..57 E8`), `push2_tailjmp`,
        `rex48_call_junk` (`48 E8`), `rex48_call_junk_tailjmp`

    Zero host execution. Automatically excludes dead callsites inside VMP-wiped
    `.pdata` function interiors (when `skip_wiped_pdata_bodies=True`) and drops
    any overlapping spans or sites intersecting `exclude_spans`.
    """
    if not sys_exports:
        return []
    raw = (
        bytes(pe_bytes_or_path)
        if isinstance(pe_bytes_or_path, (bytes, bytearray))
        else open(pe_bytes_or_path, "rb").read()
    )
    pe = pefile.PE(data=raw, fast_load=True)
    if pe.OPTIONAL_HEADER.Magic != 0x20B:
        raise ValueError("discover_vmp_import_callsites supports x86-64 PE32+ images")

    ib = pe.OPTIONAL_HEADER.ImageBase
    img_sz = _align_up(pe.OPTIONAL_HEADER.SizeOfImage, 0x1000)
    mem_img = bytearray(img_sz)
    hdr_sz = min(pe.OPTIONAL_HEADER.SizeOfHeaders, len(raw), img_sz)
    mem_img[:hdr_sz] = raw[:hdr_sz]

    text_lo = text_hi = 0
    inferred_vmp: List[Tuple[int, int]] = []
    for s in pe.sections:
        snm = s.Name.rstrip(b"\x00").decode(errors="ignore")
        s_rva = s.VirtualAddress
        s_data = s.get_data()
        end = min(s_rva + len(s_data), img_sz)
        if s_rva < end:
            mem_img[s_rva:end] = s_data[: end - s_rva]
        sec_lo = ib + s_rva
        sec_hi = ib + s_rva + max(s.Misc_VirtualSize, len(s_data))
        if snm == text_section_name:
            text_lo, text_hi = sec_lo, sec_hi
        elif (s.Characteristics & 0x20000000) != 0 and snm != ".devirt":
            inferred_vmp.append((sec_lo, sec_hi))

    if text_hi <= text_lo:
        return []
    eff_vmp = list(vmp_ranges) if vmp_ranges is not None else inferred_vmp
    if not eff_vmp:
        return []

    wiped_spans = (
        _collect_vmp_wiped_pdata_spans(pe, mem_img, ib, text_lo, text_hi, eff_vmp)
        if (include_text_caves or skip_wiped_pdata_bodies)
        else []
    )
    wiped_interiors = [(b + 5, e) for b, e in wiped_spans if e > b + 5]

    # Collect all `.pdata` function BeginAddresses in `.text` so mid-function `.text`
    # code-cave targets (e.g. inside in-place Ultra VMP functions) can be detected cleanly!
    pdata_entries: Set[int] = set()
    if include_text_caves and len(pe.OPTIONAL_HEADER.DATA_DIRECTORY) > 3:
        exc_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[3]
        if exc_dir.VirtualAddress and exc_dir.Size >= 12:
            p_off0 = exc_dir.VirtualAddress
            p_end0 = min(p_off0 + exc_dir.Size, len(mem_img))
            for po in range(p_off0, p_end0 - 11, 12):
                b_rva, e_rva, _ = struct.unpack_from("<III", mem_img, po)
                if b_rva and e_rva > b_rva:
                    pdata_entries.add(ib + b_rva)

    # Pre-index canonical public Win32 DLL names for `kernelbase.dll` forwarded exports
    # (`kernel32.dll` / `advapi32.dll`) so IDA/Ghidra type libraries resolve prototypes cleanly.
    canon_dll_by_api: Dict[str, str] = {}
    for _eva, _full in sys_exports.items():
        if "!" in _full:
            _d, _a = _full.split("!", 1)
            _dl = _d.lower()
            if _dl == "kernel32.dll":
                canon_dll_by_api[_a] = _d
            elif _dl == "advapi32.dll" and _a not in canon_dll_by_api:
                canon_dll_by_api[_a] = _d

    def _in_ranges(va: int, ranges: Sequence[Tuple[int, int]]) -> bool:
        return any(lo <= va < hi for lo, hi in ranges)

    def _looks_like_text_vmp_cave(tgt: int) -> bool:
        if not (text_lo <= tgt < text_hi) or tgt in pdata_entries:
            return False
        t_off = tgt - ib
        if t_off < 0 or t_off + 6 > len(mem_img):
            return False
        win = mem_img[t_off : min(t_off + 12, len(mem_img))]
        # Pattern 1: VMP in-place code-cave obfuscated prologue (`pushfq` 0x9C within first 4 bytes)
        if 0x9C in win[:4]:
            return True
        # Pattern 2: 1-hop `.text` trampoline (`E8`/`E9` within first 6 bytes landing in `eff_vmp`,
        # or `pop reg; call <text_stub>` where `<text_stub>` jumps into `eff_vmp` / has `pushfq`)
        for delta in range(min(6, len(win) - 4)):
            op_b = win[delta]
            if op_b in (0xE8, 0xE9):
                r_hop = struct.unpack_from("<i", mem_img, t_off + delta + 1)[0]
                hop_va = (tgt + delta + 5 + r_hop) & 0xFFFFFFFFFFFFFFFF
                if _in_ranges(hop_va, eff_vmp):
                    return True
                if delta <= 1 and (0x50 <= win[0] <= 0x5F) and text_lo <= hop_va < text_hi and hop_va not in pdata_entries:
                    return True
        return False

    def _is_stub_target(tgt: int) -> bool:
        if _in_ranges(tgt, eff_vmp):
            return True
        if include_text_caves:
            if wiped_interiors and _in_ranges(tgt, wiped_interiors):
                return True
            if _looks_like_text_vmp_cave(tgt):
                return True
        return False

    candidates: List[Tuple[int, int]] = []
    t_off_lo = text_lo - ib
    t_off_hi = min(text_hi - ib, len(mem_img)) - 6
    for off in range(max(t_off_lo, 2), t_off_hi):
        if mem_img[off] == 0xE8:
            va = ib + off
            if skip_wiped_pdata_bodies and wiped_interiors and _in_ranges(va, wiped_interiors):
                continue
            rel = struct.unpack_from("<i", mem_img, off + 1)[0]
            tgt = (va + 5 + rel) & 0xFFFFFFFFFFFFFFFF
            if _is_stub_target(tgt):
                candidates.append((va, tgt))

    if not candidates:
        return []

    # Fast single-instance Unicorn emulator with range-scoped hook ONLY on `sys_exports`
    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    uc.mem_map(ib, img_sz)
    uc.mem_write(ib, bytes(mem_img))

    stack_base = 0x7FF00000
    stack_size = 0x20000
    uc.mem_map(stack_base, stack_size)

    exp_lo = min(sys_exports.keys()) & ~0xFFF
    exp_hi = _align_up(max(sys_exports.keys()) + 16, 0x1000)
    uc.mem_map(exp_lo, exp_hi - exp_lo)
    for eva in sys_exports:
        uc.mem_write(eva, b"\xC3")

    sentinels = {
        r: ((i + 1) * 0x1111111100000001) & 0xFFFFFFFFFFFFFFFF
        for i, (r, _) in enumerate(_VMP_IMP_REG_LIST)
    }
    hit: Dict[str, Any] = {}

    def _on_export_hit(u: unicorn.Uc, addr: int, _sz: int, _ud: Any) -> None:
        if addr in sys_exports:
            rsp_now = u.reg_read(uc_x86.UC_X86_REG_RSP)
            try:
                ret_va = struct.unpack("<Q", bytes(u.mem_read(rsp_now, 8)))[0]
            except Exception:
                ret_va = 0
            hit["api_va"] = addr
            hit["full_api"] = sys_exports[addr]
            hit["rsp"] = rsp_now
            hit["ret_va"] = ret_va
            hit["regs"] = {r: u.reg_read(rid) for r, rid in _VMP_IMP_REG_LIST}
            u.emu_stop()

    uc.hook_add(unicorn.UC_HOOK_CODE, _on_export_hit, begin=exp_lo, end=exp_hi)

    rsp0 = stack_base + 0x10000
    base_stk = [0xCAFE000000000000 + k for k in range(16)]
    excl = list(exclude_spans or ())

    def _is_excluded(p_va: int, p_len: int) -> bool:
        p_end = p_va + p_len
        return any(not (p_end <= elo or p_va >= ehi) for elo, ehi in excl)

    found: List[VMPImportSite] = []
    for va, tgt in candidates:
        hit.clear()
        for r, rid in _VMP_IMP_REG_LIST:
            uc.reg_write(rid, sentinels[r])
        uc.reg_write(uc_x86.UC_X86_REG_EFLAGS, 0x202)
        base_stk[0] = va + 5
        uc.mem_write(rsp0 - 0x40, b"\x00" * 0x40)
        uc.mem_write(rsp0, struct.pack("<16Q", *base_stk))
        uc.reg_write(uc_x86.UC_X86_REG_RSP, rsp0)
        try:
            uc.emu_start(tgt, 0, count=max_stub_steps)
        except Exception:
            pass
        if "api_va" not in hit:
            continue

        rsp_d = hit["rsp"] - rsp0
        ret_va = hit["ret_va"]
        chg = tuple(sorted(r for r, v in hit["regs"].items() if v != sentinels[r]))
        off = va - ib
        pre1 = mem_img[off - 1]
        pre2 = mem_img[off - 2] if off >= 2 else 0
        full_api = hit["full_api"]
        if "!" in full_api:
            dll_nm, api_nm = full_api.split("!", 1)
        else:
            dll_nm, api_nm = "kernel32.dll", full_api
        if dll_nm.lower() == "kernelbase.dll" and api_nm in canon_dll_by_api:
            dll_nm = canon_dll_by_api[api_nm]
            full_api = f"{dll_nm}!{api_nm}"

        site: Optional[VMPImportSite] = None
        if rsp_d == 0 and ret_va == va + 6 and chg == ():
            if pre1 == 0x48:
                site = VMPImportSite(
                    callsite_va=va, patch_va=va - 1, patch_len=7, kind="rex48_call_junk",
                    is_tail_jmp=False, stub_va=tgt, api_va=hit["api_va"],
                    full_api=full_api, dll_name=dll_nm, api_name=api_nm,
                )
            else:
                site = VMPImportSite(
                    callsite_va=va, patch_va=va, patch_len=6, kind="call_junk",
                    is_tail_jmp=False, stub_va=tgt, api_va=hit["api_va"],
                    full_api=full_api, dll_name=dll_nm, api_name=api_nm,
                )
        elif rsp_d == 8 and ret_va == va + 5 and pre2 == 0x41 and pre1 in _PUSH2_REX41_REG_BY_OPCODE:
            preg = _PUSH2_REX41_REG_BY_OPCODE[pre1]
            if chg == (preg,) and hit["regs"][preg] == 0xCAFE000000000001:
                site = VMPImportSite(
                    callsite_va=va, patch_va=va - 2, patch_len=7, kind="push2_call",
                    is_tail_jmp=False, stub_va=tgt, api_va=hit["api_va"],
                    full_api=full_api, dll_name=dll_nm, api_name=api_nm, pushed_reg=preg,
                )
        elif rsp_d == 16 and ret_va == 0xCAFE000000000002 and pre2 == 0x41 and pre1 in _PUSH2_REX41_REG_BY_OPCODE:
            preg = _PUSH2_REX41_REG_BY_OPCODE[pre1]
            if chg == (preg,) and hit["regs"][preg] == 0xCAFE000000000001:
                site = VMPImportSite(
                    callsite_va=va, patch_va=va - 2, patch_len=7, kind="push2_tailjmp",
                    is_tail_jmp=True, stub_va=tgt, api_va=hit["api_va"],
                    full_api=full_api, dll_name=dll_nm, api_name=api_nm, pushed_reg=preg,
                )
        elif rsp_d == 8 and ret_va == va + 5 and pre1 in _PUSH1_REG_BY_OPCODE:
            preg = _PUSH1_REG_BY_OPCODE[pre1]
            if preg != "rsp" and chg == (preg,) and hit["regs"][preg] == 0xCAFE000000000001:
                if pre2 == 0x48:
                    site = VMPImportSite(
                        callsite_va=va, patch_va=va - 2, patch_len=7, kind="rex48_push1_call",
                        is_tail_jmp=False, stub_va=tgt, api_va=hit["api_va"],
                        full_api=full_api, dll_name=dll_nm, api_name=api_nm, pushed_reg=preg,
                    )
                else:
                    site = VMPImportSite(
                        callsite_va=va, patch_va=va - 1, patch_len=6, kind="push_call",
                        is_tail_jmp=False, stub_va=tgt, api_va=hit["api_va"],
                        full_api=full_api, dll_name=dll_nm, api_name=api_nm, pushed_reg=preg,
                    )
        elif rsp_d == 16 and ret_va == 0xCAFE000000000002 and pre1 in _PUSH1_REG_BY_OPCODE:
            preg = _PUSH1_REG_BY_OPCODE[pre1]
            if preg != "rsp" and chg == (preg,) and hit["regs"][preg] == 0xCAFE000000000001:
                if pre2 == 0x48:
                    site = VMPImportSite(
                        callsite_va=va, patch_va=va - 2, patch_len=7, kind="rex48_push1_tailjmp",
                        is_tail_jmp=True, stub_va=tgt, api_va=hit["api_va"],
                        full_api=full_api, dll_name=dll_nm, api_name=api_nm, pushed_reg=preg,
                    )
                else:
                    site = VMPImportSite(
                        callsite_va=va, patch_va=va - 1, patch_len=6, kind="push_call_tailjmp",
                        is_tail_jmp=True, stub_va=tgt, api_va=hit["api_va"],
                        full_api=full_api, dll_name=dll_nm, api_name=api_nm, pushed_reg=preg,
                    )
        elif rsp_d == 8 and ret_va == 0xCAFE000000000001 and chg == ():
            if pre1 == 0x48:
                site = VMPImportSite(
                    callsite_va=va, patch_va=va - 1, patch_len=7, kind="rex48_call_junk_tailjmp",
                    is_tail_jmp=True, stub_va=tgt, api_va=hit["api_va"],
                    full_api=full_api, dll_name=dll_nm, api_name=api_nm,
                )
            else:
                site = VMPImportSite(
                    callsite_va=va, patch_va=va, patch_len=6, kind="call_junk_tailjmp",
                    is_tail_jmp=True, stub_va=tgt, api_va=hit["api_va"],
                    full_api=full_api, dll_name=dll_nm, api_name=api_nm,
                )

        if site is not None and not _is_excluded(site.patch_va, site.patch_len):
            found.append(site)

    # Drop any pairwise overlapping patch spans conservatively (should be 0 in valid code)
    found.sort(key=lambda s: s.patch_va)
    clean: List[VMPImportSite] = []
    bad_idx: Set[int] = set()
    for i in range(len(found) - 1):
        if found[i].patch_va + found[i].patch_len > found[i + 1].patch_va:
            bad_idx.add(i)
            bad_idx.add(i + 1)
    for i, s in enumerate(found):
        if i not in bad_idx:
            clean.append(s)
    return clean


def _build_rebuilt_import_table(
    pe: pefile.PE,
    pe_raw: bytes,
    devirt_rva: int,
    devirt_buf: bytearray,
    new_imports: Iterable[Tuple[str, str]],
) -> Tuple[int, int, int, int, Dict[str, int], int]:
    """
    Append a complete, Windows-loader & IDA-compatible PE32+ Import Directory
    (preserving all original `IMAGE_IMPORT_DESCRIPTOR`s + adding new descriptors,
    INTs, IATs, and `IMAGE_IMPORT_BY_NAME`s for every recovered `(dll, api)`).

    Returns `(imp_dir_rva, imp_dir_size, new_iat_rva, new_iat_size, iat_slots_by_key, new_dll_count)`
    where `iat_slots_by_key` maps both `f"{dll}!{api}"` and `api` -> slot VA.
    """
    ib = pe.OPTIONAL_HEADER.ImageBase

    # Group unique new imports by lowercase DLL name, preserving clean casing
    dll_canon: Dict[str, str] = {}
    dll_apis: Dict[str, List[str]] = defaultdict(list)
    seen_pairs: Set[Tuple[str, str]] = set()
    for dll_nm, api_nm in new_imports:
        if not dll_nm or not api_nm:
            continue
        dl = dll_nm.lower()
        if dl not in dll_canon:
            dll_canon[dl] = dll_nm
        key = (dl, api_nm)
        if key not in seen_pairs:
            seen_pairs.add(key)
            dll_apis[dl].append(api_nm)

    sorted_dlls = sorted(dll_apis.keys())
    for dl in sorted_dlls:
        dll_apis[dl].sort()

    # Preserve original PE IMAGE_IMPORT_DESCRIPTOR structs verbatim (so unpatched CRT IAT refs stay intact!)
    orig_descs: List[bytes] = []
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            st = entry.struct
            orig_descs.append(
                struct.pack(
                    "<IIIII",
                    st.OriginalFirstThunk,
                    st.TimeDateStamp,
                    st.ForwarderChain,
                    st.Name,
                    st.FirstThunk,
                )
            )

    pad = _align_up(len(devirt_buf), 8) - len(devirt_buf)
    if pad:
        devirt_buf.extend(b"\x00" * pad)

    total_descs = len(orig_descs) + len(sorted_dlls) + 1  # +1 null terminator
    imp_dir_off = len(devirt_buf)
    imp_dir_rva = devirt_rva + imp_dir_off
    imp_dir_size = total_descs * 20
    devirt_buf.extend(b"\x00" * imp_dir_size)

    # Write preserved original descriptors first
    for idx, dbytes in enumerate(orig_descs):
        pos = imp_dir_off + idx * 20
        devirt_buf[pos : pos + 20] = dbytes

    # Reserve contiguous IAT block (8-byte aligned) so DataDirectory[IAT] is clean
    pad = _align_up(len(devirt_buf), 8) - len(devirt_buf)
    if pad:
        devirt_buf.extend(b"\x00" * pad)
    new_iat_off = len(devirt_buf)
    new_iat_rva = devirt_rva + new_iat_off

    iat_offs_by_dll: Dict[str, int] = {}
    for dl in sorted_dlls:
        iat_offs_by_dll[dl] = len(devirt_buf)
        devirt_buf.extend(b"\x00" * ((len(dll_apis[dl]) + 1) * 8))
    new_iat_size = len(devirt_buf) - new_iat_off

    # Reserve contiguous INT (OriginalFirstThunk) block
    int_offs_by_dll: Dict[str, int] = {}
    for dl in sorted_dlls:
        int_offs_by_dll[dl] = len(devirt_buf)
        devirt_buf.extend(b"\x00" * ((len(dll_apis[dl]) + 1) * 8))

    # Emit DLL ASCII names + IMAGE_IMPORT_BY_NAME entries, then populate INT/IAT/Descriptors
    iat_slots: Dict[str, int] = {}
    for d_idx, dl in enumerate(sorted_dlls):
        name_off = len(devirt_buf)
        name_rva = devirt_rva + name_off
        devirt_buf.extend(dll_canon[dl].encode("ascii", errors="ignore") + b"\x00")
        if len(devirt_buf) & 1:
            devirt_buf.append(0)

        iat_base_off = iat_offs_by_dll[dl]
        int_base_off = int_offs_by_dll[dl]
        for a_idx, api_nm in enumerate(dll_apis[dl]):
            if api_nm.startswith("ord_") and api_nm[4:].isdigit():
                thunk_val = 0x8000000000000000 | int(api_nm[4:])
            else:
                if len(devirt_buf) & 1:
                    devirt_buf.append(0)
                ibn_rva = devirt_rva + len(devirt_buf)
                devirt_buf.extend(b"\x00\x00" + api_nm.encode("ascii", errors="ignore") + b"\x00")
                thunk_val = ibn_rva
            slot_off = iat_base_off + a_idx * 8
            struct.pack_into("<Q", devirt_buf, slot_off, thunk_val)
            struct.pack_into("<Q", devirt_buf, int_base_off + a_idx * 8, thunk_val)
            slot_va = ib + devirt_rva + slot_off
            iat_slots[f"{dll_canon[dl]}!{api_nm}"] = slot_va
            iat_slots[f"{dl}!{api_nm}"] = slot_va
            iat_slots.setdefault(api_nm, slot_va)

        desc_pos = imp_dir_off + (len(orig_descs) + d_idx) * 20
        struct.pack_into(
            "<IIIII",
            devirt_buf,
            desc_pos,
            devirt_rva + int_base_off,  # OriginalFirstThunk
            0,                          # TimeDateStamp
            0,                          # ForwarderChain
            name_rva,                   # Name
            devirt_rva + iat_base_off,  # FirstThunk
        )

    return imp_dir_rva, imp_dir_size, new_iat_rva, new_iat_size, iat_slots, len(sorted_dlls)


_SUB_VA_RE = re.compile(r"^sub_([0-9a-fA-F]+)$")


def materialize_unpacked_pe_bytes(
    orig_pe_path_or_bytes: Any,
    unpacked_image: CodeImage,
    set_oep: bool = True,
    disable_aslr: bool = True,
) -> bytes:
    """
    Convert an in-memory unpacked `CodeImage` (e.g. from `CodeImage.from_pe_after_ep`)
    into a valid on-disk PE32+ using 1:1 virtual-to-raw section layout
    (`PointerToRawData = VirtualAddress`, `SizeOfRawData = aligned VirtualSize`).
    """
    orig_raw = (
        bytes(orig_pe_path_or_bytes)
        if isinstance(orig_pe_path_or_bytes, (bytes, bytearray))
        else open(orig_pe_path_or_bytes, "rb").read()
    )
    pe = pefile.PE(data=orig_raw, fast_load=True)
    if pe.OPTIONAL_HEADER.Magic != 0x20B:
        raise ValueError("materialize_unpacked_pe_bytes supports x86-64 PE32+ images")

    ib = pe.OPTIONAL_HEADER.ImageBase
    mem_blob = None
    for seg_va, seg_b in unpacked_image.segments:
        if seg_va == ib:
            mem_blob = seg_b
            break
    if mem_blob is None:
        raise ValueError(f"No segment at ImageBase 0x{ib:x} found in unpacked_image")

    sec_align = max(pe.OPTIONAL_HEADER.SectionAlignment, 0x1000)
    # Use 1:1 VA == RawOffset layout (FileAlignment = 0x200 or 0x1000)
    total_sz = _align_up(len(mem_blob), sec_align)
    out = bytearray(total_sz)
    out[: len(mem_blob)] = mem_blob

    # Preserve original DOS+NT headers if runtime modified/wiped them, then update fields cleanly
    hdr_sz = min(pe.OPTIONAL_HEADER.SizeOfHeaders, len(orig_raw), len(out))
    out[:hdr_sz] = orig_raw[:hdr_sz]

    e_lfanew = struct.unpack_from("<I", out, 0x3C)[0]
    file_hdr_off = e_lfanew + 4
    opt_hdr_off = file_hdr_off + 20
    num_sec = struct.unpack_from("<H", out, file_hdr_off + 2)[0]
    opt_sz = struct.unpack_from("<H", out, file_hdr_off + 16)[0]
    sec_tbl_off = opt_hdr_off + opt_sz

    # Rewrite each section header to 1:1 Raw == Virtual mapping so all unpacked pages are on disk!
    max_end = 0
    for i in range(num_sec):
        sh_off = sec_tbl_off + i * 40
        vsize, rva, rsize, _rptr = struct.unpack_from("<IIII", out, sh_off + 8)
        eff_sz = _align_up(max(vsize, rsize, 0x1000), sec_align)
        if rva + eff_sz > len(out):
            eff_sz = max(len(out) - rva, 0)
        struct.pack_into("<II", out, sh_off + 8, eff_sz, rva)
        struct.pack_into("<II", out, sh_off + 16, eff_sz, rva)
        max_end = max(max_end, rva + eff_sz)

    # Update OptionalHeader: SizeOfImage, CheckSum=0, optional OEP & DllCharacteristics
    struct.pack_into("<I", out, opt_hdr_off + 56, _align_up(max_end, sec_align))  # SizeOfImage
    struct.pack_into("<I", out, opt_hdr_off + 64, 0)  # CheckSum
    if set_oep and unpacked_image.oep_va:
        oep_rva = unpacked_image.oep_va - ib
        if 0 < oep_rva < max_end:
            struct.pack_into("<I", out, opt_hdr_off + 16, oep_rva)  # AddressOfEntryPoint
    if disable_aslr:
        dll_ch = struct.unpack_from("<H", out, opt_hdr_off + 70)[0]
        struct.pack_into("<H", out, opt_hdr_off + 70, dll_ch & ~0x0040)

    res = bytes(out[:max_end])
    # Sanity validate with pefile
    pefile.PE(data=res, fast_load=True)
    return res


def _rva_to_file_off(pe: pefile.PE, rva: int) -> Optional[int]:
    for s in pe.sections:
        lo = s.VirtualAddress
        hi = lo + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if lo <= rva < hi:
            delta = rva - lo
            if delta < s.SizeOfRawData:
                return s.PointerToRawData + delta
            return None
    return None


def _relocate_coff_obj_into_buffer(
    obj_bytes: bytes,
    func_name: str,
    devirt_va_base: int,
    buf: bytearray,
    image_base: int,
    callee_vas: Dict[str, int],
    iat_by_name: Dict[str, int],
    sys_exports_by_name: Dict[str, int],
    trampoline_cache: Dict[Tuple[str, int], int],
    sys_export_vas_by_name: Optional[Dict[str, Set[int]]] = None,
) -> Tuple[int, int, int]:
    """
    Append one AMD64 COFF `.obj` (code + const data + any needed IAT/far trampolines)
    into `buf` (mapped at `devirt_va_base`), apply all AMD64 COFF relocations, and
    return `(entry_va, code_bytes_len, relocs_applied)`.
    """
    raw = obj_bytes
    machine, num_sec, _, sym_off, num_syms, opt_sz, _ = struct.unpack_from("<HHIIIHH", raw, 0)
    if machine != 0x8664:
        raise ValueError(f"Expected AMD64 COFF .obj (0x8664), got 0x{machine:x}")

    sec_table_off = 20 + opt_sz
    sec_entries: List[Dict[str, Any]] = []
    for i in range(num_sec):
        off = sec_table_off + i * 40
        name = raw[off : off + 8].rstrip(b"\x00").decode(errors="ignore")
        vsize, _, raw_sz, raw_ptr, rel_ptr, _, num_rel, _, chars = struct.unpack_from("<IIIIIIHHI", raw, off + 8)
        # Skip non-allocated metadata sections like `.drectve`, `.llvm_addrsig`, `.pdata`, `.xdata`
        if name.startswith((".drectve", ".llvm", ".debug", ".comment")):
            sec_entries.append({"index": i + 1, "name": name, "skip": True, "buf_off": 0, "va": 0, "size": 0, "rel_ptr": 0, "num_rel": 0})
            continue
        sec_sz = max(vsize, raw_sz)
        if sec_sz == 0:
            sec_entries.append({"index": i + 1, "name": name, "skip": True, "buf_off": 0, "va": 0, "size": 0, "rel_ptr": 0, "num_rel": 0})
            continue
        # 16-byte align each emitted section inside `.devirt`
        pad = _align_up(len(buf), 16) - len(buf)
        if pad:
            buf.extend(b"\xcc" * pad if (chars & 0x20000000) else b"\x00" * pad)
        buf_off = len(buf)
        sec_va = devirt_va_base + buf_off
        sec_data = bytearray(sec_sz)
        if raw_ptr and raw_sz:
            sec_data[:raw_sz] = raw[raw_ptr : raw_ptr + raw_sz]
        buf.extend(sec_data)
        sec_entries.append({
            "index": i + 1,
            "name": name,
            "skip": False,
            "buf_off": buf_off,
            "va": sec_va,
            "size": sec_sz,
            "rel_ptr": rel_ptr,
            "num_rel": num_rel,
            "exec": bool(chars & 0x20000000),
        })

    # Parse COFF symbol table + string table
    str_table_off = sym_off + num_syms * 18
    symbols: Dict[int, Tuple[str, int, int]] = {}
    idx = 0
    while idx < num_syms:
        soff = sym_off + idx * 18
        sname_raw = raw[soff : soff + 8]
        val, sec_num, _, _, aux = struct.unpack_from("<IhHBB", raw, soff + 8)
        zero, str_off = struct.unpack_from("<II", sname_raw, 0)
        if zero == 0:
            end = raw.find(b"\x00", str_table_off + str_off)
            sname = raw[str_table_off + str_off : end].decode(errors="ignore")
        else:
            sname = sname_raw.rstrip(b"\x00").decode(errors="ignore")
        symbols[idx] = (sname, sec_num, val)
        idx += 1 + aux

    # Locate function entry VA inside `.devirt`
    entry_va: Optional[int] = None
    code_size = 0
    for _si, (sname, sec_num, val) in symbols.items():
        if sname == func_name and 1 <= sec_num <= len(sec_entries):
            se = sec_entries[sec_num - 1]
            if not se["skip"]:
                entry_va = se["va"] + val
                code_size = se["size"]
                break
    if entry_va is None:
        # Fallback to first executable section
        for se in sec_entries:
            if not se["skip"] and se["exec"]:
                entry_va = se["va"]
                code_size = se["size"]
                break
    if entry_va is None:
        raise RuntimeError(f"Function symbol {func_name!r} not found in COFF .obj")

    def _emit_iat_thunk(iat_slot_va: int) -> int:
        key = ("iat", iat_slot_va)
        if key in trampoline_cache:
            return trampoline_cache[key]
        pad = _align_up(len(buf), 8) - len(buf)
        if pad:
            buf.extend(b"\xcc" * pad)
        thunk_va = devirt_va_base + len(buf)
        disp = iat_slot_va - (thunk_va + 6)
        if -0x80000000 <= disp <= 0x7FFFFFFF:
            # Standard x64 IAT thunk: `jmp qword ptr [rip + disp32]`
            buf.extend(b"\xFF\x25" + struct.pack("<i", disp))
        else:
            # Far indirect load: `mov rax, iat_slot_va; jmp qword ptr [rax]`
            buf.extend(b"\x48\xB8" + struct.pack("<Q", iat_slot_va) + b"\xFF\x20")
        trampoline_cache[key] = thunk_va
        return thunk_va

    def _emit_far_trampoline(target_va: int) -> int:
        key = ("far", target_va)
        if key in trampoline_cache:
            return trampoline_cache[key]
        pad = _align_up(len(buf), 8) - len(buf)
        if pad:
            buf.extend(b"\xcc" * pad)
        tramp_va = devirt_va_base + len(buf)
        # 14-byte x64 absolute indirect jump: `jmp qword ptr [rip + 0]; dq target_va`
        buf.extend(b"\xFF\x25\x00\x00\x00\x00" + struct.pack("<Q", target_va))
        trampoline_cache[key] = tramp_va
        return tramp_va

    def _emit_builtin_crt_stub(kind: str) -> int:
        key = ("crt", hash(kind))
        if key in trampoline_cache:
            return trampoline_cache[key]
        pad = _align_up(len(buf), 8) - len(buf)
        if pad:
            buf.extend(b"\xcc" * pad)
        stub_va = devirt_va_base + len(buf)
        if kind == "chkstk":
            buf.extend(b"\xC3")
        elif kind == "memset":
            # Win64 fast qword-strided memset(rcx=dst, edx=val, r8=n) -> rax=dst (preserves rdi, DF=0!)
            #   57                               push rdi
            #   FC                               cld
            #   48 89 CF                         mov rdi, rcx
            #   0F B6 C2                         movzx eax, dl
            #   49 B9 01 01 01 01 01 01 01 01    movabs r9, 0x0101010101010101
            #   49 0F AF C1                      imul rax, r9
            #   48 89 CA                         mov rdx, rcx
            #   4C 89 C1                         mov rcx, r8
            #   48 C1 E9 03                      shr rcx, 3
            #   F3 48 AB                         rep stosq
            #   4C 89 C1                         mov rcx, r8
            #   83 E1 07                         and ecx, 7
            #   F3 AA                            rep stosb
            #   48 89 D0                         mov rax, rdx
            #   5F                               pop rdi
            #   C3                               ret
            buf.extend(
                b"\x57\xFC\x48\x89\xCF\x0F\xB6\xC2"
                b"\x49\xB9\x01\x01\x01\x01\x01\x01\x01\x01"
                b"\x49\x0F\xAF\xC1\x48\x89\xCA\x4C\x89\xC1"
                b"\x48\xC1\xE9\x03\xF3\x48\xAB\x4C\x89\xC1"
                b"\x83\xE1\x07\xF3\xAA\x48\x89\xD0\x5F\xC3"
            )
        elif kind == "memcpy":
            # Win64 memcpy(rcx=dst, rdx=src, r8=n) -> rax=dst (preserves rdi, rsi!)
            #   57 56          push rdi; push rsi
            #   48 89 CF       mov rdi, rcx
            #   48 89 D6       mov rsi, rdx
            #   48 89 C8       mov rax, rcx
            #   4C 89 C1       mov rcx, r8
            #   F3 A4          rep movsb
            #   5E 5F          pop rsi; pop rdi
            #   C3             ret
            buf.extend(b"\x57\x56\x48\x89\xCF\x48\x89\xD6\x48\x89\xC8\x4C\x89\xC1\xF3\xA4\x5E\x5F\xC3")
        elif kind == "memmove":
            # Win64 overlap-safe memmove(rcx=dst, rdx=src, r8=n) -> rax=dst (preserves rdi, rsi, DF=0!)
            #   0: 57 56                   push rdi; push rsi
            #   2: 48 89 C8                mov rax, rcx
            #   5: 4D 85 C0                test r8, r8
            #   8: 74 21                   jz done (+0x21 -> 43)
            #  10: 48 89 CF                mov rdi, rcx
            #  13: 48 89 D6                mov rsi, rdx
            #  16: 4C 89 C1                mov rcx, r8
            #  19: 48 39 F7                cmp rdi, rsi
            #  22: 76 10                   jbe forward (+0x10 -> 40)
            #  24: 48 8D 7C 0F FF          lea rdi, [rdi + rcx - 1]
            #  29: 48 8D 74 0E FF          lea rsi, [rsi + rcx - 1]
            #  34: FD                      std
            #  35: F3 A4                   rep movsb
            #  37: FC                      cld
            #  38: EB 03                   jmp done (+0x03 -> 43)
            #  40: FC F3 A4                cld; rep movsb
            #  43: 5E 5F C3                pop rsi; pop rdi; ret
            buf.extend(
                b"\x57\x56\x48\x89\xC8\x4D\x85\xC0\x74\x21"
                b"\x48\x89\xCF\x48\x89\xD6\x4C\x89\xC1\x48\x39\xF7\x76\x10"
                b"\x48\x8D\x7C\x0F\xFF\x48\x8D\x74\x0E\xFF\xFD\xF3\xA4\xFC\xEB\x03"
                b"\xFC\xF3\xA4\x5E\x5F\xC3"
            )
        trampoline_cache[key] = stub_va
        return stub_va

    def _resolve_target(sym_idx: int, site_va: int, is_rel32: bool) -> int:
        sname, sec_num, val = symbols[sym_idx]
        if 1 <= sec_num <= len(sec_entries):
            se = sec_entries[sec_num - 1]
            if not se["skip"]:
                return se["va"] + val

        if sname in ("__chkstk", "_chkstk"):
            return _emit_builtin_crt_stub("chkstk")
        if sname in ("memset", "_memset") and sname not in callee_vas:
            return _emit_builtin_crt_stub("memset")
        if sname in ("memcpy", "_memcpy") and sname not in callee_vas:
            return _emit_builtin_crt_stub("memcpy")
        if sname in ("memmove", "_memmove") and sname not in callee_vas:
            return _emit_builtin_crt_stub("memmove")

        # External symbol resolution:
        #   1. Prefer real PE IAT slot when symbol is a Win32 API (even if `callee_vas`
        #      also holds its emulator export VA!) so IDA/Hex-Rays sees standard `FF 25` IAT thunks!
        #   2. Explicit `callee_vas` (e.g. direct VA of `.text` helpers)
        #   3. `sub_<hex>` auto-parse
        #   4. Resolved system export VA in `sys_exports_by_name` -> far trampoline if > +/-2GB
        direct_va: Optional[int] = None
        is_sys_export_alias = (
            sname not in callee_vas
            or callee_vas[sname] == sys_exports_by_name.get(sname)
            or (
                sys_export_vas_by_name is not None
                and callee_vas[sname] in sys_export_vas_by_name.get(sname, ())
            )
        )
        if sname in iat_by_name and is_sys_export_alias:
            return _emit_iat_thunk(iat_by_name[sname])
        if sname in callee_vas:
            direct_va = callee_vas[sname]
        else:
            m_sub = _SUB_VA_RE.match(sname)
            if m_sub:
                direct_va = int(m_sub.group(1), 16)
            elif sname in iat_by_name:
                return _emit_iat_thunk(iat_by_name[sname])
            elif sname in sys_exports_by_name:
                direct_va = sys_exports_by_name[sname]

        if direct_va is None:
            raise RuntimeError(
                f"Unresolved external symbol {sname!r} in COFF .obj for {func_name!r}; "
                f"pass its VA in `callee_vas` or ensure it is in `iat_stubs`/`sys_exports`."
            )

        if is_rel32:
            disp = direct_va - (site_va + 4)
            if not (-0x80000000 <= disp <= 0x7FFFFFFF):
                return _emit_far_trampoline(direct_va)
        return direct_va

    relocs_applied = 0
    for se in sec_entries:
        if se["skip"] or se["num_rel"] == 0:
            continue
        for r in range(se["num_rel"]):
            roff = se["rel_ptr"] + r * 10
            r_va, r_sym, r_type = struct.unpack_from("<IIH", raw, roff)
            buf_pos = se["buf_off"] + r_va
            site_va = se["va"] + r_va
            if r_type == 1:  # IMAGE_REL_AMD64_ADDR64
                target = _resolve_target(r_sym, site_va, is_rel32=False)
                addend = struct.unpack_from("<Q", buf, buf_pos)[0]
                struct.pack_into("<Q", buf, buf_pos, (target + addend) & 0xFFFFFFFFFFFFFFFF)
                relocs_applied += 1
            elif r_type == 3:  # IMAGE_REL_AMD64_ADDR32NB (RVA)
                target = _resolve_target(r_sym, site_va, is_rel32=False)
                addend = struct.unpack_from("<i", buf, buf_pos)[0]
                struct.pack_into("<I", buf, buf_pos, (target + addend - image_base) & 0xFFFFFFFF)
                relocs_applied += 1
            elif 4 <= r_type <= 9:  # IMAGE_REL_AMD64_REL32 .. REL32_5
                extra = r_type - 4
                target = _resolve_target(r_sym, site_va, is_rel32=True)
                addend = struct.unpack_from("<i", buf, buf_pos)[0]
                disp = target + addend - (site_va + 4 + extra)
                if not (-0x80000000 <= disp <= 0x7FFFFFFF):
                    # Emit trampoline when addend pushed it out of range
                    tramp = _emit_far_trampoline((target + addend) & 0xFFFFFFFFFFFFFFFF)
                    disp = tramp - (site_va + 4 + extra)
                struct.pack_into("<i", buf, buf_pos, disp)
                relocs_applied += 1
            else:
                raise RuntimeError(f"Unsupported AMD64 COFF relocation type {r_type} in {func_name!r}")

    return entry_va, code_size, relocs_applied


def patch_pe_with_devirt_section(
    pe_bytes_or_path: Any,
    specs: Sequence[DevirtPatchSpec],
    iat_stubs: Optional[Dict[int, str]] = None,
    sys_exports: Optional[Dict[int, str]] = None,
    section_name: str = ".devirt",
    require_verified: bool = True,
    allow_uncovered_bails: bool = False,
    allow_partial_guards: bool = False,
    vmp_import_sites: Optional[Sequence[VMPImportSite]] = None,
    rebuild_import_table: bool = False,
) -> PEPatchReport:
    """
    Append a new executable `.devirt` section containing:
      - (Optional) A complete rebuilt PE32+ Import Directory + real IAT covering
        all original imports + all resolved `.text` VMP import callsites + all
        Win32 APIs called by `.devirt` functions;
      - Selectively verified devirtualized AMD64 COFF functions relocated cleanly
        into `.devirt` (calling Win32 APIs through standard 6-byte `FF 25` IAT thunks);
    and patch each original function entry in `.text` (`E9 rel32`) plus each
    verified `.text` VMP import callsite (`FF 15`/`FF 25 [rip + __imp_API]`).
    """
    pe_raw = (
        bytes(pe_bytes_or_path)
        if isinstance(pe_bytes_or_path, (bytes, bytearray))
        else open(pe_bytes_or_path, "rb").read()
    )
    pe = pefile.PE(data=pe_raw, fast_load=False)
    if pe.OPTIONAL_HEADER.Magic != 0x20B:
        raise ValueError("patch_pe_with_devirt_section supports x86-64 PE32+ binaries")

    ib = pe.OPTIONAL_HEADER.ImageBase
    sec_align = max(pe.OPTIONAL_HEADER.SectionAlignment, 0x1000)
    file_align = max(pe.OPTIONAL_HEADER.FileAlignment, 0x200)

    # Build lookup tables for existing IAT slots and resolved system exports
    iat_by_name: Dict[str, int] = {}
    if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll = entry.dll.decode(errors="ignore")
            for imp in entry.imports:
                nm = imp.name.decode(errors="ignore") if imp.name else f"ord_{imp.ordinal}"
                iat_by_name.setdefault(nm, imp.address)
                iat_by_name.setdefault(f"{dll}!{nm}", imp.address)
    for va, full in (iat_stubs or {}).items():
        short = full.split("!")[-1]
        iat_by_name.setdefault(short, va)
        iat_by_name.setdefault(full, va)

    sys_exports_by_name: Dict[str, int] = {}
    sys_export_vas_by_name: Dict[str, Set[int]] = defaultdict(set)
    sys_full_by_va: Dict[int, str] = {}
    for va, full in (sys_exports or {}).items():
        short = full.split("!")[-1]
        sys_exports_by_name.setdefault(short, va)
        sys_exports_by_name.setdefault(full, va)
        sys_export_vas_by_name[short].add(va)
        sys_export_vas_by_name[full].add(va)
        sys_full_by_va[va] = full

    # Avoid duplicate section names if the input PE already has a `.devirt` section
    # (for example, an unpacked binary that named its rebuilt IAT section `.devirt`
    # or a binary undergoing a second selective devirtualization pass).
    existing_sec_names = {
        s.Name.rstrip(b"\x00").decode(errors="ignore") for s in pe.sections
    }
    eff_section_name = section_name
    if eff_section_name in existing_sec_names:
        base_nm = eff_section_name[:7]
        for idx in range(2, 100):
            cand_nm = f"{base_nm[: 8 - len(str(idx))]}{idx}"
            if cand_nm not in existing_sec_names:
                eff_section_name = cand_nm
                break

    # Compute placement RVA & raw offset for the new `.devirt` section
    last_sec = pe.sections[-1]
    devirt_rva = _align_up(
        last_sec.VirtualAddress + max(last_sec.Misc_VirtualSize, last_sec.SizeOfRawData, 1),
        sec_align,
    )
    devirt_va = ib + devirt_rva
    devirt_raw_ptr = _align_up(len(pe_raw), file_align)

    # Verify section-header table has 40 bytes of slack before the first section's raw data
    e_lfanew = struct.unpack_from("<I", pe_raw, 0x3C)[0]
    file_hdr_off = e_lfanew + 4
    opt_hdr_off = file_hdr_off + 20
    num_sec = struct.unpack_from("<H", pe_raw, file_hdr_off + 2)[0]
    opt_sz = struct.unpack_from("<H", pe_raw, file_hdr_off + 16)[0]
    new_sh_off = opt_hdr_off + opt_sz + num_sec * 40
    min_raw_ptr = min((s.PointerToRawData for s in pe.sections if s.PointerToRawData > 0), default=len(pe_raw))
    if new_sh_off + 40 > min_raw_ptr:
        raise RuntimeError(
            f"Not enough PE header slack to append {section_name!r} header "
            f"(need 0x{new_sh_off + 40:x}, first section at 0x{min_raw_ptr:x})"
        )

    devirt_buf = bytearray()
    rebuilt_iat_slots: Dict[str, int] = {}
    imp_dir_rva = 0
    imp_dir_size = 0
    new_iat_rva = 0
    new_iat_size = 0
    rebuilt_dll_count = 0
    imp_sites_list = list(vmp_import_sites or ())
    do_rebuild_iat = bool(rebuild_import_table or imp_sites_list)

    if do_rebuild_iat:
        # Gather every Win32 `DLL!API` needed by `.text` VMP import callsites AND `.devirt` COFF specs
        needed_imports: List[Tuple[str, str]] = []
        for s in imp_sites_list:
            needed_imports.append((s.dll_name, s.api_name))
        for sp in specs:
            if require_verified and not sp.verified:
                continue
            if not allow_uncovered_bails and sp.uncovered_bails > 0:
                continue
            if not allow_partial_guards and sp.partial_guards > 0:
                continue
            for sym_nm, cva in sp.callee_vas.items():
                full = sys_full_by_va.get(cva)
                if full and "!" in full:
                    d_nm, a_nm = full.split("!", 1)
                    needed_imports.append((d_nm, a_nm))
                elif "!" in sym_nm:
                    d_nm, a_nm = sym_nm.split("!", 1)
                    needed_imports.append((d_nm, a_nm))
        if needed_imports:
            imp_dir_rva, imp_dir_size, new_iat_rva, new_iat_size, rebuilt_iat_slots, rebuilt_dll_count = (
                _build_rebuilt_import_table(pe, pe_raw, devirt_rva, devirt_buf, needed_imports)
            )
            # Promote rebuilt real PE IAT slots to highest priority for `.devirt` COFF relocation!
            for k, slot_va in rebuilt_iat_slots.items():
                iat_by_name[k] = slot_va

    trampoline_cache: Dict[Tuple[str, int], int] = {}
    patched_funcs: List[PatchedFuncInfo] = []
    skipped_funcs: List[Tuple[int, str, str]] = []
    entry_patches: List[Tuple[int, int, str]] = []  # (orig_va, devirt_entry_va, func_name)

    for sp in specs:
        if require_verified and not sp.verified:
            skipped_funcs.append((sp.orig_va, sp.func_name, "not_verified"))
            continue
        if not allow_uncovered_bails and sp.uncovered_bails > 0:
            skipped_funcs.append((sp.orig_va, sp.func_name, f"uncovered_bails={sp.uncovered_bails}"))
            continue
        if not allow_partial_guards and sp.partial_guards > 0:
            skipped_funcs.append((sp.orig_va, sp.func_name, f"partial_guards={sp.partial_guards}"))
            continue
        if _rva_to_file_off(pe, sp.orig_va - ib) is None:
            skipped_funcs.append((sp.orig_va, sp.func_name, "orig_va_not_in_pe_file"))
            continue

        snap_len = len(devirt_buf)
        try:
            entry_va, code_sz, n_rel = _relocate_coff_obj_into_buffer(
                sp.obj_bytes,
                sp.func_name,
                devirt_va,
                devirt_buf,
                ib,
                sp.callee_vas,
                iat_by_name,
                sys_exports_by_name,
                trampoline_cache,
                sys_export_vas_by_name=sys_export_vas_by_name,
            )
        except Exception as exc:
            del devirt_buf[snap_len:]
            skipped_funcs.append((sp.orig_va, sp.func_name, f"reloc_error: {exc}"))
            continue

        patched_funcs.append(
            PatchedFuncInfo(
                orig_va=sp.orig_va,
                devirt_va=entry_va,
                code_size=code_sz,
                func_name=sp.func_name,
                relocs_applied=n_rel,
                partial_guards=sp.partial_guards,
            )
        )
        entry_patches.append((sp.orig_va, entry_va, sp.func_name))

    if not patched_funcs and not imp_sites_list:
        return PEPatchReport(
            output_pe_bytes=pe_raw,
            devirt_section_va=devirt_va,
            devirt_section_size=0,
            patched_funcs=[],
            skipped_funcs=skipped_funcs,
        )

    devirt_vsize = max(len(devirt_buf), 1)
    devirt_rsize = _align_up(devirt_vsize, file_align)
    devirt_padded = bytes(devirt_buf) + b"\x00" * (devirt_rsize - len(devirt_buf))

    out = bytearray(devirt_raw_ptr)
    out[: len(pe_raw)] = pe_raw
    out.extend(devirt_padded)

    # 1. Write new section header (40 bytes)
    sec_name_b = eff_section_name.encode("ascii", errors="ignore")[:8].ljust(8, b"\x00")
    # RWX when holding live IAT slots (`0xE0000060`), RX otherwise (`0x60000020`)
    sec_chars = 0xE0000060 if imp_dir_rva else 0x60000020
    struct.pack_into(
        "<8sIIIIIIHHI",
        out,
        new_sh_off,
        sec_name_b,
        devirt_vsize,
        devirt_rva,
        devirt_rsize,
        devirt_raw_ptr,
        0,
        0,
        0,
        0,
        sec_chars,
    )

    # 2. Update NumberOfSections, SizeOfImage, CheckSum=0, and DataDirectory[IMPORT] if rebuilt
    new_size_of_image = _align_up(devirt_rva + devirt_vsize, sec_align)
    struct.pack_into("<H", out, file_hdr_off + 2, num_sec + 1)
    struct.pack_into("<I", out, opt_hdr_off + 56, new_size_of_image)
    struct.pack_into("<I", out, opt_hdr_off + 64, 0)
    if imp_dir_rva:
        # PE32+ OptionalHeader: DataDirectory[0] starts at +112, Import Directory [1] at +120,
        # IAT Directory [12] at +112 + 12*8 = +208.
        struct.pack_into("<II", out, opt_hdr_off + 120, imp_dir_rva, imp_dir_size)
        if new_iat_rva and new_iat_size:
            struct.pack_into("<II", out, opt_hdr_off + 208, new_iat_rva, new_iat_size)

    # 3. Patch original function entries to jump directly into `.devirt`!
    patched_entry_spans: List[Tuple[int, int]] = []
    for orig_va, target_va, _nm in entry_patches:
        foff = _rva_to_file_off(pe, orig_va - ib)
        if foff is None:
            raise RuntimeError(f"Failed to map orig_va 0x{orig_va:x} to PE file offset")
        disp = target_va - (orig_va + 5)
        if -0x80000000 <= disp <= 0x7FFFFFFF:
            patch_b = b"\xE9" + struct.pack("<i", disp)
        else:
            patch_b = b"\xFF\x25\x00\x00\x00\x00" + struct.pack("<Q", target_va)
        out[foff : foff + len(patch_b)] = patch_b
        patched_entry_spans.append((orig_va, orig_va + len(patch_b)))

    # 4. Patch all verified `.text` VMP import callsites -> real `FF 15` / `FF 25 [rip + __imp_API]`!
    patched_imp_sites: List[VMPImportSite] = []
    for s in imp_sites_list:
        p_end = s.patch_va + s.patch_len
        if any(not (p_end <= elo or s.patch_va >= ehi) for elo, ehi in patched_entry_spans):
            continue
        slot_va = rebuilt_iat_slots.get(f"{s.dll_name.lower()}!{s.api_name}") or rebuilt_iat_slots.get(s.api_name)
        if slot_va is None:
            continue
        foff = _rva_to_file_off(pe, s.patch_va - ib)
        if foff is None:
            continue
        if s.patch_len == 7:
            if s.is_tail_jmp:
                disp = slot_va - (s.patch_va + 6)
                if not (-0x80000000 <= disp <= 0x7FFFFFFF):
                    continue
                out[foff : foff + 7] = b"\xFF\x25" + struct.pack("<i", disp) + b"\x90"
            else:
                # Leading NOP puts `FF 15 disp32` at [patch_va+1 .. patch_va+7] so return
                # address pushed by CALL matches exact original `patch_va + 7`!
                disp = slot_va - (s.patch_va + 7)
                if not (-0x80000000 <= disp <= 0x7FFFFFFF):
                    continue
                out[foff : foff + 7] = b"\x90\xFF\x15" + struct.pack("<i", disp)
        else:
            disp = slot_va - (s.patch_va + 6)
            if not (-0x80000000 <= disp <= 0x7FFFFFFF):
                continue
            opcode = b"\xFF\x25" if s.is_tail_jmp else b"\xFF\x15"
            out[foff : foff + 6] = opcode + struct.pack("<i", disp)
        patched_imp_sites.append(s)

    final_bytes = bytes(out)
    # Validate structural PE integrity (including full Import Directory parse when rebuilt!)
    pe_chk = pefile.PE(data=final_bytes, fast_load=(not bool(imp_dir_rva)))
    try:
        if pe_chk.FILE_HEADER.NumberOfSections != num_sec + 1:
            raise RuntimeError(
                f"Expected {num_sec + 1} PE sections after appending .devirt, got {pe_chk.FILE_HEADER.NumberOfSections}"
            )
    finally:
        pe_chk.close()

    # Deduplicate canonical `dll!api` slots for reporting (`dll` lowercased, `api` original case)
    clean_iat_report: Dict[str, int] = {}
    for k, v in rebuilt_iat_slots.items():
        if "!" in k:
            dll_part, api_part = k.split("!", 1)
            if dll_part == dll_part.lower():
                clean_iat_report[f"{dll_part}!{api_part}"] = v
    return PEPatchReport(
        output_pe_bytes=final_bytes,
        devirt_section_va=devirt_va,
        devirt_section_size=devirt_vsize,
        patched_funcs=patched_funcs,
        skipped_funcs=skipped_funcs,
        patched_import_sites=patched_imp_sites,
        rebuilt_iat_slots=clean_iat_report,
        rebuilt_dll_count=rebuilt_dll_count,
        import_dir_rva=imp_dir_rva,
        devirt_section_name=eff_section_name,
    )
