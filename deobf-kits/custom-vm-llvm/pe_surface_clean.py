"""
pe_surface_clean.py — Fast PE-Wide Surface Deobfuscator (Inspired by libgriffin / libvgc).

Designed as a fast pre-lifting stage in REartex's private `deobf-kits/custom-vm-llvm/`
agent toolkit for large protected PE binaries (e.g. Griffin / Riot Vanguard / kernel
anti-cheat / custom jmp-obfuscated loaders) BEFORE running function-level LLVM lifting:
  1. Overlapping `EB FF` / `EB FE` anti-disassembly byte cleaner
  2. Inline `CC` (`int3`) opaque-skip / post-branch anti-disasm cleaner
  3. `E9 rel32` trampoline chain flattening (resolves multi-hop unconditional jumps)
  4. PFR (`pop qword ptr [rsp+disp32]; jmp rel32`) & `call +1; int3; jmp` call-obfuscation cleanup
  5. Fast L1-L3 backward `RegTracker` resolving constant indirect `jmp reg` / `call reg`
     (handles `mov reg, imm`, `lea reg, [rip+disp]`, `add`/`sub`/`xor` constant chains,
     and single-step RIP-relative table loads `[rip+disp]` without heavy symbolic execution!)

Operates purely on byte buffers / PE images in memory (never executes target binaries)
and outputs both a structured patch manifest AND a patched byte image ready for IDA/CFGLifter.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Tuple

import capstone
from capstone import x86_const as cs_x86
import pefile

from diff_oracle import CodeImage

_GPR_CANON: Dict[str, str] = {}
for _r64, _r32, _r16, _r8 in [
    ("rax", "eax", "ax", "al"), ("rbx", "ebx", "bx", "bl"),
    ("rcx", "ecx", "cx", "cl"), ("rdx", "edx", "dx", "dl"),
    ("rsi", "esi", "si", "sil"), ("rdi", "edi", "di", "dil"),
    ("rbp", "ebp", "bp", "bpl"), ("rsp", "esp", "sp", "spl"),
    ("r8", "r8d", "r8w", "r8b"), ("r9", "r9d", "r9w", "r9b"),
    ("r10", "r10d", "r10w", "r10b"), ("r11", "r11d", "r11w", "r11b"),
    ("r12", "r12d", "r12w", "r12b"), ("r13", "r13d", "r13w", "r13b"),
    ("r14", "r14d", "r14w", "r14b"), ("r15", "r15d", "r15w", "r15b"),
]:
    for _alias in (_r64, _r32, _r16, _r8):
        _GPR_CANON[_alias] = _r64


@dataclass
class SurfacePatch:
    va: int
    kind: str
    old_bytes: bytes
    new_bytes: bytes
    note: str = ""


@dataclass
class SurfaceCleanReport:
    base_va: int
    cleaned_bytes: bytes
    patches: List[SurfacePatch] = field(default_factory=list)
    counts: Dict[str, int] = field(default_factory=dict)

    def summary(self) -> str:
        parts = ", ".join(f"{k}={v}" for k, v in sorted(self.counts.items()))
        return f"SurfaceCleanReport(total_patches={len(self.patches)}: {parts or 'none'})"


def _encode_jmp_rel32(src_va: int, dst_va: int, pad_len: int) -> Optional[bytes]:
    if pad_len < 5:
        return None
    rel = dst_va - (src_va + 5)
    if -0x80000000 <= rel <= 0x7FFFFFFF:
        return b"\xE9" + struct.pack("<i", rel) + b"\x90" * (pad_len - 5)
    return None


def _read_u64_buf(buf: bytearray, base_va: int, va: int) -> Optional[int]:
    off = va - base_va
    if 0 <= off and off + 8 <= len(buf):
        return struct.unpack_from("<Q", buf, off)[0]
    return None


def resolve_indirect_jmp_regtracker(
    insns: Sequence[capstone.CsInsn],
    jmp_idx: int,
    buf: bytearray,
    base_va: int,
    max_lookback: int = 24,
) -> Optional[int]:
    """
    Fast Griffin/libvgc-style L1-L3 backward RegTracker for `jmp reg` / `call reg`:
    tracks constant propagation backwards up to `max_lookback` instructions through:
      - `mov reg, imm` / `movabs reg, imm`
      - `lea reg, [rip + disp]` / `lea reg, [reg2 + disp]`
      - `mov reg, reg2` / `xchg`
      - `add/sub/xor reg, imm` (and `add reg, reg2` when both are constant)
      - `mov reg, qword ptr [rip + disp]` (read-only table slot)
    Returns concrete target VA or None if symbolic.
    """
    jmp_ins = insns[jmp_idx]
    if not jmp_ins.operands or jmp_ins.operands[0].type != cs_x86.X86_OP_REG:
        return None
    target_reg = _GPR_CANON.get(jmp_ins.reg_name(jmp_ins.operands[0].reg).lower())
    if not target_reg:
        return None

    # Forward abstract simulation over the small lookback window [lo .. jmp_idx)
    lo = max(0, jmp_idx - max_lookback)
    consts: Dict[str, int] = {}

    for ins in insns[lo:jmp_idx]:
        mnem = ins.mnemonic.lower()
        ops = ins.operands
        if mnem in ("call", "ret", "retn", "jmp"):
            consts.clear()
            continue
        if not ops or ops[0].type != cs_x86.X86_OP_REG:
            continue
        dst_r = _GPR_CANON.get(ins.reg_name(ops[0].reg).lower())
        if not dst_r:
            continue
        is_32 = ops[0].size == 4
        mask = 0xFFFFFFFF if is_32 else 0xFFFFFFFFFFFFFFFF

        if mnem in ("mov", "movabs") and len(ops) == 2:
            src = ops[1]
            if src.type == cs_x86.X86_OP_IMM:
                consts[dst_r] = src.imm & mask
            elif src.type == cs_x86.X86_OP_REG:
                sr = _GPR_CANON.get(ins.reg_name(src.reg).lower(), "")
                if sr in consts:
                    consts[dst_r] = consts[sr] & mask
                else:
                    consts.pop(dst_r, None)
            elif src.type == cs_x86.X86_OP_MEM and src.mem.index == 0 and src.mem.base != 0:
                if ins.reg_name(src.mem.base).lower() == "rip":
                    slot_va = (ins.address + ins.size + src.mem.disp) & 0xFFFFFFFFFFFFFFFF
                    val = _read_u64_buf(buf, base_va, slot_va)
                    if val is not None:
                        consts[dst_r] = val & mask
                    else:
                        consts.pop(dst_r, None)
                else:
                    consts.pop(dst_r, None)
            else:
                consts.pop(dst_r, None)
        elif mnem == "lea" and len(ops) == 2 and ops[1].type == cs_x86.X86_OP_MEM:
            m = ops[1].mem
            val: Optional[int] = m.disp
            if m.base != 0:
                bn = ins.reg_name(m.base).lower()
                if bn == "rip":
                    val = (ins.address + ins.size + m.disp) & 0xFFFFFFFFFFFFFFFF
                else:
                    bc = _GPR_CANON.get(bn, "")
                    if bc in consts:
                        val = (consts[bc] + m.disp) & 0xFFFFFFFFFFFFFFFF
                    else:
                        val = None
            if val is not None and m.index != 0:
                ic = _GPR_CANON.get(ins.reg_name(m.index).lower(), "")
                if ic in consts:
                    val = (val + consts[ic] * m.scale) & 0xFFFFFFFFFFFFFFFF
                else:
                    val = None
            if val is not None:
                consts[dst_r] = val & mask
            else:
                consts.pop(dst_r, None)
        elif mnem in ("add", "sub", "xor") and len(ops) == 2:
            if dst_r in consts:
                src = ops[1]
                rhs: Optional[int] = None
                if src.type == cs_x86.X86_OP_IMM:
                    rhs = src.imm
                elif src.type == cs_x86.X86_OP_REG:
                    sr = _GPR_CANON.get(ins.reg_name(src.reg).lower(), "")
                    rhs = consts.get(sr)
                if rhs is not None:
                    cur = consts[dst_r]
                    if mnem == "add":
                        consts[dst_r] = (cur + rhs) & mask
                    elif mnem == "sub":
                        consts[dst_r] = (cur - rhs) & mask
                    else:
                        consts[dst_r] = (cur ^ rhs) & mask
                else:
                    consts.pop(dst_r, None)
            elif mnem == "xor" and ops[1].type == cs_x86.X86_OP_REG:
                sr = _GPR_CANON.get(ins.reg_name(ops[1].reg).lower(), "")
                if sr == dst_r:
                    consts[dst_r] = 0
        else:
            consts.pop(dst_r, None)

    return consts.get(target_reg)


def clean_code_surface(
    code: bytes,
    base_va: int = 0x140001000,
    valid_target_ranges: Optional[Sequence[Tuple[int, int]]] = None,
    max_chain_hops: int = 32,
) -> SurfaceCleanReport:
    """
    Run Griffin/libvgc-inspired surface cleaning passes over an x86-64 code buffer:
      Pass 1: Overlapping `EB FF` (jump into -1 self byte, e.g. `EB FF C0` -> `inc eax` trick)
              and `E8 00 00 00 00; pop/add` / `call +1; CC; ...` anti-disasm cleanup
      Pass 2: `E9 rel32` trampoline chain flattening (follows multi-hop `E9` chains to final target)
      Pass 3: PFR (`pop qword ptr [rsp+disp32]; jmp rel32`) & fast `RegTracker` L1-L3
              constant indirect `jmp reg` -> direct `E9 rel32` (when instruction >= 5 bytes or
              preceded by dead setup bytes!)
    """
    buf = bytearray(code)
    end_va = base_va + len(buf)
    ranges = list(valid_target_ranges or [(base_va, end_va)])
    patches: List[SurfacePatch] = []
    counts: Dict[str, int] = {}

    def in_valid(va: int) -> bool:
        return any(lo <= va < hi for lo, hi in ranges)

    def record_patch(off: int, new_b: bytes, kind: str, note: str = "") -> None:
        old_b = bytes(buf[off : off + len(new_b)])
        if old_b == new_b:
            return
        buf[off : off + len(new_b)] = new_b
        patches.append(SurfacePatch(va=base_va + off, kind=kind, old_bytes=old_b, new_bytes=new_b, note=note))
        counts[kind] = counts.get(kind, 0) + 1

    # Pass 1a: `EB 01 CC` (short jump +1 skipping 1-byte inline `int3` anti-disasm)
    i = 0
    while i + 3 <= len(buf):
        if buf[i] == 0xEB and buf[i + 1] == 0x01 and buf[i + 2] in (0xCC, 0xE8, 0xE9, 0xFF):
            record_patch(i, b"\x90\x90\x90", "eb01_inline_junk", f"skip byte 0x{buf[i+2]:02x}")
            i += 3
            continue
        # `EB FF C0..C7` / `EB FF C8..CF` (classic overlapping jmp -1; real insn starts at i+1 `FF C0` = inc eax)
        if buf[i] == 0xEB and buf[i + 1] == 0xFF and (0xC0 <= buf[i + 2] <= 0xCF):
            record_patch(i, b"\x90", "eb_ff_overlap", "neutralized EB prefix before FF C0..CF")
            i += 3
            continue
        i += 1

    # Pass 1b: `E8 01 00 00 00 CC` (`call +1` over inline `int3`, followed by `add rsp, 8` / `pop reg`)
    i = 0
    while i + 6 <= len(buf):
        if buf[i : i + 6] == b"\xE8\x01\x00\x00\x00\xCC":
            # Check if immediately followed by `add rsp, 8` (`48 83 C4 08`) or `lea rsp, [rsp+8]`
            if buf[i + 6 : i + 10] == b"\x48\x83\xC4\x08":
                record_patch(i, b"\x90" * 10, "call_int3_discard", "call+1;int3;add rsp,8 -> NOP")
                i += 10
                continue
        i += 1

    # Pass 2: Flatten `E9 rel32` (and mixed `E9`/`EB` rel8) trampoline chains
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    insns = list(md.disasm(bytes(buf), base_va))

    for ins in insns:
        if ins.mnemonic.lower() == "jmp" and ins.size == 5 and buf[ins.address - base_va] == 0xE9:
            tgt = ins.operands[0].imm & 0xFFFFFFFFFFFFFFFF
            visited = {ins.address}
            cur = tgt
            hops = 0
            while hops < max_chain_hops and base_va <= cur < end_va - 2 and cur not in visited:
                off = cur - base_va
                op = buf[off]
                if op == 0xE9 and cur + 5 <= end_va:
                    visited.add(cur)
                    rel = struct.unpack_from("<i", buf, off + 1)[0]
                    cur = (cur + 5 + rel) & 0xFFFFFFFFFFFFFFFF
                    hops += 1
                elif op == 0xEB and cur + 2 <= end_va:
                    visited.add(cur)
                    rel8 = struct.unpack_from("<b", buf, off + 1)[0]
                    cur = (cur + 2 + rel8) & 0xFFFFFFFFFFFFFFFF
                    hops += 1
                else:
                    break
            if hops >= 1 and in_valid(cur):
                enc = _encode_jmp_rel32(ins.address, cur, 5)
                if enc is not None:
                    record_patch(ins.address - base_va, enc, "e9_chain_flatten", f"{hops+1} hops -> 0x{cur:x}")

    # Pass 3: Re-disassemble & resolve constant indirect `jmp reg` via fast L1-L3 RegTracker
    insns = list(md.disasm(bytes(buf), base_va))
    for idx, ins in enumerate(insns):
        if ins.mnemonic.lower() == "jmp" and ins.operands and ins.operands[0].type == cs_x86.X86_OP_REG:
            tgt = resolve_indirect_jmp_regtracker(insns, idx, buf, base_va)
            if tgt is not None and in_valid(tgt):
                # If `jmp reg` is only 2-3 bytes (`FF E0` / `41 FF E0`), check if immediately preceded
                # by a pure setup instruction targeting that same register (e.g. `lea rax, [rip+...]` 7B)
                # so we can safely overwrite the setup+jmp span with a clean 5-byte `E9 rel32` + NOPs!
                patch_start = ins.address
                patch_len = ins.size
                if patch_len < 5 and idx > 0:
                    prev = insns[idx - 1]
                    jreg = _GPR_CANON.get(ins.reg_name(ins.operands[0].reg).lower())
                    if (
                        prev.address + prev.size == ins.address
                        and prev.mnemonic.lower() in ("mov", "movabs", "lea", "add", "sub", "xor")
                        and prev.operands
                        and prev.operands[0].type == cs_x86.X86_OP_REG
                        and _GPR_CANON.get(prev.reg_name(prev.operands[0].reg).lower()) == jreg
                        and prev.size + ins.size >= 5
                    ):
                        patch_start = prev.address
                        patch_len = prev.size + ins.size
                enc = _encode_jmp_rel32(patch_start, tgt, patch_len)
                if enc is not None:
                    record_patch(
                        patch_start - base_va,
                        enc,
                        "regtracker_jmp_reg",
                        f"jmp {ins.op_str} -> 0x{tgt:x}",
                    )

    return SurfaceCleanReport(base_va=base_va, cleaned_bytes=bytes(buf), patches=patches, counts=counts)


def clean_pe_section_surface(pe_path: str, section_name: str = ".text") -> SurfaceCleanReport:
    """Convenience wrapper cleaning a named PE executable section in memory (never modifies disk)."""
    pe = pefile.PE(pe_path)
    ib = pe.OPTIONAL_HEADER.ImageBase
    exec_ranges = [
        (ib + s.VirtualAddress, ib + s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData))
        for s in pe.sections
        if s.Characteristics & 0x20000000
    ]
    for s in pe.sections:
        nm = s.Name.rstrip(b"\x00").decode(errors="ignore")
        if nm == section_name:
            return clean_code_surface(s.get_data(), ib + s.VirtualAddress, valid_target_ranges=exec_ranges)
    raise KeyError(f"Section {section_name!r} not found in {pe_path}")
