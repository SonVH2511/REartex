"""
cfg_lifter.py — Reusable Multi-Branch & Loop-Aware x86-64 -> LLVM IR Lifter.

Designed as a clean, zero-UB, general-purpose static deobfuscation engine for
REartex's private `deobf-kits/custom-vm-llvm/` workspace:
  - Discovers full multi-branch & cyclic CFGs via worklist + basic-block splitting
  - Supports plug-in indirect-jump / CFF / switch / VM-dispatcher resolvers
  - Tracks exact x86-64 sub-registers (64/32/16/8-lo/8-hi) and CF/ZF/SF/OF flags
  - Masks all shift counts (& (width-1)) to eliminate LLVM poison/UB
  - Anchors local stack traffic to an alloca frame so LLVM SROA/mem2reg promotes
    stack locals, structs, and loop variables into clean SSA phi nodes
  - Chains Clang/LLVM `-O3` -> SiMBA+Z3 Linear MBA pass -> Clang/LLVM `-O3`
    and can recompile directly to a Windows x64 COFF `.obj` for Unicorn
    differential verification (`diff_oracle.py`).

Zero host execution of target binaries.
"""

from __future__ import annotations

import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple

import capstone
from capstone import x86_const as cs_x86

from diff_oracle import CodeImage, DEFAULT_TEB_VA
from ir_passes import optimize_ir_fixpoint
from mba_simplify import simplify_llvm_ir_mba

# ---------------------------------------------------------------------------
# x86-64 Register Metadata (Canonical 64-bit Parent + Slice Spec)
# ---------------------------------------------------------------------------
# Tuple: (parent_gpr_name, bit_width, bit_shift)
REG_MAP: Dict[str, Tuple[str, int, int]] = {}
_GPR64 = [
    ("rax", "eax", "ax", "al", "ah"),
    ("rbx", "ebx", "bx", "bl", "bh"),
    ("rcx", "ecx", "cx", "cl", "ch"),
    ("rdx", "edx", "dx", "dl", "dh"),
    ("rsi", "esi", "si", "sil", None),
    ("rdi", "edi", "di", "dil", None),
    ("rbp", "ebp", "bp", "bpl", None),
    ("rsp", "esp", "sp", "spl", None),
    ("r8", "r8d", "r8w", "r8b", None),
    ("r9", "r9d", "r9w", "r9b", None),
    ("r10", "r10d", "r10w", "r10b", None),
    ("r11", "r11d", "r11w", "r11b", None),
    ("r12", "r12d", "r12w", "r12b", None),
    ("r13", "r13d", "r13w", "r13b", None),
    ("r14", "r14d", "r14w", "r14b", None),
    ("r15", "r15d", "r15w", "r15b", None),
]
ALL_GPRS = [t[0] for t in _GPR64]
for r64, r32, r16, r8l, r8h in _GPR64:
    REG_MAP[r64] = (r64, 64, 0)
    REG_MAP[r32] = (r64, 32, 0)
    REG_MAP[r16] = (r64, 16, 0)
    REG_MAP[r8l] = (r64, 8, 0)
    if r8h:
        REG_MAP[r8h] = (r64, 8, 8)

JCC_MAP: Dict[str, str] = {
    "je": "e", "jz": "e",
    "jne": "ne", "jnz": "ne",
    "jb": "b", "jc": "b", "jnae": "b",
    "jae": "ae", "jnb": "ae", "jnc": "ae",
    "jbe": "be", "jna": "be",
    "ja": "a", "jnbe": "a",
    "jl": "l", "jnge": "l",
    "jge": "ge", "jnl": "ge",
    "jle": "le", "jng": "le",
    "jg": "g", "jnle": "g",
    "js": "s", "jns": "ns",
    "jo": "o", "jno": "no",
    "jp": "p", "jpe": "p",
    "jnp": "np", "jpo": "np",
}

XMM_REGS = {f"xmm{i}" for i in range(16)}

CMOV_MAP: Dict[str, str] = {f"cmov{k[1:]}": v for k, v in JCC_MAP.items()}
SETCC_MAP: Dict[str, str] = {f"set{k[1:]}": v for k, v in JCC_MAP.items()}


class MemoryView:
    """Read-only virtual address reader over a CodeImage."""

    def __init__(self, image: CodeImage):
        self.image = image
        self.segments = sorted(image.segments, key=lambda s: s[0])

    def read_bytes(self, va: int, size: int) -> bytes:
        for base, data in self.segments:
            if base <= va < base + len(data):
                off = va - base
                return data[off : off + size]
        return b""

    def read_u64(self, va: int) -> Optional[int]:
        b = self.read_bytes(va, 8)
        return struct.unpack("<Q", b)[0] if len(b) == 8 else None

    def read_i32(self, va: int) -> Optional[int]:
        b = self.read_bytes(va, 4)
        return struct.unpack("<i", b)[0] if len(b) == 4 else None

    def is_mapped(self, va: int) -> bool:
        for base, data in self.segments:
            if base <= va < base + len(data):
                return True
        return False

    def is_readonly(self, va: int) -> bool:
        for lo, hi in self.image.ro_ranges:
            if lo <= va < hi:
                return True
        return False

    def find_ro_segment(self, va: int) -> Optional[Tuple[int, bytes]]:
        if not self.is_readonly(va):
            return None
        for base, data in self.segments:
            if base <= va < base + len(data):
                return base, data
        return None


@dataclass
class BasicBlock:
    start_va: int
    insns: List[capstone.CsInsn] = field(default_factory=list)
    succs: List[int] = field(default_factory=list)
    indirect_targets: List[int] = field(default_factory=list)

    @property
    def end_va(self) -> int:
        if not self.insns:
            return self.start_va
        last = self.insns[-1]
        return last.address + last.size


@dataclass
class ExternalCallSpec:
    name: str
    num_args: int = 4  # integer args passed per ABI (up to 4 win64 / 6 sysv64)
    returns_value: bool = True


# Resolver callback for indirect jumps: (va, insn, block_insns, mem) -> list of target VAs
IndirectResolver = Callable[[int, capstone.CsInsn, List[capstone.CsInsn], MemoryView], List[int]]


@dataclass
class LiftResult:
    func_name: str
    entry_va: int
    block_count: int
    insn_count: int
    unsupported_insns: List[str]
    raw_ll: str
    opt_ll: str = ""
    mba_rewrites: int = 0
    obj_bytes: Optional[bytes] = None
    unsupported_records: List[Dict[str, str]] = field(default_factory=list)
    fixpoint: Optional[Any] = None
    has_unresolved_indirect: bool = False


def _find_windows_clang() -> Optional[str]:
    for cand in (r"C:\Program Files\LLVM\bin\clang.exe", shutil.which("clang")):
        if cand and os.path.exists(cand):
            return cand
    return None


def _run_llvm_o3(ll_text: str, timeout_s: int = 45) -> str:
    """Optimize LLVM IR via Windows clang `-O3 -S -emit-llvm` (or WSL `/usr/bin/opt`)."""
    clang = _find_windows_clang()
    with tempfile.TemporaryDirectory(prefix="artex_ir_opt_") as td:
        in_ll = os.path.join(td, "in.ll")
        out_ll = os.path.join(td, "out.ll")
        with open(in_ll, "w", encoding="utf-8") as f:
            f.write(ll_text)

        if clang:
            cmd = [clang, "-x", "ir", "-O3", "-S", "-emit-llvm", in_ll, "-o", out_ll, "-Wno-override-module"]
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
            if r.returncode == 0 and os.path.exists(out_ll):
                return Path(out_ll).read_text(encoding="utf-8")
            raise RuntimeError(f"clang -O3 IR optimization failed:\n{r.stderr}")

        # Fallback: WSL opt
        wsl_in = "/mnt/" + in_ll[0].lower() + in_ll[2:].replace("\\", "/")
        wsl_out = "/mnt/" + out_ll[0].lower() + out_ll[2:].replace("\\", "/")
        r = subprocess.run(
            ["wsl.exe", "-e", "opt", "-O3", "-S", wsl_in, "-o", wsl_out],
            capture_output=True, text=True, timeout=timeout_s,
        )
        if r.returncode != 0:
            raise RuntimeError(f"WSL opt -O3 failed:\n{r.stderr}")
        return Path(out_ll).read_text(encoding="utf-8")


def _inject_no_stack_arg_probe_ir(ll_text: str) -> str:
    """
    Clang ignores `-mno-stack-arg-probe` on `.ll` IR inputs and emits `__chkstk` calls
    for functions with `>= 4KB` stack frames, causing IDA Hex-Rays `positive sp value`
    and `alloca(nullsub_5())` decompilation artifacts. Inject `"no-stack-arg-probe"`
    directly into LLVM IR function attributes before compiling to COFF `.obj`.
    """
    attr_nums = [int(m) for m in re.findall(r"attributes\s+#(\d+)\s*=", ll_text)]
    lines = ll_text.splitlines()
    out: List[str] = []
    need_extra_attr = False
    extra_id = max(attr_nums, default=-1) + 1
    def_re = re.compile(r"^(\s*define\b[^{]*?)(\s*\{)\s*$")
    attr_re = re.compile(r"^(\s*attributes\s+#\d+\s*=\s*\{)([^}]*)(\}.*)$")

    for ln in lines:
        ma = attr_re.match(ln)
        if ma:
            body = ma.group(2)
            if '"no-stack-arg-probe"' not in body:
                sep = " " if body.strip() else ""
                ln = f'{ma.group(1)}{body.rstrip()}{sep}"no-stack-arg-probe" {ma.group(3)}'
            out.append(ln)
            continue
        md = def_re.match(ln)
        if md and not re.search(r"#\d+\s*$", md.group(1)):
            need_extra_attr = True
            ln = f"{md.group(1).rstrip()} #{extra_id}{md.group(2)}"
        out.append(ln)
    if need_extra_attr:
        out.append(f'attributes #{extra_id} = {{ "no-stack-arg-probe" }}')
    return "\n".join(out) + ("\n" if ll_text.endswith("\n") else "")


def _split_top_level_args(arg_str: str) -> List[str]:
    """Split an LLVM call argument list at top-level commas (respecting nested parens/brackets)."""
    args: List[str] = []
    depth = 0
    start = 0
    for idx, ch in enumerate(arg_str):
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            args.append(arg_str[start:idx].strip())
            start = idx + 1
    tail = arg_str[start:].strip()
    if tail:
        args.append(tail)
    return args


_PTR_ARG_ATTR_RE = re.compile(
    r"^ptr(?:\s+(?:noundef|nonnull|readonly|writeonly|nocapture|noalias|"
    r"captures\([^)]*\)|align\s+\d+|dereferenceable(?:_or_null)?\(\d+\)))*\s+(.+)$"
)


def _extract_llvm_ptr_val(arg_tok: str) -> Optional[str]:
    m = _PTR_ARG_ATTR_RE.match(arg_tok.strip())
    return m.group(1).strip() if m else None


def _rewrite_const_memset_inline_ir(ll_text: str) -> str:
    """
    Rewrite constant-size LLVM internal memory intrinsics right before COFF lowering
    so Clang emits inline instructions (`rep stosq` / `rep movsb` / entry-hoisted
    overlap-safe bounce buffer) instead of spurious external CRT `memset`/`memcpy`/`memmove`
    libcalls (F6). Explicit target `call ... @memset/@memcpy/@memmove(...)` calls are untouched!
    """
    new_ll = ll_text
    need_memset_inline = False
    need_memcpy_inline = False

    # 1. Constant-size `@llvm.memset.p0.i64(..., i64 <N>, i1 false)` -> `@llvm.memset.inline.p0.i64`
    pat_ms = re.compile(
        r"(call\s+void\s+)@llvm\.memset\.p0\.i64(\([^;\n]*,\s*i64\s+\d+,\s*i1\s+false\))"
    )
    new_ll, n_ms = pat_ms.subn(r"\1@llvm.memset.inline.p0.i64\2", new_ll)
    if n_ms > 0:
        need_memset_inline = True

    # 2. Constant-size `@llvm.memcpy.p0.p0.i64(..., i64 <N>, i1 false)` -> `@llvm.memcpy.inline.p0.p0.i64`
    pat_mc = re.compile(
        r"(call\s+void\s+)@llvm\.memcpy\.p0\.p0\.i64(\([^;\n]*,\s*i64\s+\d+,\s*i1\s+false\))"
    )
    new_ll, n_mc = pat_mc.subn(r"\1@llvm.memcpy.inline.p0.p0.i64\2", new_ll)
    if n_mc > 0:
        need_memcpy_inline = True

    # 3. Constant-size `@llvm.memmove.p0.p0.i64(ptr dst, ptr src, i64 <N>, i1 false)` (0 <= N <= 65536):
    #    Clang 19 still lowers `@llvm.memmove.inline` to a COFF `memmove` libcall on Win64!
    #    Instead, hoist ONE per-function `alloca [MAX_N x i8], align 16` into the function's
    #    entry block (100% loop-safe!) and lower each call to two `@llvm.memcpy.inline` copies
    #    (`bounce <- src`, `dst <- bounce`) — 100% overlap-safe in both directions & zero libcalls!
    if "@llvm.memmove.p0.p0.i64(" in new_ll:
        pat_mm_line = re.compile(
            r"^(\s*)(?:(?:tail|musttail|notail)\s+)?call\s+void\s+@llvm\.memmove\.p0\.p0\.i64\((.+)\)\s*(?:;.*)?$"
        )
        lines = new_ll.splitlines()
        out_lines: List[str] = []
        idx = 0
        n_lines = len(lines)
        while idx < n_lines:
            ln = lines[idx]
            if not ln.strip().startswith("define "):
                out_lines.append(ln)
                idx += 1
                continue
            fn_end = idx + 1
            while fn_end < n_lines and lines[fn_end].strip() != "}":
                fn_end += 1
            if fn_end >= n_lines:
                out_lines.extend(lines[idx:])
                break
            fn_lines = lines[idx : fn_end + 1]
            idx = fn_end + 1

            # Scan function for constant-size `@llvm.memmove.p0.p0.i64` calls
            mm_rewrites: Dict[int, Tuple[str, str, str, int]] = {}  # rel_idx -> (indent, dst_p, src_p, size)
            max_sz = 0
            for ri, fl in enumerate(fn_lines[1:-1], 1):
                m_mm = pat_mm_line.match(fl)
                if not m_mm:
                    continue
                indent, arg_str = m_mm.groups()
                parts = _split_top_level_args(arg_str)
                if len(parts) != 4:
                    continue
                if parts[3].strip() != "i1 false":
                    continue
                if not parts[2].strip().startswith("i64 "):
                    continue
                try:
                    sz = int(parts[2].strip()[4:].strip(), 0)
                except ValueError:
                    continue
                if sz < 0 or sz > 65536:
                    continue
                dst_p = _extract_llvm_ptr_val(parts[0])
                src_p = _extract_llvm_ptr_val(parts[1])
                if not dst_p or not src_p:
                    continue
                mm_rewrites[ri] = (indent, dst_p, src_p, sz)
                if sz > max_sz:
                    max_sz = sz

            if not mm_rewrites:
                out_lines.extend(fn_lines)
                continue

            # Find first label inside function to hoist `%__artex_mm_bounce` safely out of loops
            bounce_name = "%__artex_mm_bounce"
            while bounce_name in "\n".join(fn_lines):
                bounce_name += "_x"
            inserted_alloca = (max_sz == 0)
            for ri, fl in enumerate(fn_lines):
                if ri in mm_rewrites:
                    indent, dst_p, src_p, sz = mm_rewrites[ri]
                    if sz == 0:
                        continue
                    need_memcpy_inline = True
                    out_lines.append(
                        f"{indent}call void @llvm.memcpy.inline.p0.p0.i64(ptr align 1 {bounce_name}, ptr align 1 {src_p}, i64 {sz}, i1 false)"
                    )
                    out_lines.append(
                        f"{indent}call void @llvm.memcpy.inline.p0.p0.i64(ptr align 1 {dst_p}, ptr align 1 {bounce_name}, i64 {sz}, i1 false)"
                    )
                else:
                    out_lines.append(fl)
                    if not inserted_alloca and ri > 0 and ri < len(fn_lines) - 1:
                        s = fl.strip()
                        if s and not s.startswith(";") and re.match(r"^[A-Za-z0-9_.\-]+:\s*(?:;.*)?$", s):
                            out_lines.append(f"  {bounce_name} = alloca [{max_sz} x i8], align 16")
                            inserted_alloca = True
            # Fallback if function had an implicit entry block without label
            if not inserted_alloca and max_sz > 0:
                insert_pos = len(out_lines) - len(fn_lines) + 1
                out_lines.insert(insert_pos, f"  {bounce_name} = alloca [{max_sz} x i8], align 16")

        new_ll = "\n".join(out_lines) + ("\n" if new_ll.endswith("\n") else "")

    if need_memset_inline and "@llvm.memset.inline.p0.i64(" not in ll_text:
        if not new_ll.endswith("\n"):
            new_ll += "\n"
        new_ll += "declare void @llvm.memset.inline.p0.i64(ptr nocapture writeonly, i8, i64 immarg, i1 immarg)\n"
    if need_memcpy_inline and "@llvm.memcpy.inline.p0.p0.i64(" not in ll_text:
        if not new_ll.endswith("\n"):
            new_ll += "\n"
        new_ll += "declare void @llvm.memcpy.inline.p0.p0.i64(ptr noalias nocapture writeonly, ptr noalias nocapture readonly, i64 immarg, i1 immarg)\n"
    return new_ll


def compile_ll_to_coff_obj(ll_text: str, opt_level: str = "-O2", timeout_s: int = 120) -> bytes:
    """Compile optimized LLVM IR directly into a Windows x64 COFF .obj (no CRT/linker needed)."""
    clang = _find_windows_clang()
    if not clang:
        raise RuntimeError("Windows clang.exe not found at C:\\Program Files\\LLVM\\bin\\clang.exe")
    patched_ll = _rewrite_const_memset_inline_ir(_inject_no_stack_arg_probe_ir(ll_text))
    with tempfile.TemporaryDirectory(prefix="artex_ir_obj_") as td:
        in_ll = os.path.join(td, "mod.ll")
        out_obj = os.path.join(td, "mod.obj")
        with open(in_ll, "w", encoding="utf-8") as f:
            f.write(patched_ll)
        cmd = [
            clang, "-x", "ir", "-target", "x86_64-pc-windows-msvc",
            opt_level, "-mno-stack-arg-probe", "-c", in_ll, "-o", out_obj,
            "-Wno-override-module",
        ]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s)
        if r.returncode != 0:
            raise RuntimeError(f"clang COFF compilation failed:\n{r.stderr}")
        return Path(out_obj).read_bytes()


class CFGLifter:
    """
    Multi-branch & loop-aware x86-64 -> LLVM IR function lifter.
    """

    def __init__(
        self,
        image: CodeImage,
        abi: str = "win64",
        stack_size: int = 2048,
        external_calls: Optional[Dict[int, ExternalCallSpec]] = None,
        indirect_resolver: Optional[IndirectResolver] = None,
        max_blocks: int = 2048,
        max_block_insns: int = 4096,
        entry_arg_count: int = 0,
    ):
        if abi not in ("win64", "sysv64"):
            raise ValueError(f"Unsupported ABI: {abi}")
        self.image = image
        self.mem = MemoryView(image)
        self.abi = abi
        self.stack_size = stack_size
        self.external_calls: Dict[int, ExternalCallSpec] = dict(external_calls or {})
        self.indirect_resolver = indirect_resolver
        self.max_blocks = max_blocks
        self.max_block_insns = max_block_insns
        self.entry_arg_count = entry_arg_count
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        self.md.detail = True

        # Auto-register IAT slots from image as external calls if not overridden
        win32_specs = None
        if abi == "win64":
            try:
                from ir_passes import _WIN32_NONCAPTURING_APIS
                win32_specs = _WIN32_NONCAPTURING_APIS
            except Exception:
                win32_specs = None
        void_helpers = {
            "__chkstk", "_chkstk", "___chkstk_ms",
            "__security_check_cookie", "_security_check_cookie",
        }
        for iat_va, sym_name in image.iat_stubs.items():
            if iat_va not in self.external_calls:
                clean = sym_name.split("!")[-1]
                clow = clean.lower()
                n_args = win32_specs[clow][0] if (win32_specs and clow in win32_specs) else 4
                if clow in ("__security_check_cookie", "_security_check_cookie"):
                    n_args = 1
                elif clow in ("__chkstk", "_chkstk", "___chkstk_ms"):
                    n_args = 0
                self.external_calls[iat_va] = ExternalCallSpec(
                    name=clean,
                    num_args=n_args,
                    returns_value=(clow not in void_helpers),
                )

    @staticmethod
    def _is_cfg_terminator(ins: capstone.CsInsn) -> bool:
        mnem = ins.mnemonic.lower()
        if mnem in ("ret", "retn", "ud2", "hlt", "int3"):
            return True
        if mnem == "int" and ins.operands and ins.operands[0].type == cs_x86.X86_OP_IMM:
            if (ins.operands[0].imm & 0xFF) == 0x29:  # Windows x64 __fastfail
                return True
        return False

    # ------------------------------------------------------------------
    # Phase 1: Full Multi-Branch & Loop CFG Discovery (with block split)
    # ------------------------------------------------------------------
    def _disasm_one(self, va: int) -> Optional[capstone.CsInsn]:
        raw = self.mem.read_bytes(va, 15)
        if not raw:
            return None
        for ins in self.md.disasm(raw, va, count=1):
            return ins
        return None

    def discover_cfg(self, entry_va: int) -> Dict[int, BasicBlock]:
        """
        Discover all reachable basic blocks starting at `entry_va`, splitting
        blocks whenever a branch targets the interior of an existing block.
        """
        insn_cache: Dict[int, capstone.CsInsn] = {}
        block_starts: Set[int] = {entry_va}
        worklist: List[int] = [entry_va]
        explored_starts: Set[int] = set()
        indirect_map: Dict[int, List[int]] = {}  # jmp_insn_va -> targets

        while worklist and len(block_starts) < self.max_blocks:
            start = worklist.pop()
            if start in explored_starts or not self.mem.is_mapped(start):
                continue
            explored_starts.add(start)

            cur = start
            cur_block_insns: List[capstone.CsInsn] = []
            for _ in range(self.max_block_insns):
                ins = insn_cache.get(cur)
                if ins is None:
                    ins = self._disasm_one(cur)
                    if ins is None:
                        break
                    insn_cache[cur] = ins
                cur_block_insns.append(ins)
                mnem = ins.mnemonic.lower()
                nxt = cur + ins.size

                if self._is_cfg_terminator(ins):
                    break
                if mnem == "jmp":
                    op0 = ins.operands[0] if ins.operands else None
                    if op0 is not None and op0.type == cs_x86.X86_OP_IMM:
                        tgt = op0.imm & 0xFFFFFFFFFFFFFFFF
                        block_starts.add(tgt)
                        if tgt not in explored_starts:
                            worklist.append(tgt)
                    else:
                        targets = self._resolve_indirect_jump(ins, cur_block_insns)
                        indirect_map[ins.address] = targets
                        for tgt in targets:
                            block_starts.add(tgt)
                            if tgt not in explored_starts:
                                worklist.append(tgt)
                    break
                if mnem in JCC_MAP:
                    op0 = ins.operands[0]
                    if op0.type == cs_x86.X86_OP_IMM:
                        tgt = op0.imm & 0xFFFFFFFFFFFFFFFF
                        block_starts.add(tgt)
                        if tgt not in explored_starts:
                            worklist.append(tgt)
                    block_starts.add(nxt)
                    if nxt not in explored_starts:
                        worklist.append(nxt)
                    break
                if nxt in block_starts:
                    break
                cur = nxt

        # Reconstruct cleanly split BasicBlocks from `block_starts` + `insn_cache`
        blocks: Dict[int, BasicBlock] = {}
        for start in sorted(block_starts):
            if start not in insn_cache:
                continue
            bb = BasicBlock(start_va=start)
            cur = start
            for _ in range(self.max_block_insns):
                ins = insn_cache.get(cur)
                if ins is None:
                    break
                bb.insns.append(ins)
                mnem = ins.mnemonic.lower()
                nxt = cur + ins.size
                if self._is_cfg_terminator(ins):
                    break
                if mnem == "jmp":
                    op0 = ins.operands[0] if ins.operands else None
                    if op0 is not None and op0.type == cs_x86.X86_OP_IMM:
                        bb.succs.append(op0.imm & 0xFFFFFFFFFFFFFFFF)
                    else:
                        tgts = indirect_map.get(ins.address, [])
                        bb.indirect_targets = list(tgts)
                        bb.succs.extend(tgts)
                    break
                if mnem in JCC_MAP:
                    if ins.operands and ins.operands[0].type == cs_x86.X86_OP_IMM:
                        bb.succs.append(ins.operands[0].imm & 0xFFFFFFFFFFFFFFFF)
                    bb.succs.append(nxt)
                    break
                if nxt in block_starts:
                    bb.succs.append(nxt)
                    break
                cur = nxt
            if bb.insns:
                blocks[start] = bb

        return blocks

    def _resolve_indirect_jump(self, ins: capstone.CsInsn, block_insns: List[capstone.CsInsn]) -> List[int]:
        if self.indirect_resolver is not None:
            tgts = self.indirect_resolver(ins.address, ins, block_insns, self.mem)
            if tgts:
                return sorted(set(tgts))
        return []

    # ------------------------------------------------------------------
    # Phase 2: Zero-UB Multi-Block LLVM IR Emission
    # ------------------------------------------------------------------
    def lift_function(
        self,
        entry_va: int,
        func_name: Optional[str] = None,
        optimize: bool = True,
        run_mba_pass: bool = True,
        compile_obj: bool = False,
    ) -> LiftResult:
        if not func_name:
            func_name = f"lifted_{entry_va:x}"
        blocks = self.discover_cfg(entry_va)
        if not blocks or entry_va not in blocks:
            raise ValueError(f"Failed to discover CFG at entry VA 0x{entry_va:x}")

        em = _LLVMEmitter(self, func_name, entry_va, blocks)
        raw_ll = em.emit()
        total_insns = sum(len(b.insns) for b in blocks.values())

        res = LiftResult(
            func_name=func_name,
            entry_va=entry_va,
            block_count=len(blocks),
            insn_count=total_insns,
            unsupported_insns=em.unsupported,
            raw_ll=raw_ll,
            unsupported_records=list(em.unsupported_records),
            has_unresolved_indirect=any(r.get("kind") == "unresolved_indirect" for r in em.unsupported_records),
        )
        if optimize:
            fp = optimize_ir_fixpoint(raw_ll, image=self.image, run_mba=run_mba_pass)
            res.mba_rewrites = fp.total_mba_rewrites
            res.opt_ll = fp.opt_ll
            res.fixpoint = fp
        else:
            res.opt_ll = raw_ll

        if compile_obj:
            res.obj_bytes = compile_ll_to_coff_obj(res.opt_ll)

        return res


class _LLVMEmitter:
    """Internal per-function SSA IR emitter with exact x86-64 flags & sub-registers."""

    def __init__(
        self,
        lifter: CFGLifter,
        func_name: str,
        entry_va: int,
        blocks: Dict[int, BasicBlock],
        rsp_is_ptr: bool = False,
        emit_rodata_globals: bool = True,
    ):
        self.lifter = lifter
        self.func_name = func_name
        self.entry_va = entry_va
        self.blocks = blocks
        self.self_entry_aliases: Set[int] = self._compute_self_entry_aliases()
        self.rsp_is_ptr = rsp_is_ptr
        self.emit_rodata_globals = emit_rodata_globals
        self.lines: List[str] = []
        self.decl_intrinsics: Set[str] = set()
        self.decl_externs: Dict[str, ExternalCallSpec] = {}
        self.rodata_globals: Dict[int, Tuple[str, bytes]] = {}  # seg_va -> (global_name, raw_bytes)
        self.unsupported: List[str] = []
        self.unsupported_records: List[Dict[str, str]] = []
        self._unsupported_context: str = "cfg"
        self._tmp = 0
        self.stack_size = self._compute_stack_size(lifter.stack_size)
        self.stack_init_off = self.stack_size - 256  # headroom above rsp_init for return addr / shadow
        # Track stack-anchored registers (rsp, and rbp if frame-pointer linked) + intra-block imm constants
        self._block_const_regs: Dict[str, int] = {}
        self._rbp_is_frame_ptr = False if rsp_is_ptr else self._detect_frame_pointer_usage()
        self._cpuid_override: Optional[Tuple[int, int, int, int]] = None
        self._rdtsc_override: Optional[Tuple[int, int]] = None

    def _compute_self_entry_aliases(self, max_hops: int = 4) -> Set[int]:
        """
        Include leading pure unconditional jump-thunk targets (`entry_va -> jmp imm -> ...`)
        as self-recursion aliases so VMP mutated functions entered through a `.text`
        `jmp <vmp_body>` trampoline (e.g. `0x140016cf0 -> 0x1402016c2`) recognize
        `call <vmp_body>` as direct self-recursion `@<func_name>`.
        """
        aliases: Set[int] = {self.entry_va}
        cur = self.entry_va
        for _ in range(max_hops):
            bb = self.blocks.get(cur)
            if bb is None or len(bb.insns) != 1:
                break
            ins = bb.insns[0]
            if (
                ins.mnemonic.lower() == "jmp"
                and ins.operands
                and ins.operands[0].type == cs_x86.X86_OP_IMM
            ):
                nxt = int(ins.operands[0].imm) & 0xFFFFFFFFFFFFFFFF
                if nxt in aliases:
                    break
                aliases.add(nxt)
                cur = nxt
            else:
                break
        return aliases

    def _iter_prologue_insns(self, max_insns: int = 64) -> List[capstone.CsInsn]:
        """Collect up to `max_insns` along the entry single-successor prologue chain."""
        out: List[capstone.CsInsn] = []
        visited: Set[int] = set()
        va = self.entry_va
        while va in self.blocks and va not in visited and len(out) < max_insns:
            visited.add(va)
            bb = self.blocks[va]
            for ins in bb.insns:
                out.append(ins)
                if len(out) >= max_insns:
                    break
            if len(bb.succs) == 1:
                va = bb.succs[0]
            else:
                break
        return out

    def _compute_stack_size(self, base_size: int) -> int:
        """
        Auto-size local stack alloca across prologue AND all discovered blocks
        (catching `sub rsp, imm`, `add rsp, -imm`, and MSVC `mov eax, imm; call __chkstk; sub rsp, rax`
        frames >4KB so large local arrays never emit negative `%stack` GEP offsets!).
        """
        needed = 0
        all_insns: List[capstone.CsInsn] = list(self._iter_prologue_insns(64))
        for blk in self.blocks.values():
            all_insns.extend(blk.insns)
        last_eax_imm = 0
        for ins in all_insns:
            mn = ins.mnemonic.lower()
            ops = ins.operands
            if mn == "mov" and len(ops) == 2 and ops[0].type == cs_x86.X86_OP_REG and ops[1].type == cs_x86.X86_OP_IMM:
                if ins.reg_name(ops[0].reg).lower() in ("eax", "rax"):
                    v = int(ops[1].imm)
                    if 0 < v <= 0x100000:
                        last_eax_imm = v
            elif mn == "sub" and len(ops) == 2 and ops[0].type == cs_x86.X86_OP_REG:
                if ins.reg_name(ops[0].reg).lower() == "rsp":
                    if ops[1].type == cs_x86.X86_OP_IMM:
                        v = int(ops[1].imm)
                        if 0 < v <= 0x100000:
                            needed = max(needed, v)
                    elif ops[1].type == cs_x86.X86_OP_REG and ins.reg_name(ops[1].reg).lower() in ("rax", "eax") and last_eax_imm > 0:
                        needed = max(needed, last_eax_imm)
            elif mn == "add" and len(ops) == 2 and ops[0].type == cs_x86.X86_OP_REG and ops[1].type == cs_x86.X86_OP_IMM:
                if ins.reg_name(ops[0].reg).lower() == "rsp":
                    v = int(ops[1].imm)
                    if -0x100000 <= v < 0:
                        needed = max(needed, -v)
        return max(base_size, ((needed + 2048 + 255) // 256) * 256)

    def _detect_frame_pointer_usage(self) -> bool:
        """Detect `mov rbp, rsp` or `lea rbp, [rsp+disp]` even past obfuscated prologue junk."""
        for ins in self._iter_prologue_insns(64):
            mnem = ins.mnemonic.lower()
            if len(ins.operands) != 2:
                continue
            o0, o1 = ins.operands
            if o0.type != cs_x86.X86_OP_REG or ins.reg_name(o0.reg).lower() != "rbp":
                continue
            if mnem == "mov" and o1.type == cs_x86.X86_OP_REG and ins.reg_name(o1.reg).lower() == "rsp":
                return True
            if mnem == "lea" and o1.type == cs_x86.X86_OP_MEM and o1.mem.base != 0 and ins.reg_name(o1.mem.base).lower() == "rsp":
                return True
            # Stop if rbp is explicitly overwritten from a non-stack source first
            if mnem in ("mov", "lea", "xor", "sub", "add"):
                return False
        return False

    def _is_stack_base(self, base_name: str) -> bool:
        if self.rsp_is_ptr:
            return False
        return base_name == "rsp" or (base_name == "rbp" and self._rbp_is_frame_ptr)

    def _rsp_mem_ptr(self, rsp_val: str) -> str:
        if self.rsp_is_ptr:
            p = self.t()
            self.emit_line(f"  {p} = inttoptr i64 {rsp_val} to ptr")
            return p
        return self._stack_ptr_from_off(rsp_val)

    def _ensure_rodata_global(self, seg_va: int, data: bytes) -> str:
        if seg_va not in self.rodata_globals:
            gname = f"@rodata_{seg_va:x}"
            self.rodata_globals[seg_va] = (gname, data)
        return self.rodata_globals[seg_va][0]

    @staticmethod
    def _escape_llvm_bytes(data: bytes) -> str:
        return "".join(f"\\{b:02X}" for b in data)

    def t(self) -> str:
        self._tmp += 1
        return f"%t{self._tmp}"

    def emit_line(self, s: str) -> None:
        self.lines.append(s)

    def _abi_arg_regs(self) -> List[str]:
        if self.lifter.abi == "win64":
            return ["rcx", "rdx", "r8", "r9"]
        return ["rdi", "rsi", "rdx", "rcx", "r8", "r9"]

    def _entry_signature(self) -> str:
        """Scalar x64 entry ABI. Keep outgoing call register lists independent."""
        names = list(self._abi_arg_regs())
        names.extend(f"stack_{i}" for i in range(len(names), self.lifter.entry_arg_count))
        return ", ".join(f"i64 %arg_{r}" for r in names)

    def _entry_stack_stores(self) -> List[str]:
        # %rsp_ptr0 points at the saved return address before the prologue.
        nreg = len(self._abi_arg_regs())
        first = 40 if self.lifter.abi == "win64" else 8
        stores = []
        for i in range(nreg, self.lifter.entry_arg_count):
            off = first + 8 * (i - nreg)
            if self.stack_init_off + off + 8 > self.stack_size:
                raise ValueError("Entry arguments exceed the modeled stack frame")
            stores.extend((
                f"  %incoming_slot_{i} = getelementptr inbounds i8, ptr %rsp_ptr0, i64 {off}",
                f"  store i64 %arg_stack_{i}, ptr %incoming_slot_{i}, align 8",
            ))
        return stores

    def _intrinsic(self, decl: str) -> None:
        self.decl_intrinsics.add(decl)

    def emit(self) -> str:
        arg_regs = self._abi_arg_regs()
        params = self._entry_signature()
        self.emit_line(f"define i64 @{self.func_name}({params}) {{")
        self.emit_line("entry:")

        # Allocate register file + flags
        for g in ALL_GPRS:
            self.emit_line(f"  %reg_{g} = alloca i64, align 8")
            self.emit_line(f"  store i64 0, ptr %reg_{g}")
        for fl in ("cf", "zf", "sf", "of", "pf"):
            self.emit_line(f"  %fl_{fl} = alloca i1")
            self.emit_line(f"  store i1 false, ptr %fl_{fl}")
        for xi in range(16):
            self.emit_line(f"  %reg_xmm{xi} = alloca i128, align 16")
            self.emit_line(f"  store i128 0, ptr %reg_xmm{xi}")

        # Allocate local stack frame; store `%reg_rsp` as an `i64` byte OFFSET into `%stack`
        # (never calling `ptrtoint %stack` unless a stack address genuinely escapes via `lea`).
        # This lets LLVM SROA + mem2reg promote all stack locals, CFF state variables, and small
        # arrays straight into pure SSA registers and eliminate `%stack` + `__chkstk` completely!
        self.emit_line(f"  %stack = alloca [{self.stack_size} x i8], align 16")
        self.emit_line(f"  store i64 {self.stack_init_off}, ptr %reg_rsp")
        self.emit_line(f"  %rsp_ptr0 = getelementptr inbounds [{self.stack_size} x i8], ptr %stack, i64 0, i64 {self.stack_init_off}")
        self.emit_line("  store i64 0, ptr %rsp_ptr0")

        self.lines.extend(self._entry_stack_stores())
        # Seed incoming ABI arguments
        for r in arg_regs:
            self.emit_line(f"  store i64 %arg_{r}, ptr %reg_{r}")

        self.emit_line(f"  br label %bb_{self.entry_va:x}")
        self.emit_line("")

        for va in sorted(self.blocks.keys()):
            self._emit_block(self.blocks[va])

        self.emit_line("bb_trap:")
        self.emit_line("  ret i64 -1")
        self.emit_line("}")

        header = [
            f'; ModuleID = "artex_cfg_lifter:{self.func_name}"',
            'target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"',
            'target triple = "x86_64-pc-windows-msvc"' if self.lifter.abi == "win64" else 'target triple = "x86_64-unknown-linux-gnu"',
            "",
        ]
        for decl in sorted(self.decl_intrinsics):
            header.append(decl)
        for seg_va, (gname, raw_data) in sorted(self.rodata_globals.items()):
            esc = self._escape_llvm_bytes(raw_data)
            header.append(f'{gname} = private unnamed_addr constant [{len(raw_data)} x i8] c"{esc}", align 8')
        for name, spec in sorted(self.decl_externs.items()):
            p_tys = ", ".join(["i64"] * spec.num_args)
            header.append(f"declare i64 @{name}({p_tys})")
        if self.decl_intrinsics or self.rodata_globals or self.decl_externs:
            header.append("")

        return "\n".join(header + self.lines) + "\n"

    # ------------------------------------------------------------------
    # Register & Memory Accessors
    # ------------------------------------------------------------------
    def _read_reg(self, reg_name: str) -> Tuple[str, int]:
        rn = reg_name.lower()
        parent, bits, shift = REG_MAP[rn]
        v64 = self.t()
        self.emit_line(f"  {v64} = load i64, ptr %reg_{parent}")
        if bits == 64:
            return v64, 64
        src = v64
        if shift > 0:
            sh = self.t()
            self.emit_line(f"  {sh} = lshr i64 {v64}, {shift}")
            src = sh
        tr = self.t()
        self.emit_line(f"  {tr} = trunc i64 {src} to i{bits}")
        return tr, bits

    def _write_reg(self, reg_name: str, val: str, bits: int) -> None:
        rn = reg_name.lower()
        parent, rbits, shift = REG_MAP[rn]
        self._block_const_regs.pop(parent, None)
        assert bits == rbits, f"Width mismatch writing {rn}: {bits} vs {rbits}"
        if rbits == 64:
            self.emit_line(f"  store i64 {val}, ptr %reg_{parent}")
            return
        if rbits == 32:
            # x86-64 architectural rule: 32-bit GPR writes ALWAYS zero-extend to 64 bits
            z = self.t()
            self.emit_line(f"  {z} = zext i32 {val} to i64")
            self.emit_line(f"  store i64 {z}, ptr %reg_{parent}")
            return
        # 16-bit or 8-bit writes preserve upper/other bits of parent GPR
        old = self.t()
        self.emit_line(f"  {old} = load i64, ptr %reg_{parent}")
        mask = (~(((1 << rbits) - 1) << shift)) & 0xFFFFFFFFFFFFFFFF
        masked = self.t()
        self.emit_line(f"  {masked} = and i64 {old}, {mask}")
        zv = self.t()
        self.emit_line(f"  {zv} = zext i{rbits} {val} to i64")
        if shift > 0:
            sv = self.t()
            self.emit_line(f"  {sv} = shl i64 {zv}, {shift}")
            zv = sv
        merged = self.t()
        self.emit_line(f"  {merged} = or i64 {masked}, {zv}")
        self.emit_line(f"  store i64 {merged}, ptr %reg_{parent}")

    def _calc_mem_addr(self, ins: capstone.CsInsn, op) -> str:
        """Compute 64-bit effective address for an x86 memory operand (incl. GS/FS segment & RIZ)."""
        mem = op.mem
        parts: List[str] = []
        if mem.segment in (cs_x86.X86_REG_GS, cs_x86.X86_REG_FS):
            parts.append(str(DEFAULT_TEB_VA))
        if mem.base != 0:
            bname = ins.reg_name(mem.base).lower()
            if bname == "rip":
                parts.append(str(ins.address + ins.size))
            elif bname not in ("riz", "eiz"):
                bv, bb = self._read_reg(bname)
                if bb < 64:
                    zb = self.t()
                    self.emit_line(f"  {zb} = zext i{bb} {bv} to i64")
                    bv = zb
                parts.append(bv)
        if mem.index != 0:
            iname = ins.reg_name(mem.index).lower()
            if iname not in ("riz", "eiz"):
                iv, ib = self._read_reg(iname)
                if ib < 64:
                    zi = self.t()
                    self.emit_line(f"  {zi} = zext i{ib} {iv} to i64")
                    iv = zi
                if mem.scale != 1:
                    sc = self.t()
                    self.emit_line(f"  {sc} = mul i64 {iv}, {mem.scale}")
                    iv = sc
                parts.append(iv)
        if mem.disp != 0 or not parts:
            parts.append(str(mem.disp))

        cur = parts[0]
        for p in parts[1:]:
            nxt = self.t()
            self.emit_line(f"  {nxt} = add i64 {cur}, {p}")
            cur = nxt
        return cur

    def _stack_ptr_from_off(self, off_i64: str) -> str:
        p = self.t()
        self.emit_line(f"  {p} = getelementptr inbounds i8, ptr %stack, i64 {off_i64}")
        return p

    def _resolve_mem_ptr(self, ins: capstone.CsInsn, op) -> Tuple[str, Optional[int]]:
        """
        Resolve an x86 memory operand to an LLVM `ptr` value (and optional constant VA
        when the operand addresses a fixed static address).
        - GS/FS segment-prefixed memory -> DEFAULT_TEB_VA + offset
        - Stack-relative `[rsp+...]` / `[rbp+...]` -> direct GEP on `%stack` (when offset-mode)
        - Indexed read-only table `[const_ro_reg + idx*scale + disp]` -> direct GEP on `@rodata_<va>`
        - General pointer `[rcx + idx*scale + disp]` -> `inttoptr`
        """
        mem = op.mem
        base_name = ins.reg_name(mem.base).lower() if mem.base != 0 else ""
        index_name = ins.reg_name(mem.index).lower() if mem.index != 0 else ""
        has_real_index = mem.index != 0 and index_name not in ("riz", "eiz")

        # 0. Segment-prefixed access (gs:[...] / fs:[...] -> synthetic TEB at DEFAULT_TEB_VA)
        if mem.segment in (cs_x86.X86_REG_GS, cs_x86.X86_REG_FS):
            if not has_real_index and base_name in ("", "riz", "eiz"):
                const_va = (DEFAULT_TEB_VA + mem.disp) & 0xFFFFFFFFFFFFFFFF
                p = self.t()
                self.emit_line(f"  {p} = inttoptr i64 {const_va} to ptr")
                return p, const_va
            addr = self._calc_mem_addr(ins, op)
            p = self.t()
            self.emit_line(f"  {p} = inttoptr i64 {addr} to ptr")
            return p, None

        # 1. Fixed RIP-relative or absolute constant address (no index register)
        if not has_real_index and (base_name == "rip" or base_name == ""):
            const_va = ((ins.address + ins.size) if base_name == "rip" else 0) + mem.disp
            const_va &= 0xFFFFFFFFFFFFFFFF
            if self.emit_rodata_globals:
                ro = self.lifter.mem.find_ro_segment(const_va)
                if ro is not None:
                    seg_va, seg_data = ro
                    gname = self._ensure_rodata_global(seg_va, seg_data)
                    p = self.t()
                    self.emit_line(f"  {p} = getelementptr inbounds i8, ptr {gname}, i64 {const_va - seg_va}")
                    return p, const_va
            p = self.t()
            self.emit_line(f"  {p} = inttoptr i64 {const_va} to ptr")
            return p, const_va

        # 2. Stack-anchored access: base is rsp (or rbp when frame pointer linked) -> GEP on %stack
        if self._is_stack_base(base_name):
            off = self._calc_mem_addr(ins, op)
            return self._stack_ptr_from_off(off), None

        # 3. Indexed access anchored to a known read-only segment base constant (e.g. jump table!)
        if self.emit_rodata_globals and base_name in self._block_const_regs:
            c_base = self._block_const_regs[base_name]
            ro = self.lifter.mem.find_ro_segment((c_base + mem.disp) & 0xFFFFFFFFFFFFFFFF)
            if ro is not None:
                seg_va, seg_data = ro
                gname = self._ensure_rodata_global(seg_va, seg_data)
                rel_off = (c_base + mem.disp) - seg_va
                idx_expr = str(rel_off)
                if has_real_index:
                    iv, ib = self._read_reg(index_name)
                    if ib < 64:
                        zi = self.t()
                        self.emit_line(f"  {zi} = zext i{ib} {iv} to i64")
                        iv = zi
                    if mem.scale != 1:
                        sc = self.t()
                        self.emit_line(f"  {sc} = mul i64 {iv}, {mem.scale}")
                        iv = sc
                    if rel_off != 0:
                        ad = self.t()
                        self.emit_line(f"  {ad} = add i64 {iv}, {rel_off}")
                        idx_expr = ad
                    else:
                        idx_expr = iv
                p = self.t()
                self.emit_line(f"  {p} = getelementptr inbounds i8, ptr {gname}, i64 {idx_expr}")
                return p, None

        # 4. General external memory pointer
        addr = self._calc_mem_addr(ins, op)
        p = self.t()
        self.emit_line(f"  {p} = inttoptr i64 {addr} to ptr")
        return p, None

    def _read_op(self, ins: capstone.CsInsn, op, want_bits: Optional[int] = None) -> Tuple[str, int]:
        bits = want_bits or (op.size * 8)
        if op.type == cs_x86.X86_OP_REG:
            return self._read_reg(ins.reg_name(op.reg))
        if op.type == cs_x86.X86_OP_IMM:
            mask = (1 << bits) - 1
            v = op.imm & mask
            if v >= (1 << (bits - 1)):
                v -= 1 << bits
            return str(v), bits
        if op.type == cs_x86.X86_OP_MEM:
            ptr, const_va = self._resolve_mem_ptr(ins, op)
            # Constant-fold fixed loads from read-only sections directly into LLVM immediates!
            if const_va is not None and self.lifter.mem.is_readonly(const_va) and bits in (8, 16, 32, 64):
                raw = self.lifter.mem.read_bytes(const_va, bits // 8)
                if len(raw) == bits // 8:
                    fmt = {8: "<b", 16: "<h", 32: "<i", 64: "<q"}[bits]
                    return str(struct.unpack(fmt, raw)[0]), bits
            val = self.t()
            self.emit_line(f"  {val} = load i{bits}, ptr {ptr}, align 1")
            return val, bits
        raise ValueError(f"Unsupported operand type {op.type} in {ins.mnemonic} {ins.op_str}")

    def _write_op(self, ins: capstone.CsInsn, op, val: str, bits: int) -> None:
        if op.type == cs_x86.X86_OP_REG:
            self._write_reg(ins.reg_name(op.reg), val, bits)
            return
        if op.type == cs_x86.X86_OP_MEM:
            ptr, _ = self._resolve_mem_ptr(ins, op)
            self.emit_line(f"  store i{bits} {val}, ptr {ptr}, align 1")
            return
        raise ValueError(f"Cannot write to operand type {op.type}")

    # ------------------------------------------------------------------
    # Exact Flag Helpers (CF, ZF, SF, OF)
    # ------------------------------------------------------------------
    def _set_zf_sf(self, res: str, bits: int) -> None:
        zf = self.t()
        sf = self.t()
        self.emit_line(f"  {zf} = icmp eq i{bits} {res}, 0")
        self.emit_line(f"  {sf} = icmp slt i{bits} {res}, 0")
        self.emit_line(f"  store i1 {zf}, ptr %fl_zf")
        self.emit_line(f"  store i1 {sf}, ptr %fl_sf")
        # Parity flag (PF = 1 iff popcount of low 8 bits is even; DCE'd by LLVM when jp/jnp unused)
        self._intrinsic("declare i8 @llvm.ctpop.i8(i8)")
        lo8 = res
        if bits > 8:
            lo8 = self.t()
            self.emit_line(f"  {lo8} = trunc i{bits} {res} to i8")
        pc, odd, pf = self.t(), self.t(), self.t()
        self.emit_line(f"  {pc} = call i8 @llvm.ctpop.i8(i8 {lo8})")
        self.emit_line(f"  {odd} = and i8 {pc}, 1")
        self.emit_line(f"  {pf} = icmp eq i8 {odd}, 0")
        self.emit_line(f"  store i1 {pf}, ptr %fl_pf")

    def _set_logic_flags(self, res: str, bits: int) -> None:
        self._set_zf_sf(res, bits)
        self.emit_line("  store i1 false, ptr %fl_cf")
        self.emit_line("  store i1 false, ptr %fl_of")

    def _add_with_flags(self, a: str, b: str, bits: int, carry_in: Optional[str] = None, update_cf: bool = True) -> str:
        # Use LLVM overflow intrinsics for 100% exact CF & OF
        ty = f"i{bits}"
        self._intrinsic(f"declare {{{ty}, i1}} @llvm.uadd.with.overflow.{ty}({ty}, {ty})")
        self._intrinsic(f"declare {{{ty}, i1}} @llvm.sadd.with.overflow.{ty}({ty}, {ty})")
        u1 = self.t()
        s1 = self.t()
        self.emit_line(f"  {u1} = call {{{ty}, i1}} @llvm.uadd.with.overflow.{ty}({ty} {a}, {ty} {b})")
        self.emit_line(f"  {s1} = call {{{ty}, i1}} @llvm.sadd.with.overflow.{ty}({ty} {a}, {ty} {b})")
        res = self.t()
        cf = self.t()
        of = self.t()
        self.emit_line(f"  {res} = extractvalue {{{ty}, i1}} {u1}, 0")
        self.emit_line(f"  {cf} = extractvalue {{{ty}, i1}} {u1}, 1")
        self.emit_line(f"  {of} = extractvalue {{{ty}, i1}} {s1}, 1")

        if carry_in is not None:
            cin_ext = self.t()
            self.emit_line(f"  {cin_ext} = zext i1 {carry_in} to {ty}")
            u2 = self.t()
            s2 = self.t()
            self.emit_line(f"  {u2} = call {{{ty}, i1}} @llvm.uadd.with.overflow.{ty}({ty} {res}, {ty} {cin_ext})")
            self.emit_line(f"  {s2} = call {{{ty}, i1}} @llvm.sadd.with.overflow.{ty}({ty} {res}, {ty} {cin_ext})")
            res2 = self.t()
            cf2 = self.t()
            of2 = self.t()
            cf_tot = self.t()
            of_tot = self.t()
            self.emit_line(f"  {res2} = extractvalue {{{ty}, i1}} {u2}, 0")
            self.emit_line(f"  {cf2} = extractvalue {{{ty}, i1}} {u2}, 1")
            self.emit_line(f"  {of2} = extractvalue {{{ty}, i1}} {s2}, 1")
            self.emit_line(f"  {cf_tot} = or i1 {cf}, {cf2}")
            self.emit_line(f"  {of_tot} = xor i1 {of}, {of2}")
            res, cf, of = res2, cf_tot, of_tot

        self._set_zf_sf(res, bits)
        self.emit_line(f"  store i1 {of}, ptr %fl_of")
        if update_cf:
            self.emit_line(f"  store i1 {cf}, ptr %fl_cf")
        return res

    def _sub_with_flags(self, a: str, b: str, bits: int, borrow_in: Optional[str] = None, update_cf: bool = True) -> str:
        ty = f"i{bits}"
        self._intrinsic(f"declare {{{ty}, i1}} @llvm.usub.with.overflow.{ty}({ty}, {ty})")
        self._intrinsic(f"declare {{{ty}, i1}} @llvm.ssub.with.overflow.{ty}({ty}, {ty})")
        u1 = self.t()
        s1 = self.t()
        self.emit_line(f"  {u1} = call {{{ty}, i1}} @llvm.usub.with.overflow.{ty}({ty} {a}, {ty} {b})")
        self.emit_line(f"  {s1} = call {{{ty}, i1}} @llvm.ssub.with.overflow.{ty}({ty} {a}, {ty} {b})")
        res = self.t()
        cf = self.t()
        of = self.t()
        self.emit_line(f"  {res} = extractvalue {{{ty}, i1}} {u1}, 0")
        self.emit_line(f"  {cf} = extractvalue {{{ty}, i1}} {u1}, 1")
        self.emit_line(f"  {of} = extractvalue {{{ty}, i1}} {s1}, 1")

        if borrow_in is not None:
            bin_ext = self.t()
            self.emit_line(f"  {bin_ext} = zext i1 {borrow_in} to {ty}")
            u2 = self.t()
            s2 = self.t()
            self.emit_line(f"  {u2} = call {{{ty}, i1}} @llvm.usub.with.overflow.{ty}({ty} {res}, {ty} {bin_ext})")
            self.emit_line(f"  {s2} = call {{{ty}, i1}} @llvm.ssub.with.overflow.{ty}({ty} {res}, {ty} {bin_ext})")
            res2 = self.t()
            cf2 = self.t()
            of2 = self.t()
            cf_tot = self.t()
            of_tot = self.t()
            self.emit_line(f"  {res2} = extractvalue {{{ty}, i1}} {u2}, 0")
            self.emit_line(f"  {cf2} = extractvalue {{{ty}, i1}} {u2}, 1")
            self.emit_line(f"  {of2} = extractvalue {{{ty}, i1}} {s2}, 1")
            self.emit_line(f"  {cf_tot} = or i1 {cf}, {cf2}")
            self.emit_line(f"  {of_tot} = xor i1 {of}, {of2}")
            res, cf, of = res2, cf_tot, of_tot

        self._set_zf_sf(res, bits)
        self.emit_line(f"  store i1 {of}, ptr %fl_of")
        if update_cf:
            self.emit_line(f"  store i1 {cf}, ptr %fl_cf")
        return res

    def _eval_cc(self, cc: str) -> str:
        def ld(fl: str) -> str:
            v = self.t()
            self.emit_line(f"  {v} = load i1, ptr %fl_{fl}")
            return v

        def neg(v: str) -> str:
            r = self.t()
            self.emit_line(f"  {r} = xor i1 {v}, true")
            return r

        if cc == "e":
            return ld("zf")
        if cc == "ne":
            return neg(ld("zf"))
        if cc == "b":
            return ld("cf")
        if cc == "ae":
            return neg(ld("cf"))
        if cc == "be":
            c, z = ld("cf"), ld("zf")
            r = self.t()
            self.emit_line(f"  {r} = or i1 {c}, {z}")
            return r
        if cc == "a":
            c, z = ld("cf"), ld("zf")
            o = self.t()
            self.emit_line(f"  {o} = or i1 {c}, {z}")
            return neg(o)
        if cc == "s":
            return ld("sf")
        if cc == "ns":
            return neg(ld("sf"))
        if cc == "o":
            return ld("of")
        if cc == "no":
            return neg(ld("of"))
        if cc == "p":
            return ld("pf")
        if cc == "np":
            return neg(ld("pf"))
        if cc == "l":
            s, o = ld("sf"), ld("of")
            r = self.t()
            self.emit_line(f"  {r} = xor i1 {s}, {o}")
            return r
        if cc == "ge":
            s, o = ld("sf"), ld("of")
            r = self.t()
            self.emit_line(f"  {r} = icmp eq i1 {s}, {o}")
            return r
        if cc == "le":
            s, o, z = ld("sf"), ld("of"), ld("zf")
            ne = self.t()
            r = self.t()
            self.emit_line(f"  {ne} = xor i1 {s}, {o}")
            self.emit_line(f"  {r} = or i1 {z}, {ne}")
            return r
        if cc == "g":
            s, o, z = ld("sf"), ld("of"), ld("zf")
            eq = self.t()
            nz = neg(z)
            r = self.t()
            self.emit_line(f"  {eq} = icmp eq i1 {s}, {o}")
            self.emit_line(f"  {r} = and i1 {eq}, {nz}")
            return r
        raise ValueError(f"Unknown condition code: {cc}")

    # ------------------------------------------------------------------
    # Basic Block & Instruction Lowering
    # ------------------------------------------------------------------
    def _emit_block(self, bb: BasicBlock) -> None:
        self._block_const_regs.clear()
        self.emit_line(f"bb_{bb.start_va:x}:")
        terminated = False
        for ins in bb.insns:
            terminated = self._emit_insn(ins, bb)
            if terminated:
                break
        if not terminated:
            if bb.succs:
                self.emit_line(f"  br label %bb_{bb.succs[0]:x}")
            else:
                self.emit_line("  br label %bb_trap")
        self.emit_line("")

    def _pack_rflags_i64(self, include_of: bool = True) -> str:
        """Pack CF(0), reserved(1)=1, PF(2), ZF(6), SF(7), and optional OF(11) into RFLAGS i64."""
        cf, pf, zf, sf = self.t(), self.t(), self.t(), self.t()
        self.emit_line(f"  {cf} = load i1, ptr %fl_cf")
        self.emit_line(f"  {pf} = load i1, ptr %fl_pf")
        self.emit_line(f"  {zf} = load i1, ptr %fl_zf")
        self.emit_line(f"  {sf} = load i1, ptr %fl_sf")
        z_cf, z_pf, s_pf, z_zf, s_zf, z_sf, s_sf = (self.t() for _ in range(7))
        self.emit_line(f"  {z_cf} = zext i1 {cf} to i64")
        self.emit_line(f"  {z_pf} = zext i1 {pf} to i64")
        self.emit_line(f"  {s_pf} = shl i64 {z_pf}, 2")
        self.emit_line(f"  {z_zf} = zext i1 {zf} to i64")
        self.emit_line(f"  {s_zf} = shl i64 {z_zf}, 6")
        self.emit_line(f"  {z_sf} = zext i1 {sf} to i64")
        self.emit_line(f"  {s_sf} = shl i64 {z_sf}, 7")
        r1, r2, r3, r4 = self.t(), self.t(), self.t(), self.t()
        self.emit_line(f"  {r1} = or i64 {z_cf}, 2")
        self.emit_line(f"  {r2} = or i64 {r1}, {s_pf}")
        self.emit_line(f"  {r3} = or i64 {r2}, {s_zf}")
        self.emit_line(f"  {r4} = or i64 {r3}, {s_sf}")
        if not include_of:
            return r4
        of, z_of, s_of, r5 = self.t(), self.t(), self.t(), self.t()
        self.emit_line(f"  {of} = load i1, ptr %fl_of")
        self.emit_line(f"  {z_of} = zext i1 {of} to i64")
        self.emit_line(f"  {s_of} = shl i64 {z_of}, 11")
        self.emit_line(f"  {r5} = or i64 {r4}, {s_of}")
        return r5

    def _unpack_rflags_i64(self, val: str, include_of: bool = True) -> None:
        """Unpack RFLAGS/LAHF bits into %fl_cf, %fl_pf, %fl_zf, %fl_sf, and optional %fl_of."""
        for fl, bit in (("cf", 0), ("pf", 2), ("zf", 6), ("sf", 7)):
            src = val
            if bit > 0:
                sh = self.t()
                self.emit_line(f"  {sh} = lshr i64 {val}, {bit}")
                src = sh
            b = self.t()
            self.emit_line(f"  {b} = trunc i64 {src} to i1")
            self.emit_line(f"  store i1 {b}, ptr %fl_{fl}")
        if include_of:
            sh = self.t()
            b = self.t()
            self.emit_line(f"  {sh} = lshr i64 {val}, 11")
            self.emit_line(f"  {b} = trunc i64 {sh} to i1")
            self.emit_line(f"  store i1 {b}, ptr %fl_of")

    def _emit_insn(self, ins: capstone.CsInsn, bb: BasicBlock) -> bool:
        mnem = ins.mnemonic.lower()
        if mnem.startswith("lock "):
            mnem = mnem[5:].strip()
        ops = ins.operands
        self.emit_line(f"  ; 0x{ins.address:x}: {ins.mnemonic} {ins.op_str}")

        # --- NOPs, hints & direction-flag no-ops ---
        if mnem in ("nop", "endbr64", "endbr32", "pause", "clflush", "prefetcht0", "prefetchnta", "cld", "std", "lfence", "sfence", "mfence"):
            return False

        # --- Terminators ---
        if mnem in ("ret", "retn"):
            rv, _ = self._read_reg("rax")
            self.emit_line(f"  ret i64 {rv}")
            return True

        if mnem in ("ud2", "hlt", "int3") or (
            mnem == "int" and ops and ops[0].type == cs_x86.X86_OP_IMM and (ops[0].imm & 0xFF) == 0x29
        ):
            self.emit_line("  br label %bb_trap")
            return True

        if mnem == "jmp":
            op0 = ops[0]
            if op0.type == cs_x86.X86_OP_IMM:
                tgt = op0.imm & 0xFFFFFFFFFFFFFFFF
                if tgt in self.blocks:
                    self.emit_line(f"  br label %bb_{tgt:x}")
                else:
                    self.emit_line("  br label %bb_trap")
                return True
            # Indirect jump resolved via CFG switch targets
            tgts = [t for t in bb.indirect_targets if t in self.blocks]
            if len(tgts) == 1:
                self.emit_line(f"  br label %bb_{tgts[0]:x}")
                return True
            if len(tgts) > 1:
                tval, _ = self._read_op(ins, op0, 64)
                cases = " ".join(f"i64 {tv}, label %bb_{tv:x}" for tv in tgts)
                self.emit_line(f"  switch i64 {tval}, label %bb_trap [ {cases} ]")
                return True
            self._record_unsupported(ins.address, "unresolved_indirect", f"{ins.mnemonic} {ins.op_str}")
            self.emit_line("  br label %bb_trap")
            return True

        if mnem in JCC_MAP:
            cond = self._eval_cc(JCC_MAP[mnem])
            tgt = ops[0].imm & 0xFFFFFFFFFFFFFFFF
            nxt = ins.address + ins.size
            t_lbl = f"bb_{tgt:x}" if tgt in self.blocks else "bb_trap"
            f_lbl = f"bb_{nxt:x}" if nxt in self.blocks else "bb_trap"
            self.emit_line(f"  br i1 {cond}, label %{t_lbl}, label %{f_lbl}")
            return True

        # --- Calls ---
        if mnem == "call":
            # Direct self-recursion (`call <entry_va>` or leading pure `jmp` thunk target):
            # emit recursive call to `@<func_name>` rather than an external `@sub_<va>` symbol
            # (eliminates false `delegates_to_original`!).
            if (
                ins.operands
                and ins.operands[0].type == cs_x86.X86_OP_IMM
                and (int(ins.operands[0].imm) & 0xFFFFFFFFFFFFFFFF) in self.self_entry_aliases
            ):
                abi_regs = self._abi_arg_regs()
                n_self_args = max(len(abi_regs), self.lifter.entry_arg_count)
                call_args = []
                for idx in range(n_self_args):
                    if idx < len(abi_regs):
                        v, _ = self._read_reg(abi_regs[idx])
                        call_args.append(f"i64 {v}")
                    else:
                        slot = idx - len(abi_regs)
                        stack_base_off = 0x20 if self.lifter.abi == "win64" else 0x0
                        rsp_v, _ = self._read_reg("rsp")
                        ao = self.t()
                        self.emit_line(f"  {ao} = add i64 {rsp_v}, {stack_base_off + slot * 8}")
                        ap = self._stack_ptr_from_off(ao)
                        av = self.t()
                        self.emit_line(f"  {av} = load i64, ptr {ap}, align 1")
                        call_args.append(f"i64 {av}")
                rv = self.t()
                self.emit_line(f"  {rv} = call i64 @{self.func_name}({', '.join(call_args)})")
                self._write_reg("rax", rv, 64)
                return False
            spec = self._resolve_call_spec(ins)
            if spec is not None:
                # Windows x64 `__chkstk` / `_chkstk` / `___chkstk_ms` is a pure stack-guard
                # page-probing prologue helper that reads the frame size from `RAX` and
                # preserves `RAX`, `RSP`, and all other registers/flags. In lifted LLVM IR
                # the local frame is already allocated via `%stack = alloca [...]` (and
                # `compile_ll_to_coff_obj` injects `"no-stack-arg-probe"`), so emitting a
                # 0-arg `call @__chkstk()` would either drop `RAX` (corrupting `sub rsp, rax`)
                # or invoke a real `__chkstk` with garbage in `RAX`. Elide it cleanly.
                if spec.name.lower() in ("__chkstk", "_chkstk", "___chkstk_ms"):
                    return False
                self.decl_externs[spec.name] = spec
                abi_regs = self._abi_arg_regs()
                call_args = []
                for idx in range(spec.num_args):
                    if idx < len(abi_regs):
                        v, _ = self._read_reg(abi_regs[idx])
                        call_args.append(f"i64 {v}")
                    else:
                        slot = idx - len(abi_regs)
                        stack_base_off = 0x20 if self.lifter.abi == "win64" else 0x0
                        rsp_v, _ = self._read_reg("rsp")
                        ao = self.t()
                        self.emit_line(f"  {ao} = add i64 {rsp_v}, {stack_base_off + slot * 8}")
                        ap = self._stack_ptr_from_off(ao)
                        av = self.t()
                        self.emit_line(f"  {av} = load i64, ptr {ap}, align 1")
                        call_args.append(f"i64 {av}")
                rv = self.t()
                self.emit_line(f"  {rv} = call i64 @{spec.name}({', '.join(call_args)})")
                if spec.returns_value:
                    self._write_reg("rax", rv, 64)
                return False
            self._record_unsupported(ins.address, "unmapped_call", ins.op_str)
            return False

        # --- Carry flag helpers & stack frame teardown ---
        if mnem == "stc":
            self.emit_line("  store i1 true, ptr %fl_cf")
            return False

        if mnem == "clc":
            self.emit_line("  store i1 false, ptr %fl_cf")
            return False

        if mnem == "cmc":
            oc, nc = self.t(), self.t()
            self.emit_line(f"  {oc} = load i1, ptr %fl_cf")
            self.emit_line(f"  {nc} = xor i1 {oc}, true")
            self.emit_line(f"  store i1 {nc}, ptr %fl_cf")
            return False

        if mnem == "leave":
            bp, _ = self._read_reg("rbp")
            self._write_reg("rsp", bp, 64)
            p = self._stack_ptr_from_off(bp)
            saved_bp = self.t()
            self.emit_line(f"  {saved_bp} = load i64, ptr {p}, align 1")
            nrsp = self.t()
            self.emit_line(f"  {nrsp} = add i64 {bp}, 8")
            self._write_reg("rsp", nrsp, 64)
            self._write_reg("rbp", saved_bp, 64)
            return False

        # --- RFLAGS stack/register ops & CPUID / RDTSC ---
        if mnem in ("pushfq", "pushf"):
            rf = self._pack_rflags_i64(include_of=True)
            rsp, _ = self._read_reg("rsp")
            nrsp = self.t()
            self.emit_line(f"  {nrsp} = sub i64 {rsp}, 8")
            self._write_reg("rsp", nrsp, 64)
            p = self._rsp_mem_ptr(nrsp)
            self.emit_line(f"  store i64 {rf}, ptr {p}, align 1")
            return False

        if mnem in ("popfq", "popf"):
            rsp, _ = self._read_reg("rsp")
            p = self._rsp_mem_ptr(rsp)
            val = self.t()
            self.emit_line(f"  {val} = load i64, ptr {p}, align 1")
            nrsp = self.t()
            self.emit_line(f"  {nrsp} = add i64 {rsp}, 8")
            self._write_reg("rsp", nrsp, 64)
            self._unpack_rflags_i64(val, include_of=True)
            return False

        if mnem == "lahf":
            rf = self._pack_rflags_i64(include_of=False)
            b8 = self.t()
            self.emit_line(f"  {b8} = trunc i64 {rf} to i8")
            self._write_reg("ah", b8, 8)
            return False

        if mnem == "sahf":
            ah, _ = self._read_reg("ah")
            z64 = self.t()
            self.emit_line(f"  {z64} = zext i8 {ah} to i64")
            self._unpack_rflags_i64(z64, include_of=False)
            return False

        if mnem == "cpuid":
            if self._cpuid_override is not None:
                ea, eb, ec, ed = self._cpuid_override
                self._write_reg("eax", str(ea & 0xFFFFFFFF), 32)
                self._write_reg("ebx", str(eb & 0xFFFFFFFF), 32)
                self._write_reg("ecx", str(ec & 0xFFFFFFFF), 32)
                self._write_reg("edx", str(ed & 0xFFFFFFFF), 32)
            else:
                # Deterministic Unicorn x86-64 default CPUID leaves (0 & 1)
                leaf, _ = self._read_reg("eax")
                is1 = self.t()
                self.emit_line(f"  {is1} = icmp eq i32 {leaf}, 1")
                ra, rb, rc, rd = self.t(), self.t(), self.t(), self.t()
                self.emit_line(f"  {ra} = select i1 {is1}, i32 198340, i32 13")
                self.emit_line(f"  {rb} = select i1 {is1}, i32 2048, i32 1970169159")
                self.emit_line(f"  {rc} = select i1 {is1}, i32 -824696317, i32 1818588270")
                self.emit_line(f"  {rd} = select i1 {is1}, i32 126614525, i32 1231384169")
                self._write_reg("eax", ra, 32)
                self._write_reg("ebx", rb, 32)
                self._write_reg("ecx", rc, 32)
                self._write_reg("edx", rd, 32)
            return False

        if mnem in ("rdtsc", "rdtscp"):
            if self._rdtsc_override is not None:
                ea, ed = self._rdtsc_override
                self._write_reg("eax", str(ea & 0xFFFFFFFF), 32)
                self._write_reg("edx", str(ed & 0xFFFFFFFF), 32)
            else:
                self._write_reg("eax", "1", 32)
                self._write_reg("edx", "0", 32)
            if mnem == "rdtscp":
                self._write_reg("ecx", "0", 32)
            return False

        if mnem in ("rep movsb", "rep movsq", "rep stosb", "rep stosd", "rep stosq"):
            cnt, _ = self._read_reg("rcx")
            dst, _ = self._read_reg("rdi")
            if "movs" in mnem:
                elem = 8 if mnem.endswith("q") else 1
                src, _ = self._read_reg("rsi")
                nbytes = cnt
                if elem > 1:
                    nbytes = self.t()
                    self.emit_line(f"  {nbytes} = mul i64 {cnt}, {elem}")
                dp, sp = self.t(), self.t()
                self.emit_line(f"  {dp} = inttoptr i64 {dst} to ptr")
                self.emit_line(f"  {sp} = inttoptr i64 {src} to ptr")
                self._intrinsic("declare void @llvm.memmove.p0.p0.i64(ptr nocapture writeonly, ptr nocapture readonly, i64, i1 immarg)")
                self.emit_line(f"  call void @llvm.memmove.p0.p0.i64(ptr align 1 {dp}, ptr align 1 {sp}, i64 {nbytes}, i1 false)")
                nd, ns = self.t(), self.t()
                self.emit_line(f"  {nd} = add i64 {dst}, {nbytes}")
                self.emit_line(f"  {ns} = add i64 {src}, {nbytes}")
                self._write_reg("rdi", nd, 64)
                self._write_reg("rsi", ns, 64)
                self._write_reg("rcx", "0", 64)
                return False
            else:
                elem = 8 if mnem.endswith("q") else (4 if mnem.endswith("d") else 1)
                nbytes = cnt
                if elem > 1:
                    nbytes = self.t()
                    self.emit_line(f"  {nbytes} = mul i64 {cnt}, {elem}")
                al, _ = self._read_reg("al")
                dp = self.t()
                self.emit_line(f"  {dp} = inttoptr i64 {dst} to ptr")
                self._intrinsic("declare void @llvm.memset.p0.i64(ptr nocapture writeonly, i8, i64, i1 immarg)")
                self.emit_line(f"  call void @llvm.memset.p0.i64(ptr align 1 {dp}, i8 {al}, i64 {nbytes}, i1 false)")
                nd = self.t()
                self.emit_line(f"  {nd} = add i64 {dst}, {nbytes}")
                self._write_reg("rdi", nd, 64)
                self._write_reg("rcx", "0", 64)
                return False

        # --- Stack push / pop (supports 64-bit and 16-bit operand-size override e.g. `push/pop si`) ---
        if mnem == "push":
            op_bytes = 2 if (ops[0].type != cs_x86.X86_OP_IMM and ops[0].size == 2) else 8
            op_bits = op_bytes * 8
            val, bits = self._read_op(ins, ops[0], op_bits)
            if bits < op_bits:
                se = self.t()
                self.emit_line(f"  {se} = sext i{bits} {val} to i{op_bits}")
                val = se
            if op_bits == 64 and not self.rsp_is_ptr and ops[0].type == cs_x86.X86_OP_REG and self._is_stack_base(ins.reg_name(ops[0].reg).lower()):
                sp = self._stack_ptr_from_off(val)
                real_addr = self.t()
                self.emit_line(f"  {real_addr} = ptrtoint ptr {sp} to i64")
                val = real_addr
            rsp, _ = self._read_reg("rsp")
            nrsp = self.t()
            self.emit_line(f"  {nrsp} = sub i64 {rsp}, {op_bytes}")
            self._write_reg("rsp", nrsp, 64)
            p = self._rsp_mem_ptr(nrsp)
            self.emit_line(f"  store i{op_bits} {val}, ptr {p}, align 1")
            return False

        if mnem == "pop":
            op_bytes = 2 if ops[0].size == 2 else 8
            op_bits = op_bytes * 8
            rsp, _ = self._read_reg("rsp")
            p = self._rsp_mem_ptr(rsp)
            val = self.t()
            self.emit_line(f"  {val} = load i{op_bits}, ptr {p}, align 1")
            nrsp = self.t()
            self.emit_line(f"  {nrsp} = add i64 {rsp}, {op_bytes}")
            self._write_reg("rsp", nrsp, 64)
            if op_bits == 64 and not self.rsp_is_ptr and ops[0].type == cs_x86.X86_OP_REG and self._is_stack_base(ins.reg_name(ops[0].reg).lower()):
                sbase, off_val = self.t(), self.t()
                self.emit_line(f"  {sbase} = ptrtoint ptr %stack to i64")
                self.emit_line(f"  {off_val} = sub i64 {val}, {sbase}")
                val = off_val
            self._write_op(ins, ops[0], val, op_bits)
            return False

        # --- Data movement & sign/zero extension ---
        if mnem in ("mov", "movabs"):
            dst_bits = ops[0].size * 8
            val, src_bits = self._read_op(ins, ops[1], dst_bits)
            if src_bits != dst_bits:
                val = self._coerce_int(val, src_bits, dst_bits, signed=True)
            # Keep %reg_rsp (and frame-linked %reg_rbp) as %stack byte offsets for SROA,
            # while seamlessly converting stack pointers copied to/from other registers or memory!
            if dst_bits == 64 and src_bits == 64:
                src_is_stk = ops[1].type == cs_x86.X86_OP_REG and self._is_stack_base(ins.reg_name(ops[1].reg).lower())
                dst_is_stk = ops[0].type == cs_x86.X86_OP_REG and self._is_stack_base(ins.reg_name(ops[0].reg).lower())
                if src_is_stk and not dst_is_stk:
                    sp = self._stack_ptr_from_off(val)
                    real_addr = self.t()
                    self.emit_line(f"  {real_addr} = ptrtoint ptr {sp} to i64")
                    val = real_addr
                elif dst_is_stk and not src_is_stk:
                    sbase = self.t()
                    off_val = self.t()
                    self.emit_line(f"  {sbase} = ptrtoint ptr %stack to i64")
                    self.emit_line(f"  {off_val} = sub i64 {val}, {sbase}")
                    val = off_val
            self._write_op(ins, ops[0], val, dst_bits)
            if ops[0].type == cs_x86.X86_OP_REG and ops[1].type == cs_x86.X86_OP_IMM:
                dst_parent = REG_MAP.get(ins.reg_name(ops[0].reg).lower(), ("", 0, 0))[0]
                if dst_parent:
                    self._block_const_regs[dst_parent] = ops[1].imm & 0xFFFFFFFFFFFFFFFF
            return False

        if mnem == "movzx":
            dst_bits = ops[0].size * 8
            src_bits = ops[1].size * 8
            val, _ = self._read_op(ins, ops[1], src_bits)
            ext = self.t()
            self.emit_line(f"  {ext} = zext i{src_bits} {val} to i{dst_bits}")
            self._write_op(ins, ops[0], ext, dst_bits)
            return False

        if mnem in ("movsx", "movsxd"):
            dst_bits = ops[0].size * 8
            src_bits = ops[1].size * 8
            val, _ = self._read_op(ins, ops[1], src_bits)
            if src_bits == dst_bits:
                ext = val
            else:
                ext = self.t()
                self.emit_line(f"  {ext} = sext i{src_bits} {val} to i{dst_bits}")
            self._write_op(ins, ops[0], ext, dst_bits)
            return False

        if mnem == "lea":
            dst_bits = ops[0].size * 8
            mem = ops[1].mem
            base_name = ins.reg_name(mem.base).lower() if mem.base != 0 else ""
            dst_name = ins.reg_name(ops[0].reg).lower() if ops[0].type == cs_x86.X86_OP_REG else ""
            addr = self._calc_mem_addr(ins, ops[1])
            # If lea takes the address of a stack local into a non-stack register, convert stack offset -> real ptrtoint!
            if self._is_stack_base(base_name) and not self._is_stack_base(dst_name):
                sp = self._stack_ptr_from_off(addr)
                real_addr = self.t()
                self.emit_line(f"  {real_addr} = ptrtoint ptr {sp} to i64")
                addr = real_addr
            if dst_bits < 64:
                tr = self.t()
                self.emit_line(f"  {tr} = trunc i64 {addr} to i{dst_bits}")
                addr = tr
            self._write_op(ins, ops[0], addr, dst_bits)
            # Record RIP-relative or absolute constant addresses so indexed PIC jump-table
            # loads `[rax + rcx*4]` fold cleanly onto `@rodata_<va>` globals!
            if ops[0].type == cs_x86.X86_OP_REG and dst_bits == 64 and mem.index == 0 and base_name in ("rip", ""):
                dst_parent = REG_MAP.get(dst_name, ("", 0, 0))[0]
                if dst_parent:
                    cva = (((ins.address + ins.size) if base_name == "rip" else 0) + mem.disp) & 0xFFFFFFFFFFFFFFFF
                    self._block_const_regs[dst_parent] = cva
            return False

        if mnem == "xadd":
            bits = ops[0].size * 8
            # Resolve destination memory pointer BEFORE modifying ops[1], since
            # ops[0]'s address may reference ops[1] (e.g. `xadd [rsp + r10*2 - disp], r10d`)!
            dst_ptr = self._resolve_mem_ptr(ins, ops[0])[0] if ops[0].type == cs_x86.X86_OP_MEM else None
            if dst_ptr is not None:
                a = self.t()
                self.emit_line(f"  {a} = load i{bits}, ptr {dst_ptr}, align 1")
            else:
                a, _ = self._read_op(ins, ops[0], bits)
            b, _ = self._read_op(ins, ops[1], bits)
            res = self._add_with_flags(a, b, bits)
            self._write_op(ins, ops[1], a, bits)
            if dst_ptr is not None:
                self.emit_line(f"  store i{bits} {res}, ptr {dst_ptr}, align 1")
            else:
                self._write_op(ins, ops[0], res, bits)
            return False

        if mnem == "cmpxchg":
            bits = ops[0].size * 8
            a_reg = {8: "al", 16: "ax", 32: "eax", 64: "rax"}[bits]
            dst_ptr = self._resolve_mem_ptr(ins, ops[0])[0] if ops[0].type == cs_x86.X86_OP_MEM else None
            acc, _ = self._read_reg(a_reg)
            if dst_ptr is not None:
                dst_v = self.t()
                self.emit_line(f"  {dst_v} = load i{bits}, ptr {dst_ptr}, align 1")
            else:
                dst_v, _ = self._read_op(ins, ops[0], bits)
            src_v, _ = self._read_op(ins, ops[1], bits)
            self._sub_with_flags(acc, dst_v, bits)
            eq = self.t()
            new_dst, new_acc = self.t(), self.t()
            self.emit_line(f"  {eq} = icmp eq i{bits} {acc}, {dst_v}")
            self.emit_line(f"  {new_dst} = select i1 {eq}, i{bits} {src_v}, i{bits} {dst_v}")
            self.emit_line(f"  {new_acc} = select i1 {eq}, i{bits} {acc}, i{bits} {dst_v}")
            if dst_ptr is not None:
                self.emit_line(f"  store i{bits} {new_dst}, ptr {dst_ptr}, align 1")
            else:
                self._write_op(ins, ops[0], new_dst, bits)
            self._write_reg(a_reg, new_acc, bits)
            return False

        # --- Basic 128-bit XMM integer moves & bitwise ops (common in Clang -O1/-O2 struct/array init) ---
        if mnem in ("movups", "movaps", "movdqu", "movdqa"):
            v = self._read_xmm_op(ins, ops[1])
            self._write_xmm_op(ins, ops[0], v)
            return False

        if mnem in ("pxor", "por", "pand", "xorps", "xorpd", "orps", "orpd", "andps", "andpd"):
            a = self._read_xmm_op(ins, ops[0])
            b = self._read_xmm_op(ins, ops[1])
            lop = "xor" if mnem in ("pxor", "xorps", "xorpd") else ("or" if mnem in ("por", "orps", "orpd") else "and")
            r = self.t()
            self.emit_line(f"  {r} = {lop} i128 {a}, {b}")
            self._write_xmm_op(ins, ops[0], r)
            return False

        if mnem in ("movq", "movd", "movsd", "movss"):
            if mnem == "movsd" and not ops:
                # String instruction `movsd` (handled elsewhere if ever needed)
                self._record_unsupported(ins.address, "unsupported_mnemonic", f"{ins.mnemonic} {ins.op_str}")
                return False
            lane_bits = 64 if mnem in ("movq", "movsd") else 32
            op0_xmm = ops[0].type == cs_x86.X86_OP_REG and ins.reg_name(ops[0].reg).lower() in XMM_REGS
            op1_xmm = ops[1].type == cs_x86.X86_OP_REG and ins.reg_name(ops[1].reg).lower() in XMM_REGS
            if op0_xmm and not op1_xmm:
                sv, _ = self._read_op(ins, ops[1], lane_bits)
                zv = self.t()
                self.emit_line(f"  {zv} = zext i{lane_bits} {sv} to i128")
                self._write_xmm_op(ins, ops[0], zv)
                return False
            if op1_xmm and not op0_xmm:
                xv = self._read_xmm_op(ins, ops[1])
                tv = self.t()
                self.emit_line(f"  {tv} = trunc i128 {xv} to i{lane_bits}")
                self._write_op(ins, ops[0], tv, lane_bits)
                return False
            if op0_xmm and op1_xmm:
                xv = self._read_xmm_op(ins, ops[1])
                lo = self.t()
                zv = self.t()
                self.emit_line(f"  {lo} = trunc i128 {xv} to i{lane_bits}")
                self.emit_line(f"  {zv} = zext i{lane_bits} {lo} to i128")
                if mnem in ("movss", "movsd"):
                    # Scalar reg<-reg preserves upper bits of destination XMM register
                    old = self._read_xmm_op(ins, ops[0])
                    hi_mask = ((1 << 128) - 1) ^ ((1 << lane_bits) - 1)
                    keep = self.t()
                    merged = self.t()
                    self.emit_line(f"  {keep} = and i128 {old}, {hi_mask}")
                    self.emit_line(f"  {merged} = or i128 {keep}, {zv}")
                    self._write_xmm_op(ins, ops[0], merged)
                else:
                    self._write_xmm_op(ins, ops[0], zv)
                return False

        if mnem == "xchg":
            bits = ops[0].size * 8
            # Resolve memory operand pointer(s) BEFORE writing either operand!
            p0 = self._resolve_mem_ptr(ins, ops[0])[0] if ops[0].type == cs_x86.X86_OP_MEM else None
            p1 = self._resolve_mem_ptr(ins, ops[1])[0] if ops[1].type == cs_x86.X86_OP_MEM else None
            if p0 is not None:
                a = self.t()
                self.emit_line(f"  {a} = load i{bits}, ptr {p0}, align 1")
            else:
                a, _ = self._read_op(ins, ops[0], bits)
            if p1 is not None:
                b = self.t()
                self.emit_line(f"  {b} = load i{bits}, ptr {p1}, align 1")
            else:
                b, _ = self._read_op(ins, ops[1], bits)
            if p0 is not None:
                self.emit_line(f"  store i{bits} {b}, ptr {p0}, align 1")
            else:
                self._write_op(ins, ops[0], b, bits)
            if p1 is not None:
                self.emit_line(f"  store i{bits} {a}, ptr {p1}, align 1")
            else:
                self._write_op(ins, ops[1], a, bits)
            return False

        if mnem == "cdqe":
            a, _ = self._read_reg("eax")
            s = self.t()
            self.emit_line(f"  {s} = sext i32 {a} to i64")
            self._write_reg("rax", s, 64)
            return False

        if mnem == "cwde":
            a, _ = self._read_reg("ax")
            s = self.t()
            self.emit_line(f"  {s} = sext i16 {a} to i32")
            self._write_reg("eax", s, 32)
            return False

        if mnem == "cbw":
            a, _ = self._read_reg("al")
            s = self.t()
            self.emit_line(f"  {s} = sext i8 {a} to i16")
            self._write_reg("ax", s, 16)
            return False

        if mnem == "cwd":
            a, _ = self._read_reg("ax")
            s = self.t()
            self.emit_line(f"  {s} = ashr i16 {a}, 15")
            self._write_reg("dx", s, 16)
            return False

        if mnem == "cdq":
            a, _ = self._read_reg("eax")
            s = self.t()
            self.emit_line(f"  {s} = ashr i32 {a}, 31")
            self._write_reg("edx", s, 32)
            return False

        if mnem == "cqo":
            a, _ = self._read_reg("rax")
            s = self.t()
            self.emit_line(f"  {s} = ashr i64 {a}, 63")
            self._write_reg("rdx", s, 64)
            return False

        if mnem == "bswap":
            bits = ops[0].size * 8
            ty = f"i{bits}"
            self._intrinsic(f"declare {ty} @llvm.bswap.{ty}({ty})")
            v, _ = self._read_op(ins, ops[0], bits)
            r = self.t()
            self.emit_line(f"  {r} = call {ty} @llvm.bswap.{ty}({ty} {v})")
            self._write_op(ins, ops[0], r, bits)
            return False

        if mnem in CMOV_MAP:
            bits = ops[0].size * 8
            cond = self._eval_cc(CMOV_MAP[mnem])
            old_v, _ = self._read_op(ins, ops[0], bits)
            new_v, _ = self._read_op(ins, ops[1], bits)
            sel = self.t()
            self.emit_line(f"  {sel} = select i1 {cond}, i{bits} {new_v}, i{bits} {old_v}")
            # Note: on x86-64, 32-bit CMOVcc ALWAYS zero-extends even if cond is false!
            self._write_op(ins, ops[0], sel, bits)
            return False

        if mnem in SETCC_MAP:
            cond = self._eval_cc(SETCC_MAP[mnem])
            b8 = self.t()
            self.emit_line(f"  {b8} = zext i1 {cond} to i8")
            self._write_op(ins, ops[0], b8, 8)
            return False

        # --- Arithmetic & Bitwise ---
        if mnem in ("add", "adc"):
            bits = ops[0].size * 8
            a, _ = self._read_op(ins, ops[0], bits)
            b, _ = self._read_op(ins, ops[1], bits)
            cin = None
            if mnem == "adc":
                cin = self.t()
                self.emit_line(f"  {cin} = load i1, ptr %fl_cf")
            res = self._add_with_flags(a, b, bits, carry_in=cin)
            self._write_op(ins, ops[0], res, bits)
            return False

        if mnem in ("sub", "sbb", "cmp"):
            bits = ops[0].size * 8
            a, _ = self._read_op(ins, ops[0], bits)
            b, _ = self._read_op(ins, ops[1], bits)
            bin_fl = None
            if mnem == "sbb":
                bin_fl = self.t()
                self.emit_line(f"  {bin_fl} = load i1, ptr %fl_cf")
            res = self._sub_with_flags(a, b, bits, borrow_in=bin_fl)
            if mnem != "cmp":
                self._write_op(ins, ops[0], res, bits)
            return False

        if mnem == "inc":
            bits = ops[0].size * 8
            a, _ = self._read_op(ins, ops[0], bits)
            res = self._add_with_flags(a, "1", bits, update_cf=False)
            self._write_op(ins, ops[0], res, bits)
            return False

        if mnem == "dec":
            bits = ops[0].size * 8
            a, _ = self._read_op(ins, ops[0], bits)
            res = self._sub_with_flags(a, "1", bits, update_cf=False)
            self._write_op(ins, ops[0], res, bits)
            return False

        if mnem == "neg":
            bits = ops[0].size * 8
            a, _ = self._read_op(ins, ops[0], bits)
            res = self._sub_with_flags("0", a, bits, update_cf=True)
            self._write_op(ins, ops[0], res, bits)
            return False

        if mnem == "not":
            bits = ops[0].size * 8
            a, _ = self._read_op(ins, ops[0], bits)
            res = self.t()
            self.emit_line(f"  {res} = xor i{bits} {a}, -1")
            self._write_op(ins, ops[0], res, bits)
            return False

        if mnem in ("and", "or", "xor", "test"):
            bits = ops[0].size * 8
            a, _ = self._read_op(ins, ops[0], bits)
            b, _ = self._read_op(ins, ops[1], bits)
            llvm_op = "and" if mnem == "test" else mnem
            res = self.t()
            self.emit_line(f"  {res} = {llvm_op} i{bits} {a}, {b}")
            self._set_logic_flags(res, bits)
            if mnem != "test":
                self._write_op(ins, ops[0], res, bits)
            return False

        # --- Multiply / Divide ---
        if mnem == "imul":
            if len(ops) == 1:
                bits = ops[0].size * 8
                src, _ = self._read_op(ins, ops[0], bits)
                a_reg = {8: "al", 16: "ax", 32: "eax", 64: "rax"}[bits]
                d_reg = {8: "ah", 16: "dx", 32: "edx", 64: "rdx"}[bits]
                a, _ = self._read_reg(a_reg)
                w2 = bits * 2
                ae, be = self.t(), self.t()
                self.emit_line(f"  {ae} = sext i{bits} {a} to i{w2}")
                self.emit_line(f"  {be} = sext i{bits} {src} to i{w2}")
                prod = self.t()
                self.emit_line(f"  {prod} = mul i{w2} {ae}, {be}")
                lo, hi_sh, hi = self.t(), self.t(), self.t()
                self.emit_line(f"  {lo} = trunc i{w2} {prod} to i{bits}")
                self.emit_line(f"  {hi_sh} = lshr i{w2} {prod}, {bits}")
                self.emit_line(f"  {hi} = trunc i{w2} {hi_sh} to i{bits}")
                self._write_reg(a_reg, lo, bits)
                self._write_reg(d_reg, hi, bits)
                lo_se = self.t()
                ov = self.t()
                self.emit_line(f"  {lo_se} = sext i{bits} {lo} to i{w2}")
                self.emit_line(f"  {ov} = icmp ne i{w2} {prod}, {lo_se}")
                self.emit_line(f"  store i1 {ov}, ptr %fl_cf")
                self.emit_line(f"  store i1 {ov}, ptr %fl_of")
                return False
            bits = ops[0].size * 8
            if len(ops) == 2:
                a, _ = self._read_op(ins, ops[0], bits)
                b, _ = self._read_op(ins, ops[1], bits)
            else:
                a, _ = self._read_op(ins, ops[1], bits)
                b, _ = self._read_op(ins, ops[2], bits)
            ty = f"i{bits}"
            self._intrinsic(f"declare {{{ty}, i1}} @llvm.smul.with.overflow.{ty}({ty}, {ty})")
            r_pair = self.t()
            res = self.t()
            ov = self.t()
            self.emit_line(f"  {r_pair} = call {{{ty}, i1}} @llvm.smul.with.overflow.{ty}({ty} {a}, {ty} {b})")
            self.emit_line(f"  {res} = extractvalue {{{ty}, i1}} {r_pair}, 0")
            self.emit_line(f"  {ov} = extractvalue {{{ty}, i1}} {r_pair}, 1")
            self.emit_line(f"  store i1 {ov}, ptr %fl_cf")
            self.emit_line(f"  store i1 {ov}, ptr %fl_of")
            self._write_op(ins, ops[0], res, bits)
            return False

        if mnem == "mul":
            bits = ops[0].size * 8
            src, _ = self._read_op(ins, ops[0], bits)
            a_reg = {8: "al", 16: "ax", 32: "eax", 64: "rax"}[bits]
            d_reg = {8: "ah", 16: "dx", 32: "edx", 64: "rdx"}[bits]
            a, _ = self._read_reg(a_reg)
            w2 = bits * 2
            ae, be = self.t(), self.t()
            self.emit_line(f"  {ae} = zext i{bits} {a} to i{w2}")
            self.emit_line(f"  {be} = zext i{bits} {src} to i{w2}")
            prod = self.t()
            self.emit_line(f"  {prod} = mul i{w2} {ae}, {be}")
            lo, hi_sh, hi = self.t(), self.t(), self.t()
            self.emit_line(f"  {lo} = trunc i{w2} {prod} to i{bits}")
            self.emit_line(f"  {hi_sh} = lshr i{w2} {prod}, {bits}")
            self.emit_line(f"  {hi} = trunc i{w2} {hi_sh} to i{bits}")
            self._write_reg(a_reg, lo, bits)
            self._write_reg(d_reg, hi, bits)
            ov = self.t()
            self.emit_line(f"  {ov} = icmp ne i{bits} {hi}, 0")
            self.emit_line(f"  store i1 {ov}, ptr %fl_cf")
            self.emit_line(f"  store i1 {ov}, ptr %fl_of")
            return False

        if mnem in ("div", "idiv"):
            bits = ops[0].size * 8
            divisor, _ = self._read_op(ins, ops[0], bits)
            a_reg = {8: "al", 16: "ax", 32: "eax", 64: "rax"}[bits]
            d_reg = {8: "ah", 16: "dx", 32: "edx", 64: "rdx"}[bits]
            lo, _ = self._read_reg(a_reg)
            hi, _ = self._read_reg(d_reg)
            w2 = bits * 2
            hi_e, hi_s, lo_e, num = self.t(), self.t(), self.t(), self.t()
            self.emit_line(f"  {hi_e} = zext i{bits} {hi} to i{w2}")
            self.emit_line(f"  {hi_s} = shl i{w2} {hi_e}, {bits}")
            self.emit_line(f"  {lo_e} = zext i{bits} {lo} to i{w2}")
            self.emit_line(f"  {num} = or i{w2} {hi_s}, {lo_e}")
            den = self.t()
            ext_op = "sext" if mnem == "idiv" else "zext"
            div_op = "sdiv" if mnem == "idiv" else "udiv"
            rem_op = "srem" if mnem == "idiv" else "urem"
            self.emit_line(f"  {den} = {ext_op} i{bits} {divisor} to i{w2}")
            q2, r2, q, r = self.t(), self.t(), self.t(), self.t()
            self.emit_line(f"  {q2} = {div_op} i{w2} {num}, {den}")
            self.emit_line(f"  {r2} = {rem_op} i{w2} {num}, {den}")
            self.emit_line(f"  {q} = trunc i{w2} {q2} to i{bits}")
            self.emit_line(f"  {r} = trunc i{w2} {r2} to i{bits}")
            self._write_reg(a_reg, q, bits)
            self._write_reg(d_reg, r, bits)
            return False

        # --- Rotate-through-carry (`rcl` / `rcr`) & Double-precision shifts (`shld` / `shrd`) ---
        if mnem in ("rcl", "rcr"):
            bits = ops[0].size * 8
            a, _ = self._read_op(ins, ops[0], bits)
            if len(ops) == 1:
                cnt_raw, cnt_bits = "1", bits
            else:
                cnt_raw, cnt_bits = self._read_op(ins, ops[1], ops[1].size * 8)
            cnt = self._coerce_int(cnt_raw, cnt_bits, bits, signed=False)
            arch_mask = 63 if bits == 64 else 31
            mcnt = self.t()
            self.emit_line(f"  {mcnt} = and i{bits} {cnt}, {arch_mask}")
            w1 = bits + 1
            ty1 = f"i{w1}"
            cf_old = self.t()
            self.emit_line(f"  {cf_old} = load i1, ptr %fl_cf")
            a_ext, cf_ext, cf_hi, packed = self.t(), self.t(), self.t(), self.t()
            self.emit_line(f"  {a_ext} = zext i{bits} {a} to {ty1}")
            self.emit_line(f"  {cf_ext} = zext i1 {cf_old} to {ty1}")
            self.emit_line(f"  {cf_hi} = shl {ty1} {cf_ext}, {bits}")
            self.emit_line(f"  {packed} = or {ty1} {a_ext}, {cf_hi}")
            mc_ext, c_mod, is_z, inv_c, safe_inv = (self.t() for _ in range(5))
            self.emit_line(f"  {mc_ext} = zext i{bits} {mcnt} to {ty1}")
            self.emit_line(f"  {c_mod} = urem {ty1} {mc_ext}, {w1}")
            self.emit_line(f"  {is_z} = icmp eq {ty1} {c_mod}, 0")
            self.emit_line(f"  {inv_c} = sub {ty1} {w1}, {c_mod}")
            self.emit_line(f"  {safe_inv} = select i1 {is_z}, {ty1} 0, {ty1} {inv_c}")
            sh1, sh2, comb, rot = self.t(), self.t(), self.t(), self.t()
            if mnem == "rcl":
                self.emit_line(f"  {sh1} = shl {ty1} {packed}, {c_mod}")
                self.emit_line(f"  {sh2} = lshr {ty1} {packed}, {safe_inv}")
            else:
                self.emit_line(f"  {sh1} = lshr {ty1} {packed}, {c_mod}")
                self.emit_line(f"  {sh2} = shl {ty1} {packed}, {safe_inv}")
            self.emit_line(f"  {comb} = or {ty1} {sh1}, {sh2}")
            self.emit_line(f"  {rot} = select i1 {is_z}, {ty1} {packed}, {ty1} {comb}")
            res, cf_sh, new_cf = self.t(), self.t(), self.t()
            self.emit_line(f"  {res} = trunc {ty1} {rot} to i{bits}")
            self.emit_line(f"  {cf_sh} = lshr {ty1} {rot}, {bits}")
            self.emit_line(f"  {new_cf} = trunc {ty1} {cf_sh} to i1")
            self._write_op(ins, ops[0], res, bits)
            is_nz = self.t()
            f_cf = self.t()
            self.emit_line(f"  {is_nz} = icmp ne i{bits} {mcnt}, 0")
            self.emit_line(f"  {f_cf} = select i1 {is_nz}, i1 {new_cf}, i1 {cf_old}")
            self.emit_line(f"  store i1 {f_cf}, ptr %fl_cf")
            is_one, old_of, f_of = self.t(), self.t(), self.t()
            self.emit_line(f"  {is_one} = icmp eq i{bits} {mcnt}, 1")
            self.emit_line(f"  {old_of} = load i1, ptr %fl_of")
            if mnem == "rcl":
                msb_r, new_of = self.t(), self.t()
                self.emit_line(f"  {msb_r} = icmp slt i{bits} {res}, 0")
                self.emit_line(f"  {new_of} = xor i1 {msb_r}, {new_cf}")
            else:
                msb_r, bit2_sh, bit2, new_of = self.t(), self.t(), self.t(), self.t()
                self.emit_line(f"  {msb_r} = icmp slt i{bits} {res}, 0")
                self.emit_line(f"  {bit2_sh} = lshr i{bits} {res}, {bits - 2}")
                self.emit_line(f"  {bit2} = trunc i{bits} {bit2_sh} to i1")
                self.emit_line(f"  {new_of} = xor i1 {msb_r}, {bit2}")
            self.emit_line(f"  {f_of} = select i1 {is_one}, i1 {new_of}, i1 {old_of}")
            self.emit_line(f"  store i1 {f_of}, ptr %fl_of")
            return False

        if mnem in ("shrd", "shld"):
            bits = ops[0].size * 8
            dst_v, _ = self._read_op(ins, ops[0], bits)
            src_v, _ = self._read_op(ins, ops[1], bits)
            cnt_raw, cnt_bits = self._read_op(ins, ops[2], ops[2].size * 8)
            cnt = self._coerce_int(cnt_raw, cnt_bits, bits, signed=False)
            arch_mask = 63 if bits == 64 else 31
            mcnt = self.t()
            self.emit_line(f"  {mcnt} = and i{bits} {cnt}, {arch_mask}")
            w2 = bits * 2
            ty, ty2 = f"i{bits}", f"i{w2}"
            is_nz, is_lt, safe_c = self.t(), self.t(), self.t()
            self.emit_line(f"  {is_nz} = icmp ne {ty} {mcnt}, 0")
            self.emit_line(f"  {is_lt} = icmp ult {ty} {mcnt}, {bits}")
            mc_w2 = self.t()
            self.emit_line(f"  {mc_w2} = zext {ty} {mcnt} to {ty2}")
            self.emit_line(f"  {safe_c} = select i1 {is_lt}, {ty2} {mc_w2}, {ty2} 0")
            if mnem == "shrd":
                hi_e, hi_s, lo_e, comb, sh_v, res_raw, res = (self.t() for _ in range(7))
                self.emit_line(f"  {hi_e} = zext {ty} {src_v} to {ty2}")
                self.emit_line(f"  {hi_s} = shl {ty2} {hi_e}, {bits}")
                self.emit_line(f"  {lo_e} = zext {ty} {dst_v} to {ty2}")
                self.emit_line(f"  {comb} = or {ty2} {hi_s}, {lo_e}")
                self.emit_line(f"  {sh_v} = lshr {ty2} {comb}, {safe_c}")
                self.emit_line(f"  {res_raw} = trunc {ty2} {sh_v} to {ty}")
                self.emit_line(f"  {res} = select i1 {is_nz}, {ty} {res_raw}, {ty} {dst_v}")
                cf_idx, cf_safe, cf_sh, new_cf = self.t(), self.t(), self.t(), self.t()
                self.emit_line(f"  {cf_idx} = sub {ty} {mcnt}, 1")
                self.emit_line(f"  {cf_safe} = and {ty} {cf_idx}, {bits - 1}")
                self.emit_line(f"  {cf_sh} = lshr {ty} {dst_v}, {cf_safe}")
                self.emit_line(f"  {new_cf} = trunc {ty} {cf_sh} to i1")
            else:
                hi_e, hi_s, lo_e, comb, sh_v, sh_hi, res_raw, res = (self.t() for _ in range(8))
                self.emit_line(f"  {hi_e} = zext {ty} {dst_v} to {ty2}")
                self.emit_line(f"  {hi_s} = shl {ty2} {hi_e}, {bits}")
                self.emit_line(f"  {lo_e} = zext {ty} {src_v} to {ty2}")
                self.emit_line(f"  {comb} = or {ty2} {hi_s}, {lo_e}")
                self.emit_line(f"  {sh_v} = shl {ty2} {comb}, {safe_c}")
                self.emit_line(f"  {sh_hi} = lshr {ty2} {sh_v}, {bits}")
                self.emit_line(f"  {res_raw} = trunc {ty2} {sh_hi} to {ty}")
                self.emit_line(f"  {res} = select i1 {is_nz}, {ty} {res_raw}, {ty} {dst_v}")
                cf_idx, cf_safe, cf_sh, new_cf = self.t(), self.t(), self.t(), self.t()
                self.emit_line(f"  {cf_idx} = sub {ty} {bits}, {mcnt}")
                self.emit_line(f"  {cf_safe} = and {ty} {cf_idx}, {bits - 1}")
                self.emit_line(f"  {cf_sh} = lshr {ty} {dst_v}, {cf_safe}")
                self.emit_line(f"  {new_cf} = trunc {ty} {cf_sh} to i1")
            self._write_op(ins, ops[0], res, bits)
            old_zf, old_sf, old_cf, old_pf = self.t(), self.t(), self.t(), self.t()
            self.emit_line(f"  {old_zf} = load i1, ptr %fl_zf")
            self.emit_line(f"  {old_sf} = load i1, ptr %fl_sf")
            self.emit_line(f"  {old_cf} = load i1, ptr %fl_cf")
            self.emit_line(f"  {old_pf} = load i1, ptr %fl_pf")
            self._intrinsic("declare i8 @llvm.ctpop.i8(i8)")
            lo8 = res
            if bits > 8:
                lo8 = self.t()
                self.emit_line(f"  {lo8} = trunc {ty} {res} to i8")
            pc, odd, new_pf = self.t(), self.t(), self.t()
            self.emit_line(f"  {pc} = call i8 @llvm.ctpop.i8(i8 {lo8})")
            self.emit_line(f"  {odd} = and i8 {pc}, 1")
            self.emit_line(f"  {new_pf} = icmp eq i8 {odd}, 0")
            new_zf, new_sf, f_zf, f_sf, f_cf, f_pf = (self.t() for _ in range(6))
            self.emit_line(f"  {new_zf} = icmp eq {ty} {res}, 0")
            self.emit_line(f"  {new_sf} = icmp slt {ty} {res}, 0")
            self.emit_line(f"  {f_zf} = select i1 {is_nz}, i1 {new_zf}, i1 {old_zf}")
            self.emit_line(f"  {f_sf} = select i1 {is_nz}, i1 {new_sf}, i1 {old_sf}")
            self.emit_line(f"  {f_cf} = select i1 {is_nz}, i1 {new_cf}, i1 {old_cf}")
            self.emit_line(f"  {f_pf} = select i1 {is_nz}, i1 {new_pf}, i1 {old_pf}")
            self.emit_line(f"  store i1 {f_zf}, ptr %fl_zf")
            self.emit_line(f"  store i1 {f_sf}, ptr %fl_sf")
            self.emit_line(f"  store i1 {f_cf}, ptr %fl_cf")
            self.emit_line(f"  store i1 {f_pf}, ptr %fl_pf")
            return False

        # --- Shifts & Rotates (STRICTLY MASKED — ZERO LLVM UB!) ---
        if mnem in ("shl", "sal", "shr", "sar", "rol", "ror"):
            bits = ops[0].size * 8
            a, _ = self._read_op(ins, ops[0], bits)
            if len(ops) == 1:
                cnt_raw, cnt_bits = "1", bits
            else:
                cnt_raw, cnt_bits = self._read_op(ins, ops[1], ops[1].size * 8)
            cnt = self._coerce_int(cnt_raw, cnt_bits, bits, signed=False)
            # x86-64 architectural count mask: 63 for 64-bit, 31 for 8/16/32-bit;
            # additionally mask by (bits-1) for LLVM poison-free shifts on i8/i16!
            arch_mask = 63 if bits == 64 else 31
            mcnt = self.t()
            self.emit_line(f"  {mcnt} = and i{bits} {cnt}, {arch_mask}")
            safe_cnt = mcnt
            if bits < 32:
                sc = self.t()
                self.emit_line(f"  {sc} = and i{bits} {mcnt}, {bits - 1}")
                safe_cnt = sc

            ty = f"i{bits}"
            if mnem in ("rol", "ror"):
                intr = "fshl" if mnem == "rol" else "fshr"
                self._intrinsic(f"declare {ty} @llvm.{intr}.{ty}({ty}, {ty}, {ty})")
                res = self.t()
                self.emit_line(f"  {res} = call {ty} @llvm.{intr}.{ty}({ty} {a}, {ty} {a}, {ty} {safe_cnt})")
                self._write_op(ins, ops[0], res, bits)
                is_nz = self.t()
                old_cf = self.t()
                self.emit_line(f"  {is_nz} = icmp ne {ty} {mcnt}, 0")
                self.emit_line(f"  {old_cf} = load i1, ptr %fl_cf")
                if mnem == "rol":
                    rcf = self.t()
                    self.emit_line(f"  {rcf} = trunc {ty} {res} to i1")
                else:
                    rsh, rcf = self.t(), self.t()
                    self.emit_line(f"  {rsh} = lshr {ty} {res}, {bits - 1}")
                    self.emit_line(f"  {rcf} = trunc {ty} {rsh} to i1")
                f_cf = self.t()
                self.emit_line(f"  {f_cf} = select i1 {is_nz}, i1 {rcf}, i1 {old_cf}")
                self.emit_line(f"  store i1 {f_cf}, ptr %fl_cf")
                # 1-bit rotate OF semantics (used by VMP3.6+ opaque predicates!)
                is_one, old_of = self.t(), self.t()
                self.emit_line(f"  {is_one} = icmp eq {ty} {mcnt}, 1")
                self.emit_line(f"  {old_of} = load i1, ptr %fl_of")
                msb_r = self.t()
                self.emit_line(f"  {msb_r} = icmp slt {ty} {res}, 0")
                if mnem == "rol":
                    new_of = self.t()
                    self.emit_line(f"  {new_of} = xor i1 {msb_r}, {rcf}")
                else:
                    b2_sh, b2, new_of = self.t(), self.t(), self.t()
                    self.emit_line(f"  {b2_sh} = lshr {ty} {res}, {bits - 2}")
                    self.emit_line(f"  {b2} = trunc {ty} {b2_sh} to i1")
                    self.emit_line(f"  {new_of} = xor i1 {msb_r}, {b2}")
                f_of = self.t()
                self.emit_line(f"  {f_of} = select i1 {is_one}, i1 {new_of}, i1 {old_of}")
                self.emit_line(f"  store i1 {f_of}, ptr %fl_of")
                return False

            llvm_sh = {"shl": "shl", "sal": "shl", "shr": "lshr", "sar": "ashr"}[mnem]
            raw_res = self.t()
            self.emit_line(f"  {raw_res} = {llvm_sh} {ty} {a}, {safe_cnt}")
            res = raw_res
            if bits < 32:
                # If arch-masked count >= bits on i8/i16, result is 0 (or sign-fill for sar)
                ov_cnt = self.t()
                self.emit_line(f"  {ov_cnt} = icmp uge {ty} {mcnt}, {bits}")
                if mnem == "sar":
                    sfill = self.t()
                    self.emit_line(f"  {sfill} = ashr {ty} {a}, {bits - 1}")
                    fallback = sfill
                else:
                    fallback = "0"
                sel = self.t()
                self.emit_line(f"  {sel} = select i1 {ov_cnt}, {ty} {fallback}, {ty} {raw_res}")
                res = sel
            self._write_op(ins, ops[0], res, bits)

            # Update ZF/SF/PF/CF only when count != 0 (PF is CRITICAL for VMP3.6+ `shr/sal; setp/cmovp`!)
            is_nz = self.t()
            self.emit_line(f"  {is_nz} = icmp ne {ty} {mcnt}, 0")
            old_zf, old_sf, old_cf, old_pf = self.t(), self.t(), self.t(), self.t()
            self.emit_line(f"  {old_zf} = load i1, ptr %fl_zf")
            self.emit_line(f"  {old_sf} = load i1, ptr %fl_sf")
            self.emit_line(f"  {old_cf} = load i1, ptr %fl_cf")
            self.emit_line(f"  {old_pf} = load i1, ptr %fl_pf")
            new_zf, new_sf = self.t(), self.t()
            self.emit_line(f"  {new_zf} = icmp eq {ty} {res}, 0")
            self.emit_line(f"  {new_sf} = icmp slt {ty} {res}, 0")
            self._intrinsic("declare i8 @llvm.ctpop.i8(i8)")
            lo8 = res
            if bits > 8:
                lo8 = self.t()
                self.emit_line(f"  {lo8} = trunc {ty} {res} to i8")
            pc, odd, new_pf = self.t(), self.t(), self.t()
            self.emit_line(f"  {pc} = call i8 @llvm.ctpop.i8(i8 {lo8})")
            self.emit_line(f"  {odd} = and i8 {pc}, 1")
            self.emit_line(f"  {new_pf} = icmp eq i8 {odd}, 0")
            # Last shifted-out bit for CF
            if mnem in ("shl", "sal"):
                sh_cf = self.t()
                sh_safe = self.t()
                bval = self.t()
                self.emit_line(f"  {sh_cf} = sub {ty} {bits}, {safe_cnt}")
                self.emit_line(f"  {sh_safe} = and {ty} {sh_cf}, {bits - 1}")
                self.emit_line(f"  {bval} = lshr {ty} {a}, {sh_safe}")
            else:
                sh_cf = self.t()
                sh_safe = self.t()
                bval = self.t()
                self.emit_line(f"  {sh_cf} = sub {ty} {safe_cnt}, 1")
                self.emit_line(f"  {sh_safe} = and {ty} {sh_cf}, {bits - 1}")
                self.emit_line(f"  {bval} = lshr {ty} {a}, {sh_safe}")
            new_cf = self.t()
            self.emit_line(f"  {new_cf} = trunc {ty} {bval} to i1")
            if bits < 32:
                gt_bits = self.t()
                self.emit_line(f"  {gt_bits} = icmp ugt {ty} {mcnt}, {bits}")
                if mnem == "sar":
                    msb_a = self.t()
                    self.emit_line(f"  {msb_a} = icmp slt {ty} {a}, 0")
                    cf_over = msb_a
                else:
                    cf_over = "false"
                cf_clamped = self.t()
                self.emit_line(f"  {cf_clamped} = select i1 {gt_bits}, i1 {cf_over}, i1 {new_cf}")
                new_cf = cf_clamped
            f_zf, f_sf, f_cf, f_pf = self.t(), self.t(), self.t(), self.t()
            self.emit_line(f"  {f_zf} = select i1 {is_nz}, i1 {new_zf}, i1 {old_zf}")
            self.emit_line(f"  {f_sf} = select i1 {is_nz}, i1 {new_sf}, i1 {old_sf}")
            self.emit_line(f"  {f_cf} = select i1 {is_nz}, i1 {new_cf}, i1 {old_cf}")
            self.emit_line(f"  {f_pf} = select i1 {is_nz}, i1 {new_pf}, i1 {old_pf}")
            self.emit_line(f"  store i1 {f_zf}, ptr %fl_zf")
            self.emit_line(f"  store i1 {f_sf}, ptr %fl_sf")
            self.emit_line(f"  store i1 {f_cf}, ptr %fl_cf")
            self.emit_line(f"  store i1 {f_pf}, ptr %fl_pf")
            # 1-bit shift OF semantics
            is_one = self.t()
            old_of = self.t()
            self.emit_line(f"  {is_one} = icmp eq {ty} {mcnt}, 1")
            self.emit_line(f"  {old_of} = load i1, ptr %fl_of")
            if mnem in ("shl", "sal"):
                msb_r = self.t()
                new_of = self.t()
                self.emit_line(f"  {msb_r} = icmp slt {ty} {res}, 0")
                self.emit_line(f"  {new_of} = xor i1 {msb_r}, {new_cf}")
            elif mnem == "shr":
                new_of = self.t()
                self.emit_line(f"  {new_of} = icmp slt {ty} {a}, 0")
            else:  # sar by 1 always clears OF
                new_of = "false"
            f_of = self.t()
            self.emit_line(f"  {f_of} = select i1 {is_one}, i1 {new_of}, i1 {old_of}")
            self.emit_line(f"  store i1 {f_of}, ptr %fl_of")
            return False

        # --- Bit-test & bit-count ops ---
        if mnem in ("bt", "bts", "btr", "btc"):
            bits = ops[0].size * 8
            a, _ = self._read_op(ins, ops[0], bits)
            idx_v, idx_b = self._read_op(ins, ops[1], bits)
            idx_c = self._coerce_int(idx_v, idx_b, bits, signed=False)
            bi = self.t()
            self.emit_line(f"  {bi} = and i{bits} {idx_c}, {bits - 1}")
            sh = self.t()
            cf = self.t()
            self.emit_line(f"  {sh} = lshr i{bits} {a}, {bi}")
            self.emit_line(f"  {cf} = trunc i{bits} {sh} to i1")
            self.emit_line(f"  store i1 {cf}, ptr %fl_cf")
            if mnem != "bt":
                bit_mask = self.t()
                self.emit_line(f"  {bit_mask} = shl i{bits} 1, {bi}")
                res = self.t()
                if mnem == "bts":
                    self.emit_line(f"  {res} = or i{bits} {a}, {bit_mask}")
                elif mnem == "btc":
                    self.emit_line(f"  {res} = xor i{bits} {a}, {bit_mask}")
                else:  # btr
                    inv = self.t()
                    self.emit_line(f"  {inv} = xor i{bits} {bit_mask}, -1")
                    self.emit_line(f"  {res} = and i{bits} {a}, {inv}")
                self._write_op(ins, ops[0], res, bits)
            return False

        if mnem == "popcnt":
            bits = ops[0].size * 8
            ty = f"i{bits}"
            self._intrinsic(f"declare {ty} @llvm.ctpop.{ty}({ty})")
            v, _ = self._read_op(ins, ops[1], bits)
            r = self.t()
            self.emit_line(f"  {r} = call {ty} @llvm.ctpop.{ty}({ty} {v})")
            self._write_op(ins, ops[0], r, bits)
            z = self.t()
            self.emit_line(f"  {z} = icmp eq {ty} {v}, 0")
            self.emit_line(f"  store i1 {z}, ptr %fl_zf")
            return False

        if mnem in ("bsf", "tzcnt", "bsr", "lzcnt"):
            bits = ops[0].size * 8
            ty = f"i{bits}"
            is_trail = mnem in ("bsf", "tzcnt")
            intr = "cttz" if is_trail else "ctlz"
            self._intrinsic(f"declare {ty} @llvm.{intr}.{ty}({ty}, i1)")
            v, _ = self._read_op(ins, ops[1], bits)
            c = self.t()
            self.emit_line(f"  {c} = call {ty} @llvm.{intr}.{ty}({ty} {v}, i1 false)")
            if mnem == "bsr":
                r = self.t()
                self.emit_line(f"  {r} = sub {ty} {bits - 1}, {c}")
                c = r
            self._write_op(ins, ops[0], c, bits)
            z = self.t()
            self.emit_line(f"  {z} = icmp eq {ty} {v}, 0")
            self.emit_line(f"  store i1 {z}, ptr %fl_zf")
            return False

        # Fallback: record unsupported instruction transparently (K10 uniform structured record)
        self._record_unsupported(ins.address, "unsupported_mnemonic", f"{ins.mnemonic} {ins.op_str}")
        return False

    def _record_unsupported(self, va: int, kind: str, detail: str, context: Optional[str] = None) -> None:
        ctx = context if context is not None else self._unsupported_context
        msg = (
            f"0x{va:x}: {kind.replace('_', ' ')} {detail}".strip()
            if kind != "unsupported_mnemonic"
            else f"0x{va:x}: {detail}".strip()
        )
        self.unsupported.append(msg)
        self.unsupported_records.append({
            "va": hex(va),
            "kind": kind,
            "detail": detail.strip(),
            "context": ctx,
        })

    def _read_xmm_op(self, ins: capstone.CsInsn, op) -> str:
        if op.type == cs_x86.X86_OP_REG:
            rn = ins.reg_name(op.reg).lower()
            v = self.t()
            self.emit_line(f"  {v} = load i128, ptr %reg_{rn}, align 16")
            return v
        if op.type == cs_x86.X86_OP_MEM:
            ptr, _ = self._resolve_mem_ptr(ins, op)
            v = self.t()
            self.emit_line(f"  {v} = load i128, ptr {ptr}, align 1")
            return v
        raise ValueError(f"Unsupported XMM read operand in {ins.mnemonic} {ins.op_str}")

    def _write_xmm_op(self, ins: capstone.CsInsn, op, val: str) -> None:
        if op.type == cs_x86.X86_OP_REG:
            rn = ins.reg_name(op.reg).lower()
            self.emit_line(f"  store i128 {val}, ptr %reg_{rn}, align 16")
            return
        if op.type == cs_x86.X86_OP_MEM:
            ptr, _ = self._resolve_mem_ptr(ins, op)
            self.emit_line(f"  store i128 {val}, ptr {ptr}, align 1")
            return
        raise ValueError(f"Unsupported XMM write operand in {ins.mnemonic} {ins.op_str}")

    def _coerce_int(self, val: str, src_bits: int, dst_bits: int, signed: bool) -> str:
        if src_bits == dst_bits:
            return val
        r = self.t()
        if src_bits < dst_bits:
            op = "sext" if signed else "zext"
            self.emit_line(f"  {r} = {op} i{src_bits} {val} to i{dst_bits}")
        else:
            self.emit_line(f"  {r} = trunc i{src_bits} {val} to i{dst_bits}")
        return r

    def _resolve_call_spec(self, ins: capstone.CsInsn) -> Optional[ExternalCallSpec]:
        if not ins.operands:
            return None
        op0 = ins.operands[0]
        if op0.type == cs_x86.X86_OP_IMM:
            tgt = op0.imm & 0xFFFFFFFFFFFFFFFF
            return self.lifter.external_calls.get(tgt)
        if op0.type == cs_x86.X86_OP_MEM and op0.mem.base != 0:
            if ins.reg_name(op0.mem.base).lower() == "rip":
                slot_va = (ins.address + ins.size + op0.mem.disp) & 0xFFFFFFFFFFFFFFFF
                return self.lifter.external_calls.get(slot_va)
        return None
