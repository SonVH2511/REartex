"""
vm_ir_builder.py — Agent-Friendly Custom Bytecode VM -> LLVM IR Builder.

Designed as Stage 4 of REartex's private `deobf-kits/custom-vm-llvm/` toolkit.
When an analyst/agent inspects a custom VM (switch-based, handler-table, stack VM,
register VM, rolling-key VM) via IDA or `vm_probe.py`, this helper lets them express
the VM semantics in ~15-30 lines of clean Python instead of hand-formatting error-prone
LLVM IR strings.

Automatically manages:
  - Worklist CFG discovery over virtual `pc` addresses (loops, branches, switches)
  - `alloca`-backed virtual registers, virtual stack (`%vstack` + `%vsp`), and flags
    (so LLVM SROA/mem2reg collapses the entire VM state into crisp SSA / phi nodes)
  - Embedded read-only constant tables (`@const_<name>`) for constant folding
  - Strictly masked shifts/rotates (zero LLVM UB)
  - Fixpoint `clang -O3` + GAMBA optimization and direct Windows x64 COFF `.obj` output
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Sequence, Set, Tuple, Union

from cfg_lifter import compile_ll_to_coff_obj
from ir_passes import FixpointResult, optimize_ir_fixpoint

Val = Union[str, int]


@dataclass
class VMLiftResult:
    func_name: str
    entry_pc: int
    block_count: int
    raw_ll: str
    opt_ll: str
    fixpoint: Optional[FixpointResult] = None
    obj_bytes: Optional[bytes] = None
    truncated_pcs: List[int] = field(default_factory=list)
    unterminated_callback_pcs: List[int] = field(default_factory=list)
    is_complete: bool = True


class VMIRBuilder:
    """
    Ergonomic SSA LLVM IR builder for custom bytecode VMs.

    Usage sketch:
        b = VMIRBuilder("check_flag", args=[("buf", "ptr")], num_vregs=4, vreg_bits=64,
                        const_tables={"expected": exp_bytes})
        def step(b, pc):
            op = bytecode[pc]
            if op == 0x01:
                b.vreg_set(bytecode[pc+1], b.load(b.arg("buf"), bytecode[pc+2], 8, zext_to=64))
                return pc + 3
            ...
            if op == 0xFF:
                b.ret(b.vreg_get(0))
                return None
        res = b.lift_bytecode(0, step, compile_obj=True)
    """

    def __init__(
        self,
        func_name: str,
        args: Sequence[Tuple[str, str]] = (),  # (name, "i64"|"i32"|"i8"|"ptr")
        ret_type: str = "i64",
        num_vregs: int = 8,
        vreg_bits: int = 64,
        vstack_slots: int = 64,
        vstack_bits: int = 64,
        flag_names: Sequence[str] = ("zf", "cf", "sf"),
        const_tables: Optional[Dict[str, bytes]] = None,
        abi: str = "win64",
    ):
        self.func_name = func_name
        self.args = list(args)
        self.ret_type = ret_type
        self.num_vregs = num_vregs
        self.vreg_bits = vreg_bits
        self.vreg_ty = f"i{vreg_bits}"
        self.vstack_slots = vstack_slots
        self.vstack_bits = vstack_bits
        self.vstack_ty = f"i{vstack_bits}"
        self.flag_names = list(flag_names)
        self.const_tables = dict(const_tables or {})
        self.abi = abi

        self._tmp = 0
        self._lines: List[str] = []
        self._intrinsics: Set[str] = set()
        self._externs: Dict[str, Tuple[str, List[str]]] = {}  # name -> (ret_ty, [arg_tys])
        self._pending_pcs: List[int] = []
        self._known_pcs: Set[int] = set()
        self._terminated = False
        self._arg_map = {name: (f"%arg_{name}", ty) for name, ty in self.args}

    def t(self, prefix: str = "t") -> str:
        self._tmp += 1
        return f"%{prefix}{self._tmp}"

    def _emit(self, line: str) -> None:
        self._lines.append(line)

    def _fmt(self, v: Val) -> str:
        return str(v)

    def _queue_pc(self, pc: int) -> str:
        if pc not in self._known_pcs:
            self._known_pcs.add(pc)
            self._pending_pcs.append(pc)
        return f"pc_{pc:x}"

    # --- Arguments & Constant Tables ---

    def arg(self, name: str) -> str:
        if name not in self._arg_map:
            raise KeyError(f"Unknown arg {name!r}; defined: {list(self._arg_map)}")
        return self._arg_map[name][0]

    def const_table_ptr(self, name: str) -> str:
        if name not in self.const_tables:
            raise KeyError(f"Unknown const table {name!r}")
        return f"@const_{name}"

    def load_const_table(self, name: str, idx: Val, bits: int = 8, zext_to: Optional[int] = None) -> str:
        data = self.const_tables[name]
        p = self.t("ct")
        self._emit(f"  {p} = getelementptr inbounds [{len(data)} x i8], ptr @const_{name}, i64 0, i64 {self._fmt(idx)}")
        v = self.t("cv")
        self._emit(f"  {v} = load i{bits}, ptr {p}, align 1")
        if zext_to and zext_to > bits:
            return self.zext(v, bits, zext_to)
        return v

    # --- Virtual Registers, Stack & Flags ---

    def vreg_get(self, idx: int) -> str:
        if not (0 <= idx < self.num_vregs):
            raise IndexError(f"vreg index {idx} out of range 0..{self.num_vregs - 1}")
        r = self.t("vr")
        self._emit(f"  {r} = load {self.vreg_ty}, ptr %vr_{idx}")
        return r

    def vreg_set(self, idx: int, val: Val) -> None:
        if not (0 <= idx < self.num_vregs):
            raise IndexError(f"vreg index {idx} out of range 0..{self.num_vregs - 1}")
        self._emit(f"  store {self.vreg_ty} {self._fmt(val)}, ptr %vr_{idx}")

    def vsp_get(self) -> str:
        r = self.t("vsp")
        self._emit(f"  {r} = load i64, ptr %vsp")
        return r

    def vsp_set(self, val: Val) -> None:
        self._emit(f"  store i64 {self._fmt(val)}, ptr %vsp")

    def vpush(self, val: Val) -> None:
        sp = self.vsp_get()
        p = self.t("vsp_p")
        self._emit(f"  {p} = getelementptr inbounds [{self.vstack_slots} x {self.vstack_ty}], ptr %vstack, i64 0, i64 {sp}")
        self._emit(f"  store {self.vstack_ty} {self._fmt(val)}, ptr {p}")
        nsp = self.t("vsp_n")
        self._emit(f"  {nsp} = add i64 {sp}, 1")
        self.vsp_set(nsp)

    def vpop(self) -> str:
        sp = self.vsp_get()
        nsp = self.t("vsp_n")
        self._emit(f"  {nsp} = sub i64 {sp}, 1")
        self.vsp_set(nsp)
        p = self.t("vsp_p")
        self._emit(f"  {p} = getelementptr inbounds [{self.vstack_slots} x {self.vstack_ty}], ptr %vstack, i64 0, i64 {nsp}")
        v = self.t("vp")
        self._emit(f"  {v} = load {self.vstack_ty}, ptr {p}")
        return v

    def vpeek(self, depth: int = 0) -> str:
        """Peek virtual stack top (`depth=0` is top, `depth=1` is second from top)."""
        sp = self.vsp_get()
        idx = self.t("vpk_i")
        self._emit(f"  {idx} = sub i64 {sp}, {depth + 1}")
        p = self.t("vpk_p")
        self._emit(f"  {p} = getelementptr inbounds [{self.vstack_slots} x {self.vstack_ty}], ptr %vstack, i64 0, i64 {idx}")
        v = self.t("vpk")
        self._emit(f"  {v} = load {self.vstack_ty}, ptr {p}")
        return v

    def flag_get(self, name: str) -> str:
        r = self.t("fl")
        self._emit(f"  {r} = load i1, ptr %fl_{name}")
        return r

    def flag_set(self, name: str, cond_i1: Val) -> None:
        self._emit(f"  store i1 {self._fmt(cond_i1)}, ptr %fl_{name}")

    # --- Memory Loads & Stores ---

    def load(
        self,
        base_ptr: str,
        byte_offset: Val = 0,
        bits: int = 8,
        zext_to: Optional[int] = None,
        sext_to: Optional[int] = None,
    ) -> str:
        p = base_ptr
        if byte_offset != 0:
            p = self.t("mp")
            self._emit(f"  {p} = getelementptr inbounds i8, ptr {base_ptr}, i64 {self._fmt(byte_offset)}")
        v = self.t("ld")
        self._emit(f"  {v} = load i{bits}, ptr {p}, align 1")
        if zext_to and zext_to > bits:
            return self.zext(v, bits, zext_to)
        if sext_to and sext_to > bits:
            return self.sext(v, bits, sext_to)
        return v

    def store(self, base_ptr: str, byte_offset: Val, val: Val, bits: int = 8) -> None:
        p = base_ptr
        if byte_offset != 0:
            p = self.t("mp")
            self._emit(f"  {p} = getelementptr inbounds i8, ptr {base_ptr}, i64 {self._fmt(byte_offset)}")
        self._emit(f"  store i{bits} {self._fmt(val)}, ptr {p}, align 1")

    # --- Integer Arithmetic, Bitwise, Masked Shifts/Rotates, Casts, Comparisons ---

    def _binop(self, op: str, a: Val, b: Val, bits: Optional[int] = None) -> str:
        w = bits or self.vreg_bits
        r = self.t(op)
        self._emit(f"  {r} = {op} i{w} {self._fmt(a)}, {self._fmt(b)}")
        return r

    def add(self, a: Val, b: Val, bits: Optional[int] = None) -> str:
        return self._binop("add", a, b, bits)

    def sub(self, a: Val, b: Val, bits: Optional[int] = None) -> str:
        return self._binop("sub", a, b, bits)

    def mul(self, a: Val, b: Val, bits: Optional[int] = None) -> str:
        return self._binop("mul", a, b, bits)

    def udiv(self, a: Val, b: Val, bits: Optional[int] = None) -> str:
        return self._binop("udiv", a, b, bits)

    def sdiv(self, a: Val, b: Val, bits: Optional[int] = None) -> str:
        return self._binop("sdiv", a, b, bits)

    def urem(self, a: Val, b: Val, bits: Optional[int] = None) -> str:
        return self._binop("urem", a, b, bits)

    def srem(self, a: Val, b: Val, bits: Optional[int] = None) -> str:
        return self._binop("srem", a, b, bits)

    def xor(self, a: Val, b: Val, bits: Optional[int] = None) -> str:
        return self._binop("xor", a, b, bits)

    def and_(self, a: Val, b: Val, bits: Optional[int] = None) -> str:
        return self._binop("and", a, b, bits)

    def or_(self, a: Val, b: Val, bits: Optional[int] = None) -> str:
        return self._binop("or", a, b, bits)

    def not_(self, a: Val, bits: Optional[int] = None) -> str:
        return self.xor(a, -1, bits)

    def neg(self, a: Val, bits: Optional[int] = None) -> str:
        return self.sub(0, a, bits)

    def shl(self, a: Val, cnt: Val, bits: Optional[int] = None) -> str:
        w = bits or self.vreg_bits
        mc = self.and_(cnt, w - 1, w)
        return self._binop("shl", a, mc, w)

    def lshr(self, a: Val, cnt: Val, bits: Optional[int] = None) -> str:
        w = bits or self.vreg_bits
        mc = self.and_(cnt, w - 1, w)
        return self._binop("lshr", a, mc, w)

    def ashr(self, a: Val, cnt: Val, bits: Optional[int] = None) -> str:
        w = bits or self.vreg_bits
        mc = self.and_(cnt, w - 1, w)
        return self._binop("ashr", a, mc, w)

    def rol(self, a: Val, cnt: Val, bits: Optional[int] = None) -> str:
        w = bits or self.vreg_bits
        ty = f"i{w}"
        self._intrinsics.add(f"declare {ty} @llvm.fshl.{ty}({ty}, {ty}, {ty})")
        mc = self.and_(cnt, w - 1, w)
        r = self.t("rol")
        self._emit(f"  {r} = call {ty} @llvm.fshl.{ty}({ty} {self._fmt(a)}, {ty} {self._fmt(a)}, {ty} {mc})")
        return r

    def ror(self, a: Val, cnt: Val, bits: Optional[int] = None) -> str:
        w = bits or self.vreg_bits
        ty = f"i{w}"
        self._intrinsics.add(f"declare {ty} @llvm.fshr.{ty}({ty}, {ty}, {ty})")
        mc = self.and_(cnt, w - 1, w)
        r = self.t("ror")
        self._emit(f"  {r} = call {ty} @llvm.fshr.{ty}({ty} {self._fmt(a)}, {ty} {self._fmt(a)}, {ty} {mc})")
        return r

    def zext(self, a: Val, from_bits: int, to_bits: int) -> str:
        if from_bits == to_bits:
            return self._fmt(a)
        r = self.t("zx")
        self._emit(f"  {r} = zext i{from_bits} {self._fmt(a)} to i{to_bits}")
        return r

    def sext(self, a: Val, from_bits: int, to_bits: int) -> str:
        if from_bits == to_bits:
            return self._fmt(a)
        r = self.t("sx")
        self._emit(f"  {r} = sext i{from_bits} {self._fmt(a)} to i{to_bits}")
        return r

    def trunc(self, a: Val, from_bits: int, to_bits: int) -> str:
        if from_bits == to_bits:
            return self._fmt(a)
        r = self.t("tr")
        self._emit(f"  {r} = trunc i{from_bits} {self._fmt(a)} to i{to_bits}")
        return r

    def icmp(self, pred: str, a: Val, b: Val, bits: Optional[int] = None) -> str:
        """pred: eq|ne|ugt|uge|ult|ule|sgt|sge|slt|sle"""
        w = bits or self.vreg_bits
        r = self.t("cmp")
        self._emit(f"  {r} = icmp {pred} i{w} {self._fmt(a)}, {self._fmt(b)}")
        return r

    def select(self, cond_i1: Val, if_true: Val, if_false: Val, bits: Optional[int] = None) -> str:
        w = bits or self.vreg_bits
        r = self.t("sel")
        self._emit(f"  {r} = select i1 {self._fmt(cond_i1)}, i{w} {self._fmt(if_true)}, i{w} {self._fmt(if_false)}")
        return r

    def call_extern(
        self,
        name: str,
        args: Sequence[Tuple[Val, str]] = (),
        ret_ty: str = "i64",
    ) -> Optional[str]:
        arg_tys = [ty for _, ty in args]
        self._externs[name] = (ret_ty, arg_tys)
        arg_list = ", ".join(f"{ty} {self._fmt(v)}" for v, ty in args)
        if ret_ty == "void":
            self._emit(f"  call void @{name}({arg_list})")
            return None
        r = self.t("call")
        self._emit(f"  {r} = call {ret_ty} @{name}({arg_list})")
        return r

    # --- Control Flow Terminators ---

    def br(self, target_pc: int) -> None:
        lbl = self._queue_pc(target_pc)
        self._emit(f"  br label %{lbl}")
        self._terminated = True

    def cond_br(self, cond_i1: Val, true_pc: int, false_pc: int) -> None:
        tl = self._queue_pc(true_pc)
        fl = self._queue_pc(false_pc)
        self._emit(f"  br i1 {self._fmt(cond_i1)}, label %{tl}, label %{fl}")
        self._terminated = True

    def switch(self, val: Val, default_pc: int, cases: Dict[int, int], bits: Optional[int] = None) -> None:
        w = bits or self.vreg_bits
        dl = self._queue_pc(default_pc)
        c_str = " ".join(f"i{w} {k}, label %{self._queue_pc(v)}" for k, v in sorted(cases.items()))
        self._emit(f"  switch i{w} {self._fmt(val)}, label %{dl} [ {c_str} ]")
        self._terminated = True

    def ret(self, val: Optional[Val] = None) -> None:
        if self.ret_type == "void":
            self._emit("  ret void")
        else:
            self._emit(f"  ret {self.ret_type} {self._fmt(0 if val is None else val)}")
        self._terminated = True

    def comment(self, text: str) -> None:
        self._emit(f"  ; {text}")

    # --- Whole-VM Worklist Lifting & Fixpoint Optimization ---

    @staticmethod
    def _escape_bytes(data: bytes) -> str:
        return "".join(f"\\{b:02X}" for b in data)

    def _emit_incomplete_exit(self, reason_code: int, pc: int, incomplete_mode: str = "bail") -> None:
        """K04: Emit an explicit incomplete/bail exit instead of a fake `ret 0`."""
        if incomplete_mode == "trap":
            self._intrinsics.add("declare void @llvm.trap()")
            self._emit(f"  ; K04 incomplete block (reason={reason_code}, pc=0x{pc:x})")
            self._emit("  call void @llvm.trap()")
            self._emit("  unreachable")
            self._terminated = True
            return
        # Default `"bail"` mode: call cold `@__artex_vm_bail(reason_code, pc, 0)` so
        # IR, compiled `.obj`, and DifferentialOracle distinguish it cleanly from real `ret 0`!
        self._intrinsics.add("declare i64 @__artex_vm_bail(i32, i64, i64) cold memory(inaccessiblemem: readwrite)")
        bv = self.t("bail")
        self._emit(f"  {bv} = call i64 @__artex_vm_bail(i32 {reason_code}, i64 {pc}, i64 0)")
        if self.ret_type == "void":
            self._emit("  ret void")
        elif self.ret_type == "i64":
            self._emit(f"  ret i64 {bv}")
        else:
            cv = self.t("bail_t")
            self._emit(f"  {cv} = trunc i64 {bv} to {self.ret_type}")
            self._emit(f"  ret {self.ret_type} {cv}")
        self._terminated = True

    def lift_bytecode(
        self,
        entry_pc: int,
        emit_at_pc: Callable[["VMIRBuilder", int], Optional[int]],
        init_fn: Optional[Callable[["VMIRBuilder"], None]] = None,
        max_blocks: int = 4096,
        optimize: bool = True,
        run_mba: bool = True,
        compile_obj: bool = False,
        incomplete_mode: str = "bail",  # "bail" | "trap"
    ) -> VMLiftResult:
        """
        Discover all reachable VM PCs starting at `entry_pc`, emit full LLVM IR,
        optimize via `optimize_ir_fixpoint` (`clang -O3` + GAMBA), and optionally
        compile directly to a Windows x64 COFF `.obj` ready for Unicorn verification
        or Hex-Rays decompilation.

        K04 Soundness: Blocks truncated by `max_blocks` or left unterminated by a
        callback returning `None` NEVER emit a fake `ret 0` — they emit an explicit
        incomplete/bail marker (`@__artex_vm_bail` or `llvm.trap`) and populate
        `truncated_pcs`, `unterminated_callback_pcs`, and `is_complete=False`.
        """
        self._lines.clear()
        self._pending_pcs.clear()
        self._known_pcs.clear()
        self._tmp = 0

        params = ", ".join(f"{ty} %arg_{name}" for name, ty in self.args)
        self._emit(f"define {self.ret_type} @{self.func_name}({params}) {{")
        self._emit("entry:")
        for i in range(self.num_vregs):
            self._emit(f"  %vr_{i} = alloca {self.vreg_ty}, align 8")
            self._emit(f"  store {self.vreg_ty} 0, ptr %vr_{i}")
        if self.vstack_slots > 0:
            self._emit(f"  %vstack = alloca [{self.vstack_slots} x {self.vstack_ty}], align 16")
            self._emit("  %vsp = alloca i64, align 8")
            self._emit("  store i64 0, ptr %vsp")
        for fn in self.flag_names:
            self._emit(f"  %fl_{fn} = alloca i1")
            self._emit(f"  store i1 false, ptr %fl_{fn}")
        if init_fn is not None:
            init_fn(self)
        entry_lbl = self._queue_pc(entry_pc)
        self._emit(f"  br label %{entry_lbl}")
        self._emit("")

        emitted_pcs: Set[int] = set()
        unterminated_pcs: List[int] = []
        while self._pending_pcs and len(emitted_pcs) < max_blocks:
            pc = self._pending_pcs.pop(0)
            if pc in emitted_pcs:
                continue
            emitted_pcs.add(pc)
            self._terminated = False
            self._emit(f"pc_{pc:x}:")
            nxt = emit_at_pc(self, pc)
            if not self._terminated:
                if nxt is not None:
                    self.br(nxt)
                else:
                    unterminated_pcs.append(pc)
                    self._emit_incomplete_exit(2, pc, incomplete_mode=incomplete_mode)
            self._emit("")

        # K04: Emit explicit incomplete/bail exits for any PCs queued after hitting max_blocks
        truncated_pcs: List[int] = []
        seen_trunc: Set[int] = set()
        for pc in self._pending_pcs:
            if pc not in emitted_pcs and pc not in seen_trunc:
                seen_trunc.add(pc)
                truncated_pcs.append(pc)
                self._emit(f"pc_{pc:x}:")
                self._emit_incomplete_exit(1, pc, incomplete_mode=incomplete_mode)
                self._emit("")

        self._emit("}")

        header = [
            f'; ModuleID = "artex_vm_ir_builder:{self.func_name}"',
            'target datalayout = "e-m:w-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"',
            'target triple = "x86_64-pc-windows-msvc"' if self.abi == "win64" else 'target triple = "x86_64-unknown-linux-gnu"',
            "",
        ]
        for decl in sorted(self._intrinsics):
            header.append(decl)
        for name, data in sorted(self.const_tables.items()):
            header.append(
                f'@const_{name} = private unnamed_addr constant [{len(data)} x i8] c"{self._escape_bytes(data)}", align 8'
            )
        for name, (rty, atys) in sorted(self._externs.items()):
            header.append(f"declare {rty} @{name}({', '.join(atys)})")
        if self._intrinsics or self.const_tables or self._externs:
            header.append("")

        raw_ll = "\n".join(header + self._lines) + "\n"
        fp_res: Optional[FixpointResult] = None
        if optimize:
            fp_res = optimize_ir_fixpoint(raw_ll, image=None, run_mba=run_mba)
            opt_ll = fp_res.opt_ll
        else:
            opt_ll = raw_ll

        obj_bytes = compile_ll_to_coff_obj(opt_ll) if compile_obj else None
        is_complete = (len(truncated_pcs) == 0 and len(unterminated_pcs) == 0)
        return VMLiftResult(
            func_name=self.func_name,
            entry_pc=entry_pc,
            block_count=len(emitted_pcs),
            raw_ll=raw_ll,
            opt_ll=opt_ll,
            fixpoint=fp_res,
            obj_bytes=obj_bytes,
            truncated_pcs=truncated_pcs,
            unterminated_callback_pcs=unterminated_pcs,
            is_complete=is_complete,
        )
