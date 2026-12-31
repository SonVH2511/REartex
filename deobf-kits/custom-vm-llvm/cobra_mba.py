"""
cobra_mba.py — Z3-Verified CoBRA MBA Simplification Backend for `custom-vm-llvm`.

Integrates Trail of Bits' open-source CoBRA (`https://github.com/trailofbits/CoBRA`)
via its persistent `--server` framed protocol (with automatic one-shot `--mba` CLI
fallback), guarded by mandatory full-width equivalence verification (Linear MBA
Theorem + Z3 `unsat`) and strict AST op-count reduction checks.

Discovery order (zero hardcoded host paths):
  1. Explicit `cobra_path` argument
  2. `ARTEX_COBRA_BIN` or `COBRA_PATH` environment variable
     (set to "0", "none", or "disabled" to explicitly disable CoBRA)
  3. Local `<kit_dir>/bin/cobra(.exe)` or `<kit_dir>/bin/cobra-cli(.exe)`
  4. `cobra` or `cobra-cli` on `PATH`

No third-party binaries are distributed in this repository; users who want the
optional CoBRA accelerator build/install `cobra-cli` from `trailofbits/CoBRA`
and set `ARTEX_COBRA_BIN` (or place the executable in `<kit_dir>/bin/`).
"""

from __future__ import annotations

import ast
import atexit
import os
from pathlib import Path
import shutil
import subprocess
import threading
from typing import Dict, Optional, Sequence, Tuple

import z3

from mba_simplify import (
    _count_z3_ops,
    _eval_z3_corner,
    _is_symmetric_linear_mba,
    _mask,
    _signed,
    _z3_prove_equiv,
    simplify_linear_mba_z3,
)

_DISABLED_TOKENS = frozenset({"0", "false", "no", "off", "none", "disabled"})
_KIT_DIR = Path(__file__).resolve().parent


def find_cobra_binary(cobra_path: Optional[str] = None) -> Optional[str]:
    """Locate an optional CoBRA executable (`cobra` / `cobra-cli`), or return None."""
    if cobra_path is not None:
        raw = str(cobra_path).strip()
        if not raw or raw.lower() in _DISABLED_TOKENS:
            return None
        return raw if os.path.isfile(raw) else None

    for env_key in ("ARTEX_COBRA_BIN", "COBRA_PATH"):
        raw_env = os.environ.get(env_key)
        if raw_env is not None:
            raw_env = raw_env.strip()
            if not raw_env or raw_env.lower() in _DISABLED_TOKENS:
                return None
            if os.path.isfile(raw_env):
                return raw_env

    bin_dir = _KIT_DIR / "bin"
    candidates = (
        ("cobra.exe", "cobra-cli.exe", "cobra", "cobra-cli")
        if os.name == "nt"
        else ("cobra", "cobra-cli", "cobra.exe", "cobra-cli.exe")
    )
    for name in candidates:
        cand = bin_dir / name
        if cand.is_file():
            return str(cand)

    for exe in ("cobra", "cobra-cli"):
        found = shutil.which(exe)
        if found:
            return found

    return None


def has_cobra(cobra_path: Optional[str] = None) -> bool:
    """Return True if a CoBRA binary is available and not explicitly disabled."""
    return find_cobra_binary(cobra_path) is not None


class CobraServer:
    """
    Thread-safe persistent `cobra --server` worker client.

    Wire protocol implemented by `cobra-cli --server`:
      Request:  "<bitwidth> <max_vars> 0 0 <data_len>\\n<expr_bytes>"
      Response: "<rc> <out_len> <err_len>\\n<out_bytes><err_bytes>"

    Handles Windows text-mode CRLF expansion on stdout (where `out_len` counts
    LF bytes in memory while the OS pipe emits CRLF) cleanly across repeated
    requests, and automatically restarts or falls back to one-shot `--mba` CLI
    if the persistent worker exits or times out.
    """

    def __init__(self, cobra_bin: Optional[str] = None, timeout_s: float = 5.0):
        resolved = find_cobra_binary(cobra_bin)
        if not resolved:
            raise FileNotFoundError(
                "CoBRA binary not found. Set ARTEX_COBRA_BIN / COBRA_PATH or place "
                "cobra(.exe) in custom-vm-llvm/bin/ or on PATH."
            )
        self.cobra_bin: str = resolved
        self.timeout_s: float = max(0.5, float(timeout_s))
        self._lock = threading.Lock()
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._server_supported: bool = True

    def _spawn(self) -> subprocess.Popen[bytes]:
        flags = 0
        if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW"):
            flags = subprocess.CREATE_NO_WINDOW
        return subprocess.Popen(
            [self.cobra_bin, "--server"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            cwd=os.path.dirname(self.cobra_bin) or None,
            creationflags=flags,
        )

    def alive(self) -> bool:
        p = self._proc
        return p is not None and p.poll() is None and p.stdin is not None and p.stdout is not None

    def close(self) -> None:
        with self._lock:
            self._close_unlocked()

    def _close_unlocked(self) -> None:
        p = self._proc
        self._proc = None
        if p is None:
            return
        try:
            if p.poll() is None and p.stdin is not None:
                p.stdin.write(b"quit\n")
                p.stdin.flush()
        except Exception:
            pass
        try:
            p.wait(timeout=1.0)
        except Exception:
            try:
                p.terminate()
                p.wait(timeout=1.0)
            except Exception:
                try:
                    p.kill()
                except Exception:
                    pass
        for stream in (p.stdin, p.stdout):
            if stream is not None:
                try:
                    stream.close()
                except Exception:
                    pass

    @staticmethod
    def _read_exact_crlf_safe(stdout, nbytes: int) -> bytes:
        """
        Read `nbytes` from stdout, accounting for Windows text-mode LF -> CRLF
        expansion where a byte-length header counted `\\n` as 1 byte while the
        Windows pipe transmits `\\r\\n` (2 bytes).
        """
        if nbytes <= 0:
            return b""
        buf = bytearray()
        # Each logical byte written by cobra-cli may appear as `\r\n` on Windows.
        # Reading byte-by-byte only for the small single-line output (<4KB) or
        # reading chunk + compensating `\r` ensures the stream stays 100% aligned
        # even when `out` or `err` contains multiple newlines.
        remaining = nbytes
        while remaining > 0:
            chunk = stdout.read(remaining)
            if not chunk:
                raise RuntimeError("CoBRA server closed stdout mid-payload")
            buf.extend(chunk)
            if os.name == "nt":
                # Every `\r` immediately followed by `\n` (or trailing `\r` whose
                # paired `\n` hasn't been read yet) represents one extra CR byte
                # injected by Windows text-mode stdout translation.
                extra_cr = chunk.count(b"\r")
                remaining = extra_cr
            else:
                remaining = nbytes - len(buf)
        return bytes(buf)

    def _request_server_unlocked(
        self,
        expr: str,
        bitwidth: int,
        max_vars: int,
        timeout_s: float,
    ) -> Tuple[int, str, str]:
        if not self.alive():
            self._close_unlocked()
            self._proc = self._spawn()
        p = self._proc
        assert p is not None and p.stdin is not None and p.stdout is not None

        timed_out = False

        def _on_timeout() -> None:
            nonlocal timed_out
            timed_out = True
            try:
                if p.poll() is None:
                    p.terminate()
            except Exception:
                pass

        timer = threading.Timer(timeout_s, _on_timeout)
        timer.daemon = True
        timer.start()
        try:
            payload = expr.encode("utf-8")
            hdr = f"{bitwidth} {max_vars} 0 0 {len(payload)}\n".encode("ascii")
            p.stdin.write(hdr)
            p.stdin.write(payload)
            p.stdin.flush()

            while True:
                line = p.stdout.readline()
                if not line:
                    if timed_out:
                        raise TimeoutError(f"CoBRA server timed out after {timeout_s:.2f}s")
                    raise RuntimeError("CoBRA server exited before sending response header")
                stripped = line.strip()
                if stripped:
                    break

            parts = stripped.decode("ascii", "replace").split()
            if len(parts) != 3:
                raise RuntimeError(f"Malformed CoBRA response header: {stripped!r}")
            rc, out_len, err_len = int(parts[0]), int(parts[1]), int(parts[2])
            out_raw = self._read_exact_crlf_safe(p.stdout, out_len)
            err_raw = self._read_exact_crlf_safe(p.stdout, err_len)
            return (
                rc,
                out_raw.decode("utf-8", "replace").strip(),
                err_raw.decode("utf-8", "replace").strip(),
            )
        except Exception:
            self._close_unlocked()
            if timed_out:
                raise TimeoutError(f"CoBRA server timed out after {timeout_s:.2f}s")
            raise
        finally:
            timer.cancel()

    def _request_cli_oneshot(
        self,
        expr: str,
        bitwidth: int,
        max_vars: int,
        timeout_s: float,
    ) -> Tuple[int, str, str]:
        flags = 0
        if os.name == "nt" and hasattr(subprocess, "CREATE_NO_WINDOW"):
            flags = subprocess.CREATE_NO_WINDOW
        res = subprocess.run(
            [
                self.cobra_bin,
                "--mba",
                expr,
                "--bitwidth",
                str(bitwidth),
                "--max-vars",
                str(max_vars),
            ],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            creationflags=flags,
        )
        return res.returncode, res.stdout.strip(), res.stderr.strip()

    def simplify_raw(
        self,
        expr: str,
        bitwidth: int = 64,
        max_vars: int = 16,
        timeout_s: Optional[float] = None,
    ) -> Tuple[int, str, str]:
        """Return `(returncode, stdout_expr, stderr_msg)` for an MBA expression."""
        to = self.timeout_s if timeout_s is None else max(0.2, float(timeout_s))
        with self._lock:
            if self._server_supported:
                try:
                    return self._request_server_unlocked(expr, bitwidth, max_vars, to)
                except TimeoutError:
                    return -1, "", f"timeout after {to:.2f}s"
                except Exception:
                    # Retry once on a fresh persistent worker; if still failing, fall back to CLI.
                    try:
                        return self._request_server_unlocked(expr, bitwidth, max_vars, to)
                    except Exception:
                        self._server_supported = False
        try:
            return self._request_cli_oneshot(expr, bitwidth, max_vars, to)
        except subprocess.TimeoutExpired:
            return -1, "", f"timeout after {to:.2f}s"
        except Exception as exc:
            return -1, "", str(exc)

    def simplify(
        self,
        expr: str,
        bitwidth: int = 64,
        max_vars: int = 16,
        timeout_s: Optional[float] = None,
    ) -> Optional[str]:
        """Simplify `expr` and return the simplified expression string, or None on failure."""
        rc, out, _ = self.simplify_raw(expr, bitwidth=bitwidth, max_vars=max_vars, timeout_s=timeout_s)
        if rc != 0 or not out:
            return None
        # CoBRA may emit multiple lines only if --verbose was passed; take the final non-empty line.
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        return lines[-1] if lines else None


_SHARED_LOCK = threading.Lock()
_SHARED_SERVERS: Dict[str, CobraServer] = {}


def get_shared_cobra_server(cobra_path: Optional[str] = None) -> Optional[CobraServer]:
    """Return a cached thread-safe `CobraServer` for the active CoBRA binary, or None."""
    resolved = find_cobra_binary(cobra_path)
    if not resolved:
        return None
    with _SHARED_LOCK:
        srv = _SHARED_SERVERS.get(resolved)
        if srv is None:
            srv = CobraServer(resolved)
            _SHARED_SERVERS[resolved] = srv
        return srv


def shutdown_cobra_servers() -> None:
    """Cleanly terminate all cached persistent CoBRA server processes."""
    with _SHARED_LOCK:
        servers = list(_SHARED_SERVERS.values())
        _SHARED_SERVERS.clear()
    for srv in servers:
        try:
            srv.close()
        except Exception:
            pass


atexit.register(shutdown_cobra_servers)


# ---------------------------------------------------------------------------
# Safe Z3 <-> CoBRA Expression Serialization & AST Parsing (Zero `eval()`)
# ---------------------------------------------------------------------------

def _z3_to_cobra_str(expr: z3.BitVecRef, var_names: Dict[str, str]) -> Optional[str]:
    """Serialize a Z3 BitVec expression into CoBRA's infix syntax."""
    bits = expr.size()
    if isinstance(expr, z3.BitVecNumRef):
        return str(_signed(expr.as_long(), bits))
    if z3.is_const(expr) and expr.decl().kind() == z3.Z3_OP_UNINTERPRETED:
        name = str(expr)
        return var_names.get(name, name)

    kind = expr.decl().kind()
    args = [expr.arg(i) for i in range(expr.num_args())]

    if kind == z3.Z3_OP_BNOT:
        a = _z3_to_cobra_str(args[0], var_names)
        return f"(~{a})" if a is not None else None
    if kind == z3.Z3_OP_BNEG:
        a = _z3_to_cobra_str(args[0], var_names)
        return f"(-{a})" if a is not None else None

    op_map = {
        z3.Z3_OP_BADD: "+",
        z3.Z3_OP_BSUB: "-",
        z3.Z3_OP_BMUL: "*",
        z3.Z3_OP_BXOR: "^",
        z3.Z3_OP_BAND: "&",
        z3.Z3_OP_BOR: "|",
        z3.Z3_OP_BSHL: "<<",
        z3.Z3_OP_BLSHR: ">>",
    }
    if kind in op_map:
        sym = op_map[kind]
        parts = []
        for a in args:
            s = _z3_to_cobra_str(a, var_names)
            if s is None:
                return None
            parts.append(s)
        return "(" + f" {sym} ".join(parts) + ")"
    return None


def _cobra_str_to_z3(expr_str: str, env: Dict[str, z3.BitVecRef], bits: int) -> Optional[z3.BitVecRef]:
    """Safely parse a CoBRA output string into a Z3 BitVecRef via Python `ast`."""
    try:
        tree = ast.parse(expr_str, mode="eval")
    except SyntaxError:
        return None

    m = _mask(bits)

    def walk(node: ast.AST) -> Optional[z3.BitVecRef]:
        if isinstance(node, ast.Expression):
            return walk(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
            return z3.BitVecVal(node.value & m, bits)
        if isinstance(node, ast.Name):
            return env.get(node.id)
        if isinstance(node, ast.UnaryOp):
            v = walk(node.operand)
            if v is None:
                return None
            if isinstance(node.op, ast.Invert):
                return ~v
            if isinstance(node.op, ast.USub):
                return -v
            if isinstance(node.op, ast.UAdd):
                return v
            return None
        if isinstance(node, ast.BinOp):
            l = walk(node.left)
            r = walk(node.right)
            if l is None or r is None:
                return None
            if isinstance(node.op, ast.Add):
                return l + r
            if isinstance(node.op, ast.Sub):
                return l - r
            if isinstance(node.op, ast.Mult):
                return l * r
            if isinstance(node.op, ast.BitXor):
                return l ^ r
            if isinstance(node.op, ast.BitAnd):
                return l & r
            if isinstance(node.op, ast.BitOr):
                return l | r
            if isinstance(node.op, ast.LShift):
                if isinstance(r, z3.BitVecNumRef):
                    sh = r.as_long()
                    if 0 <= sh < bits:
                        return l * z3.BitVecVal((1 << sh) & m, bits)
                return l << r
            if isinstance(node.op, ast.RShift):
                return z3.LShR(l, r)
            if isinstance(node.op, ast.Pow):
                if isinstance(r, z3.BitVecNumRef):
                    exp = r.as_long()
                    if exp == 0:
                        return z3.BitVecVal(1, bits)
                    if 1 <= exp <= 8:
                        acc = l
                        for _ in range(exp - 1):
                            acc = acc * l
                        return acc
                return None
        return None

    return walk(tree)


def _canonicalize_linear_subtrees(expr: z3.BitVecRef, max_vars: int = 3) -> z3.BitVecRef:
    """
    Sound bottom-up rewrite replacing any symmetric linear MBA subtree (<= max_vars)
    with its exact SiMBA canonical form. Preserves bit-exact semantics while letting
    Z3 prove polynomial/product-of-linear-MBA identities (e.g. `((x&y)+(x|y))*(x^y)`)
    without exponential 64-bit `bvmul` bit-blasting timeouts.
    """
    memo: Dict[int, z3.BitVecRef] = {}

    def walk(e: z3.BitVecRef) -> z3.BitVecRef:
        eid = e.get_id()
        if eid in memo:
            return memo[eid]
        if isinstance(e, z3.BitVecNumRef) or (
            z3.is_const(e) and e.decl().kind() == z3.Z3_OP_UNINTERPRETED
        ):
            memo[eid] = e
            return e
        if e.num_args() > 0:
            vs = sorted(
                [v for v in z3.z3util.get_vars(e) if isinstance(v, z3.BitVecRef)],
                key=lambda v: str(v),
            )
            if 1 <= len(vs) <= max_vars and _is_symmetric_linear_mba(e):
                simp, ok = simplify_linear_mba_z3(e, vs, timeout_ms=400)
                if ok:
                    memo[eid] = simp
                    return simp
            new_args = [walk(e.arg(i)) if isinstance(e.arg(i), z3.BitVecRef) else e.arg(i) for i in range(e.num_args())]
            if any(na.get_id() != e.arg(i).get_id() for i, na in enumerate(new_args)):
                rebuilt = e.decl()(*new_args)
                memo[eid] = rebuilt
                return rebuilt
        memo[eid] = e
        return e

    return walk(expr)


def _verify_equiv_cobra(
    lhs: z3.BitVecRef,
    rhs: z3.BitVecRef,
    vars_list: Sequence[z3.BitVecRef],
    timeout_ms: int = 2000,
) -> bool:
    """
    Fail-closed equivalence proof for any CoBRA rewrite:
      1. Fast 4-vector concrete counterexample filter (rejects unsound candidates immediately),
      2. Exact Fundamental Theorem of Linear MBA when both sides are symmetric linear MBA
         over <= 5 vars,
      3. Sound bottom-up linear-MBA subtree canonicalization + algebraic zero check,
      4. Full-width Z3 `unsat` equivalence proof.
    """
    bits = lhs.size()
    n = len(vars_list)
    m = _mask(bits)
    probes = [
        tuple((0x123456789ABCDEF0 ^ (i * 0x5555555555555555)) & m for i in range(n)),
        tuple((0xFEDCBA9876543210 + i * 0x13579BDF) & m for i in range(n)),
        tuple((0xAAAAAAAAAAAAAAAA ^ (i * 0x3333333333333333)) & m for i in range(n)),
        tuple((m - i * 7) & m for i in range(n)),
    ]
    try:
        for pv in probes:
            if _eval_z3_corner(lhs, vars_list, pv) != _eval_z3_corner(rhs, vars_list, pv):
                return False
    except Exception:
        return False

    if n <= 5 and _is_symmetric_linear_mba(lhs) and _is_symmetric_linear_mba(rhs):
        import itertools
        try:
            for c in itertools.product((0, 1), repeat=n):
                if _eval_z3_corner(lhs, vars_list, c) != _eval_z3_corner(rhs, vars_list, c):
                    return False
            return True
        except Exception:
            pass

    lhs_c = _canonicalize_linear_subtrees(lhs)
    rhs_c = _canonicalize_linear_subtrees(rhs)
    diff = z3.simplify(lhs_c - rhs_c)
    if isinstance(diff, z3.BitVecNumRef) and (diff.as_long() & m) == 0:
        return True
    return _z3_prove_equiv(lhs_c, rhs_c, timeout_ms=timeout_ms)


def simplify_mba_cobra_z3(
    expr: z3.BitVecRef,
    vars_list: Optional[Sequence[z3.BitVecRef]] = None,
    timeout_ms: int = 2000,
    cobra_server: Optional[CobraServer] = None,
    cobra_path: Optional[str] = None,
    max_vars: int = 16,
    max_expr_chars: int = 4096,
) -> Tuple[z3.BitVecRef, bool]:
    """
    Attempt CoBRA simplification on a Z3 BitVec expression and accept ONLY if:
      1. CoBRA returns a valid AST with strictly fewer ops than `expr`, AND
      2. Full-width equivalence (`_verify_equiv_cobra`) is mathematically proved.

    Returns `(simplified_expr, proved_simplified)`.
    """
    if vars_list is None:
        vars_list = sorted(
            [v for v in z3.z3util.get_vars(expr) if isinstance(v, z3.BitVecRef)],
            key=lambda v: str(v),
        )
    bits = expr.size()
    if bits < 2 or bits > 64 or len(vars_list) == 0 or len(vars_list) > max_vars:
        return expr, False

    srv = cobra_server if cobra_server is not None else get_shared_cobra_server(cobra_path)
    if srv is None:
        return expr, False

    orig_ops = _count_z3_ops(expr)
    z3_to_cn: Dict[str, str] = {}
    cn_to_z3: Dict[str, z3.BitVecRef] = {}
    for idx, v in enumerate(vars_list):
        cn = f"v{idx}"
        z3_to_cn[str(v)] = cn
        cn_to_z3[cn] = v

    c_str = _z3_to_cobra_str(expr, z3_to_cn)
    if c_str is None or len(c_str) > max_expr_chars:
        return expr, False

    cand_str = srv.simplify(
        c_str,
        bitwidth=bits,
        max_vars=max(len(vars_list), 16),
        timeout_s=max(0.5, timeout_ms / 1000.0),
    )
    if not cand_str:
        return expr, False

    cand_z3 = _cobra_str_to_z3(cand_str, cn_to_z3, bits)
    if cand_z3 is None:
        return expr, False

    if _count_z3_ops(cand_z3) >= orig_ops:
        return expr, False

    if _verify_equiv_cobra(expr, cand_z3, vars_list, timeout_ms=timeout_ms):
        return cand_z3, True

    return expr, False
