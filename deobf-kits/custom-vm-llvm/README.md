# Agent-Guided Custom VM Devirtualization Kit (`deobf-kits/custom-vm-llvm/`) — Public Demo

Public demo release of REartex's LLVM-based custom VM devirtualization toolkit, designed to support reverse-engineering analysts and AI agents when `kuna --deobfuscate devirtualize` cannot handle custom VMs, rolling-key encrypted bytecodes, direct-threaded handlers, stack VMs, ROP `push;ret` / `ret-to-IAT` dispatchers, CFF, masked VM state, or linear/semilinear/non-linear MBA.

> **Scope note:** Only the VM devirtualization kit (`custom-vm-llvm/`) is published here as a public demo. Other host-local deobfuscation kits remain private and excluded via `.gitignore`.

**Zero host execution of target binaries:** All tracing and differential verification run strictly inside Unicorn + Triton + Z3 + local Clang/LLVM.

## Composable Architecture

| Stage | File | Responsibility |
|---|---|---|
| **Facade & CLI (Recommended Entry)** | `devirt_kit.py` | Single fail-closed interface (`DevirtSession` Python API + CLI `probe` / `lift` / `patch` / `vm-probe` / `peel`): wraps PE loading/EP unpacking, unified routing across `ConcolicLifter`, `VIPCFGLifter` (`mode="vip_cfg"`, `allow_multi_vip=True`), and `CFGLifter` (`mode="static_cfg"`, with auto `.pdata` callee & MSVC `__security_check_cookie`/`__chkstk` `RAX`-preserving detection) with 3-tier automatic cyclic-loop promotion in `mode="auto"`, per-call `RDTSC` schedule optimization (`fixed_rdtsc="auto"` or `Sequence[int]`), `address_mocks` / `string_decrypt_overrides`, `parallel_seeds="auto"`, VMP import thunk & static CRT `memset`/`memcpy`/`memmove` auto-detection, `CalleeSummary`, `optimize_ir_fixpoint`, Level-1/Level-2 stack compaction, `DifferentialOracle(smart_api_args=True, track_inputs=True)`, `CleanlinessReport` diagnostics, MBA backend status (`cobra` / `gamba` / `simba_z3`), direct `probe_vm` / `peel_ir` / `compile_oracle` entrypoints, and selective `.devirt` PE patching with on-disk verification. |
| **0. PE Surface & Caller Key Pre-Pass** | `pe_surface_clean.py`, `caller_key_slice.py` | Fast PE-wide byte surface cleaner (`EB 01 CC`, overlapping `EB FF C0..CF`, `call+1;int3;add rsp,8`, `E9` trampoline chain flattening, backward `RegTracker` for constant indirect `jmp reg`) + cross-function caller xref slicer (`harvest_caller_keys`). |
| **1. Reconnaissance** | `vm_probe.py` | Safe **Unicorn** tracer (synthetic Windows TEB/PEB + `GS_BASE`) + static handler-table scanner (`scan_handler_tables`, `trace_vm`) + **Triton** per-handler symbolic summarizer (`analyze_handler_triton`) + polymorphic handler clustering (`cluster_handlers`) + 1-turn summary (`format_probe_summary`). |
| **2. Lifting (Concolic, Multi-Branch, Single/Dual-VM VIP-CFG Loops, Multi-Arm Threaded VM & Static CFG)** | `concolic_lifter.py`, `branch_stitcher.py`, `vip_cfg_lifter.py`, `threaded_vm_cfg.py`, `cfg_lifter.py` | **`ConcolicLifter`** (`lift_concolic_unroll`, `lift_concolic_multi_branch`, `lift_auto_cfg`): traces concrete PE/bytecode/rolling-key execution in Unicorn, auto-outlines VM-exit calls, splits RWX sections, accelerates multi-seed lifting via `find_optimal_rdtsc_schedule`, single-flight content-addressed chunk IR caching, picklable `build_vmp_string_decrypt_mock`, and `ProcessPoolExecutor` (`parallel_seeds="auto"` with seamless `ThreadPoolExecutor` fallback), scales past 120K+ insns via hierarchical chunks, and auto-discovers & stitches multi-branch `VM_JCC` / `Jcc` CFGs via Z3 + dead-bail pruning. **`VIPCFGLifter`** (`vip_cfg_lifter.py`): auto-detects single (`detect_vip_register`) or Dual-VM / Multi-VIP (`detect_vip_registers`, `allow_multi_vip=True`) registers with independent per-VM rolling keys, scales to 500K+ step protected functions via **Guarded Straight-Line Fusion** (preserving sound K02 internal VIP/key guards) + **hierarchical chunked pre-optimization** (`chunk_steps`, single-flight cached), records `discovered_callees`, and recovers true cyclic LLVM loops generalizing to unseen lengths. **`threaded_vm_cfg.py`**: parameterized multi-arm direct-threaded VM CFG lifter (`build_multi_arm_vm_cfg`, `emit_threaded_vm_cfg_ll` with explicit negative trap codes on unseen switch arms) + native Clang `.dll`/`.so` oracle harness (`compile_ll_to_shared_oracle`) and fail-closed `verify_oracle_parity` gate. **`CFGLifter`**: static multi-branch & cyclic x86-64 → LLVM IR lifter. |
| **3. Fixpoint IR Optimization + CoBRA / GAMBA / SiMBA MBA** | `ir_passes.py`, `cobra_mba.py`, `mba_simplify.py` | **Unified propagator (`unified_vm_propagate_pass`) + 2-phase fixpoint loop (`optimize_ir_fixpoint`)**: pointer provenance (including arbitrary-depth cascading **Stack-PHI / Stack-Select offset factorization** across merged stack alignments, generalized sub-alignment bitwise commutation, and cross-derived-base `icmp` bounds folding), known-bits small value sets, escape-aware multi-offset local DSE (`CalleeSummary` + `cold memory(inaccessiblemem: readwrite)` `@__artex_vm_bail`), Level-1/Level-2 stack compaction, `CleanlinessReport`, 2..4-way `VM_JCC` guarding, RO PE/TEB/PEB folding, `@llvm.fshl`/`fshr`/`bswap` Boolean-mux collapsing, Z3-proved 1-var & 2-var flag-encoding MBA simplifier (`simplify_single_var_icmp_z3`, `simplify_flag_and_bool_icmp_z3`), and Clang `-O2`/`-O3` paired with a **Z3-verified MBA backend chain**: built-in fast **SiMBA** → optional **CoBRA** (`trailofbits/CoBRA`, persistent `--server` framed worker + `--mba` CLI fallback, up to 16 vars) → optional **GAMBA** → 3-var SiMBA, all fail-closed via full-width equivalence verification (Linear MBA Theorem + linear-subtree canonicalization + Z3 `unsat`). |
| **3b. Semantic Algebraic Peeling, DAG If-Conversion, 2-adic Lifting & VIP Sub-CFG Splitting** | `semantic_peel.py` | General primitives for hardened multi-stage custom VMs where syntactic MBA passes stall: structured multi-BB DAG → 1-BB branchless if-converter (`if_convert_dag_structured`, `if_convert_dag_to_1bb`), Kogge-Stone A2B (`shl 32`) & Goubin B2A structural gadget finder (`find_a2b_b2a_gadgets`, `detect_boolean_shares`), coupled 1-bit dispatcher switch forcer (`force_coupled_1bit_switches`), black-box checkpoint algebra fitter (`fit_checkpoint_algebra`: affine/quadratic/xorshift/rot-affine mod `2^64` + hidden smooth-prime modexp with lazy Barrett `[0, 2*P)`), exact Smith Normal Form over `Z/2^64Z` (`snf_z64`, `solve_with_snf`), fail-closed paired-mask collapser (`collapse_fp_linear_pairs`) & all-SSA equivalence-class unmasker (`sound_unmask_ir`, verified on `N >= 64` fresh vectors with rollback), generalized limb-split repair (`k = 4..31`), differential slot-sensitivity X-ray (`probe_slot_sensitivity`), 2-adic Hensel root lifter (`hensel_lift_2adic`), branchless zero-check detector (`detect_branchless_zerocheck`), and repeated `(VIP, rolling_key)` loop-header sub-CFG splitter (`split_vip_header_subcfgs`). |
| **4. Bytecode VM IR Builder** | `vm_ir_builder.py` | Custom bytecode VM → LLVM IR builder (`VMIRBuilder`): write a short opcode emitter; the kit handles `pc` worklist CFG discovery, SROA-ready vregs/vstack/flags, constant tables, fixpoint optimization, and direct COFF `.obj` emission. |
| **5. Verification, EP Snapshot & Selective `.devirt` PE Patcher** | `diff_oracle.py`, `pe_devirt_patcher.py`, `eval_harness.py` | Unicorn `DifferentialOracle` (explicit `@__artex_vm_bail` rejection, observed-input tracking, per-call `RDTSCSpec` schedules), EP-to-OEP runtime snapshotter (`CodeImage.from_pe_after_ep` with `.pdata`-aware `ignore_text_code_caves=True` & `wait_for_crt_init`), zero-linker AMD64 COFF `.obj` loader with multi-DLL export alias IAT resolution, selective `.devirt` PE32+ patcher (`pe_devirt_patcher.py`), and `eval_harness.py` evaluation core (runtime-safe under `python -O`). |

## Optional CoBRA MBA Backend Setup

`cobra_mba.py` integrates Trail of Bits' open-source **CoBRA** (`https://github.com/trailofbits/CoBRA`) as a fast C++ MBA simplifier (linear, semilinear, bitmask-mixed, polynomial, up to 16 variables), always guarded by fail-closed equivalence verification and strict op-count reduction checks. No third-party binaries are distributed in this repo.

To enable CoBRA:
1. Build or install `cobra-cli` (or `cobra`) from [trailofbits/CoBRA](https://github.com/trailofbits/CoBRA).
2. Make it discoverable via any of:
   - Environment variable: `ARTEX_COBRA_BIN=/path/to/cobra-cli` (or `COBRA_PATH=...`)
   - Local gitignored drop-in folder: `deobf-kits/custom-vm-llvm/bin/cobra(.exe)` or `bin/cobra-cli(.exe)`
   - Placing `cobra` or `cobra-cli` on `PATH`
3. Set `ARTEX_COBRA_BIN=0` (or `none` / `disabled`) to explicitly disable CoBRA and fall back to GAMBA / built-in SiMBA+Z3.

Optional **GAMBA** can similarly be pointed via `ARTEX_GAMBA_SRC=/path/to/GAMBA/src` (or placed under gitignored `third_party/GAMBA/src`).

## Quick Recipes

### Recipe 0 — One-Call Facade & CLI (`devirt_kit.py`, Recommended)
```python
import sys
sys.path.insert(0, "deobf-kits/custom-vm-llvm")
from devirt_kit import DevirtSession, parse_callee_summary_spec

sess = DevirtSession.from_pe(pe_path, unpack_ep=True)
print(sess.probe_va(0x140014370))  # VMP thunk / static CRT / callees / active MBA backends
rep = sess.lift_function(
    0x140014370,
    func_name="check_file",
    strict_jcc_guards=True,
    callee_summaries=dict([parse_callee_summary_spec("sub_14000ea60:3:r1=512,w0=32")]),
    save_ir_path="check_file.ll",
)
print(rep.to_json())
if rep.patch_eligible:
    sess.patch_pe("sample_devirt.exe", [rep], verify_on_disk=True)
```
CLI equivalent:
```sh
python deobf-kits/custom-vm-llvm/devirt_kit.py probe sample.exe --va 0x140014370 --unpack-ep
python deobf-kits/custom-vm-llvm/devirt_kit.py lift  sample.exe --va 0x140014370 --unpack-ep --strict-jcc-guards --json
python deobf-kits/custom-vm-llvm/devirt_kit.py vm-probe sample.exe --va 0x140014370 --unpack-ep
python deobf-kits/custom-vm-llvm/devirt_kit.py peel lifted.ll --params %k,%seed --out peeled.ll
```

### Recipe A — Probe an Unknown VM (`vm_probe.py`)
```python
import sys
sys.path.insert(0, "deobf-kits/custom-vm-llvm")
from diff_oracle import CodeImage
from vm_probe import scan_handler_tables, trace_vm, format_probe_summary

img = CodeImage.from_pe(pe_path, entry_va=0x140001000)
tables = scan_handler_tables(pe_path)
rep = trace_vm(img, 0x140001000, address_mocks={0x1400011B0: ("printf", lambda u, a, s: 0)}, known_tables=tables)
print(format_probe_summary(rep))
```

### Recipe B — Concolic & Multi-Branch Devirtualization (`concolic_lifter.py`)
```python
from concolic_lifter import ConcolicLifter
from diff_oracle import CodeImage, DifferentialOracle, TestVector

img = CodeImage.from_pe(pe_path, entry_va=0x140001000)
cl = ConcolicLifter(img, address_mocks={...}, vm_scratch_ranges=[(0x140040000, 0x140041000)])
res = cl.lift_concolic_multi_branch(
    0x140001000,
    seeds=[TestVector("seed0", [...])],
    func_name="devirt_fn",
    auto_discover_branches=True,
    compile_obj=True,
)
cand = CodeImage.from_coff_obj(res.obj_bytes, "devirt_fn")
diff = DifferentialOracle(abi="win64", mock_handlers={...}).compare(img, cand, [TestVector("v1", [...])])
assert diff.execution_success and diff.correctness_ok, diff.failures
```

### Recipe C — CoBRA MBA + Semantic Algebraic Peeling (`cobra_mba.py`, `semantic_peel.py`)
```python
from ir_passes import has_cobra, simplify_llvm_ir_mba_backends
from semantic_peel import (
    collapse_fp_linear_pairs,
    repair_limb_splits,
    detect_boolean_shares,
    hensel_lift_2adic,
    split_vip_header_subcfgs,
)

# 1. Z3-verified CoBRA + GAMBA + SiMBA pass on LLVM IR
ll_mba, n_rewrites = simplify_llvm_ir_mba_backends(ll_text)

# 2. Fail-closed paired-mask collapsing & limb-split repair (k = 4..31) over Z/2^64Z
ll_clean, peel_rep = collapse_fp_linear_pairs(ll_mba, params=("%k", "%seed"))
ll_clean, splits = repair_limb_splits(ll_clean, params=("%k", "%seed"))
```

### Recipe D — Custom Bytecode VM (`vm_ir_builder.py`)
```python
from vm_ir_builder import VMIRBuilder

vm = VMIRBuilder("recovered_vm", args=[("buf", "ptr"), ("n", "i64")], num_vregs=4, vstack_slots=32, const_tables={"k": key_bytes})
res = vm.lift_bytecode(0, my_opcode_step, compile_obj=True)
```

## Quick Smoke Check

Verify your environment, Clang/LLVM, Z3, and optional CoBRA backend from the repository root:

```sh
python deobf-kits/custom-vm-llvm/devirt_kit.py --help
python -c "import sys; sys.path.insert(0, 'deobf-kits/custom-vm-llvm'); from ir_passes import has_cobra, has_gamba; print({'cobra': has_cobra(), 'gamba': has_gamba()})"
```
