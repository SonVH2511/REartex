# Public Deobfuscation & Devirtualization Kits (`deobf-kits/`)

Bundled public demo kit catalog discovered automatically by REartex (`re.DetectLocalDeobfKits`).

## Kit Index

| Kit Folder | Obfuscation Family | Recognition Signals | Primary Files | Preferred Mode |
|---|---|---|---|---|
| `custom-vm-llvm/` | Custom VMs (table/direct-threaded/rolling-key/stack), commercial VMProtect 3.x–3.6+ & Themida / Code Virtualizer 3.x, PE surface obfuscation, multi-branch `VM_JCC`, cyclic Dual-VM / Multi-VIP loops, CFF, linear & non-linear MBA | Automated static devirtualization fails or leaves VM/CFF/MBA unsimplified | `devirt_kit.py` (recommended facade & CLI), `vip_cfg_lifter.py`, `concolic_lifter.py`, `ir_passes.py`, `cobra_mba.py`, `semantic_peel.py`, `diff_oracle.py`, `pe_devirt_patcher.py`, `vm_probe.py`, `cfg_lifter.py`, `vm_ir_builder.py` | Start with `devirt_kit.py` (`DevirtSession` / CLI `probe` -> `lift` -> fail-closed `patch`); see `custom-vm-llvm/README.md` |

## Operating Rules

1. **Zero host execution**: Never execute untrusted target binaries directly on the host. All tracing, lifting, and differential verification run strictly inside Unicorn + Triton + Z3 + local Clang/LLVM.
2. **Offline copies only**: Always write patched binaries to a separate output file (`--out`) and verify differentially before accepting.
