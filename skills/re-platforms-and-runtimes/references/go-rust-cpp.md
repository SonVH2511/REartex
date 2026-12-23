# Native Compiled Runtimes: Go, Rust & C++

## 1. Go Binaries (PE / ELF / Mach-O)

1. **Metadata & Stripped Symbol Recovery (`gopclntab`)**:
   - `re_inspect_artifact` extracts `\xff Go buildinf:` (Go version, main module, dependencies).
   - Even when stripped (`-ldflags="-s -w"`), Go retains `.gopclntab` (`runtime.pclntab`) for stack unwinding/GC. Scan for magic (`\xf1\xff\xff\xff\x00\x00` Go 1.20+, `\xf0\xff\xff\xff\x00\x00` Go 1.18–1.19, `\xfa\xff\xff\xff\x00\x00` Go 1.16–1.17) via `re_python_solve` (or `go-native` provider) to recover original package/function names and entry VAs.
2. **Non-NUL String Trap (`struct { uint8 *str; int len; }`)**:
   - Go concatenates string literals in `.rodata` without `0x00` terminators, so C-string tools show merged blobs. Always read the explicit `len` operand alongside the pointer to slice exact bounds.
3. **`ABIInternal` Register Calling Convention (Go 1.17+)**:
   - **x86-64 integer args/returns**: `RAX, RBX, RCX, RDI, RSI, R8, R9, R10, R11` (a `string` occupies 2 regs `(ptr, len)`; a `[]byte` slice occupies 3 regs `(ptr, len, cap)`).
   - **ARM64**: `R0..R15`.
4. **Filter Runtime Noise**: prioritize `main.*` and user packages (`main.main`, `main.init*`) over `runtime.*` / `sync.*` / `reflect.*` / `fmt.*` bulk.

---

## 2. Rust Binaries

1. **Dependency & Source Path Leaks on Stripped Binaries**:
   - Check `rust_build.crates` (`.dep-v0` `cargo-auditable` JSON) and `/rustc/<40-hex>/` in `re_inspect_artifact`.
   - Even on `strip = true` builds, `unwrap()`/`expect()`/bounds checks embed **`core::panic::Location`** structs (`[file_ptr:8][file_len:8][line:4][col:4]`) in `.rodata`. Scanning for `"src/"` or `.rs` and reading surrounding `Location` structs maps functions back to original `src/*.rs:line`.
2. **Data Layouts Decompilers Mangle**:
   - `&str` is non-NUL `(ptr, len)` (16B); `String`/`Vec<T>` is 24B with compiler-reordered fields (`(cap, ptr, len)` or `(ptr, cap, len)` — verify which field holds the heap pointer vs length in disassembly).
   - `Option<&T>` / `Option<NonZero*>`: niche-optimized (`0` = `None`, non-zero = `Some`).
   - `Result<T, E>`: discriminant tag (`0` = `Ok`, `1` = `Err`) + union payload, often returned via hidden `sret` pointer (`rdi`/`rcx`) when `> 16` bytes.

---

## 3. C++ (MSVC x64 vs Itanium GCC/Clang ABI)

1. **Hidden Pre/Post-`main` Execution**:
   - Always check global constructors (`.init_array` ELF, `.CRT$XCU` MSVC PE) AND **destructors registered via `__cxa_atexit`/`atexit`** — real initialization or final checks often execute after `main` returns `0`.
2. **`std::string` Small String Optimization (SSO)**:
   - **GCC `libstdc++` (32B)**: `[ptr:8][len:8][inline_buf_or_cap:16]` — when `ptr == &this + 0x10`, strings `<= 15` chars live inline at `+0x10`.
   - **Clang `libc++` (24B)**: short/long flag bit in byte `0` or `23`; short strings live inline.
   - **MSVC `std::basic_string` (32B x64)**: `[union { buf[16]; ptr } : 16][size : 8][cap : 8]` — when `cap < 16` (`0x0F`), bytes `0..15` ARE the inline string (not a pointer!).
3. **`std::vector<T>` (24B x64)**: `[begin:8][end:8][cap:8]`, count = `(end - begin) / sizeof(T)`.
4. **Virtual Calls & RTTI**: `*obj` -> `vtable[0]`; `vtable[-1]` points to `typeinfo` (Itanium) or `RTTICompleteObjectLocator -> pTypeDescriptor` (MSVC x64).
