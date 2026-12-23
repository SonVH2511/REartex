---
name: re-platforms-and-runtimes
description: "Runtime & platform reversing router for Go, Rust, C++, Android APK/JNI/IL2CPP/Flutter, .NET, Desktop WebView/V8/QuickJS bridges, and raw firmware/ROMs."
---

# Compilers, Managed Platforms, Mobile JNI & Firmware Playbook

Compiler runtime conventions and cross-language bridges routinely deceive generic C decompilers. Identify the artifact's runtime from `re_inspect_artifact` / `die`, then load **only** the matching reference via `SkillReference(skill="re-platforms-and-runtimes", path="references/...")`.

## Runtime Triage & Reference Routing

| Detected Runtime / Format | Key Triage Signals | Reference to Load |
|---|---|---|
| **Go** | `\xff Go buildinf:`, `.gopclntab`, `runtime.*` | `references/go-rust-cpp.md` (§1 Go: `gopclntab`, non-NUL strings, `ABIInternal`) |
| **Rust** | `/rustc/`, `cargo-auditable` `.dep-v0`, `core::panic::Location` | `references/go-rust-cpp.md` (§2 Rust: source path recovery, `&str`/`Vec`/`Result` layouts) |
| **C++ (MSVC / GCC / Clang)** | RTTI, vtables, `.init_array` / `.CRT$XCU`, `std::string` SSO | `references/go-rust-cpp.md` (§3 C++: pre/post-`main`, SSO, RTTI) |
| **Android APK / DEX / JNI / IL2CPP / Flutter** | `.apk`, `classes*.dex`, `lib/*.so`, `global-metadata.dat`, `libapp.so` | `references/android-dotnet.md` (§1 Android, `jadx`, `RegisterNatives`, IL2CPP/Flutter) |
| **.NET / C# / C++/CLI / NativeAOT** | ECMA-335 `#~` metadata, `COR20`, `costura.*.compressed`, `Assembly.Load` | `references/android-dotnet.md` (§2 `.NET`, `dnspy`, Costura, stage extraction) |
| **Desktop WebView & Embedded JS Engines** | `15–80 MiB` stripped binary, `tauri`/`wry`/`tao`, `app.asar`, `embed.FS`, `v8::Isolate`, `JS_NewCFunction` | `references/webview-tauri-js.md` (extract frontend/assets first; never whole-binary decompile 20+ MB engines; locate host-replaced callbacks!) |
| **Raw Firmware / Game ROMs / Wire Protocols** | Headerless `.bin`, ARM Cortex-M vectors, MCU/DSP/console ROM, binary framing | `references/firmware-protocols.md` (base load address recovery, `ghidra`/`rizin`, protocol tables) |

## Cross-Platform Tooling Discipline

- **Match tool to format & installed providers**: use `jadx` for APK/DEX, `dnspy` for `.NET`, localized `llvm-objdump` + `re_list_xrefs` for fast native slices, and `ida` or `ghidra` for native PE/ELF/Mach-O (use `ghidra` both when IDA is unavailable/Ghidra is already indexed and for game ROMs or exotic MCU/DSP ISAs).
- **Never run blind whole-binary auto-analysis on giant packaged runtimes (`> 15 MiB`)**: extract embedded assets/bytecode into `ARTEX_EXTRACT_DIR` first, then run targeted decompilation (`target_addresses="0x..."`) only on verified user entry points and native callbacks.
