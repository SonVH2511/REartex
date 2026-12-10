---
name: re-platforms-and-runtimes
description: "Deep runtime & platform reversing playbook for Go (gopclntab, ABIInternal, fat strings), Rust (Result/Option, panic source recovery), Desktop WebView & JS engines (Tauri raw-Brotli asset tables, Electron ASAR, Wails, Embedded V8 / QuickJS native callback overrides), C++ (vtable/RTTI/STL/destructors), Android APK/JNI/IL2CPP, .NET (dnSpy/Costura), and raw ARM/MIPS firmware."
---

# Compilers, Managed Platforms, Mobile JNI & Firmware Playbook

Compiler runtime conventions and cross-language bridges routinely deceive generic C decompilers. Use these exact layout invariants to avoid misreading arguments, string bounds, or hidden execution edges.

---

## 1. Go Binaries (PE / ELF / Mach-O)

1. **Metadata & Stripped Symbol Recovery (`gopclntab`)**:
   - `re_inspect_artifact` extracts `\xff Go buildinf:` (Go version, main module, dependency versions).
   - Even when ELF/PE symbol tables are completely stripped (`go build -ldflags="-s -w"`), Go's runtime **must** retain `.gopclntab` (`runtime.pclntab`) for stack unwinding & GC! Search for `gopclntab` magic (`\xf1\xff\xff\xff\x00\x00` in Go 1.20+, `\xf0\xff\xff\xff\x00\x00` in Go 1.18–1.19, `\xfa\xff\xff\xff\x00\x00` in Go 1.16–1.17) in `re_python_solve` to recover **every original package/function name and exact entry VA**!
2. **Non-NUL String Trap (`struct { uint8 *str; int len; }`)**:
   - Go concatenates string literals in `.rodata` **without `0x00` terminators**! `re_search_strings` or Ghidra C-string views will show giant merged blobs (`"err: invalid keyhttp://...flag{..."`). Always read the explicit `len` integer (`mov ebx, 0x18` right after `lea rax, [rip+...]`) to slice the exact string!
3. **`ABIInternal` Register Calling Convention (Go 1.17+ on x86-64 / ARM64)**:
   - Ghidra/IDA often misidentifies Go calls as SystemV/Win64 C ABI!
   - **Go x86-64 `ABIInternal` integer argument & return registers (in order)**: `RAX, RBX, RCX, RDI, RSI, R8, R9, R10, R11`! (Notice a Go `string` takes **2 registers**: e.g. `ptr` in `RAX`, `len` in `RBX`; a `[]byte` slice takes **3 registers**: `ptr` in `RAX`, `len` in `RBX`, `cap` in `RCX`!).
   - **Go ARM64 `ABIInternal`**: `R0..R15`!
4. **Filter Runtime Noise**: Focus ONLY on `main.*` and non-stdlib user packages (`main.main`, `main.init`, `main.init.0`). Ignore the 3,000+ `runtime.*`, `sync.*`, `reflect.*`, `fmt.*` functions.

---

## 2. Rust Binaries

1. **Dependency & Source Path Leaks on Stripped Binaries**:
   - Check `rust_build.crates` (`.dep-v0` `cargo-auditable` JSON) and `/rustc/<40-hex>/` commit hash in `re_inspect_artifact`.
   - Even on `strip = true` release binaries, `unwrap()` / `expect()` / slice bounds checks pass a **`core::panic::Location` struct** `(&str file, u32 line, u32 col)` = `[file_ptr:8][file_len:8][line:4][col:4]` in `.rodata`! Scanning `.rodata` for `"src/"` or `.rs` via `re_search_strings` + reading the surrounding `Location` structs maps functions directly back to original `src/cipher.rs:142`!
2. **Data Layouts Decompilers Mangle**:
   - `&str` / `String`: non-NUL terminated! `&str` is `(ptr, len)` (16 bytes); `String` / `Vec<T>` is `(cap, ptr, len)` or `(ptr, cap, len)` depending on `rustc` layout optimization (**24 bytes, field order is NOT guaranteed `ptr` first in newer `rustc`!** Verify which field holds the heap pointer vs integer length in disassembly!).
   - `Option<&T>` / `Option<NonZero*>`: **niche-optimized** (`0` = `None`, non-zero = `Some`).
   - `Result<T, E>`: discriminant tag (`0` = `Ok`, `1` = `Err`) + union payload, often returned via hidden `sret` stack pointer in `rdi`/`rcx` when `> 16` bytes!

---

## 3. C++ (MSVC x64 vs Itanium GCC/Clang ABI)

1. **Hidden Pre/Post-`main` Execution**:
   - Always check global C++ constructors (`.init_array` on ELF, `.CRT$XCU` on MSVC PE) AND **destructors registered via `__cxa_atexit` / `atexit`**! Many crackmes/protectors run initialization in `GlobalObj::GlobalObj()` and the real flag check in `GlobalObj::~GlobalObj()`.
2. **MSVC vs Itanium `std::string` (SSO — Small String Optimization)**:
   - **GCC `libstdc++` (new ABI, 32 bytes)**: `[ptr:8][length:8][inline_buf_or_capacity:16]`. If `ptr == &this + 0x10`, string `<= 15` chars lives inline at `+0x10`!
   - **Clang `libc++` (24 bytes)**: short/long bit in byte `0` (or byte `23`); short strings live inline without heap allocation!
   - **MSVC `std::basic_string` (32 bytes on x64)**: `[union { buf[16]; ptr } : 16][size : 8][capacity : 8]`. When `capacity < 16` (`0x0F`), bytes `0..15` ARE the string directly; when `capacity >= 16`, `[0..7]` is the heap pointer! (Misreading `[0..7]` as a pointer when `capacity == 15` is a top decompiler bug!).
3. **`std::vector<T>` (24 bytes on x64)**: `[begin_ptr : 8][end_ptr : 8][cap_ptr : 8]`. Element count is `(end_ptr - begin_ptr) / sizeof(T)`.
4. **Virtual Calls & RTTI**:
   - `*obj` points to `vtable[0]`. In Itanium ABI, `vtable[-1]` points to `typeinfo` (`__cxa_demangle` name!); in MSVC x64, `vtable[-1]` points to `RTTICompleteObjectLocator` -> `pTypeDescriptor` RVA (`".?AVSecretChecker@@"`).

---

## 4. Android APK, JNI `RegisterNatives`, Flutter & Unity IL2CPP

1. **Java/Kotlin Layer (`jadx`)**:
   - Run `re_run_static_provider(provider="jadx")`. Check `AndroidManifest.xml` (`application android:name` — custom `Application.attachBaseContext` is where packers like Jiagu/Bangcle/SecNeo hook!), exported `Activity`/`Receiver`/`Service`, `res/values/strings.xml`, and `assets/`.
2. **Crossing the JNI Bridge (`Java <-> lib*.so`)**:
   - Extract `lib/arm64-v8a/lib*.so` (or `x86_64`) from the APK ZIP via `re_python_solve` into `ARTEX_EXTRACT_DIR` so it becomes a first-class ELF artifact!
   - **Static JNI binding**: exported symbol `Java_<pkg_with_underscores>_<Class>_<method>(JNIEnv *env, jobject thiz, jstring arg1, ...)`. Note: `arg1` is **3rd parameter (`x2` on ARM64, `rdx` on x86-64)** because `x0=JNIEnv*`, `x1=jobject/jclass`!
   - **Dynamic Obfuscated JNI (`JNI_OnLoad` -> `RegisterNatives`)**:
     - When `Java_*` exports are absent, open `JNI_OnLoad(JavaVM *vm, void *reserved)`.
     - Inside `JNIEnv` vtable, `RegisterNatives` is at **`(*env)[215]`** (`offset 215 * 8 = 0x6B8` on 64-bit, `215 * 4 = 0x35C` on 32-bit)!
     - Its 3rd argument (`x2`/`rdx`) points to an array of `JNINativeMethod` structs: `[char *name : 8][char *signature : 8][void *fnPtr : 8]` (24 bytes each on 64-bit) and 4th argument (`x3`/`rcx`) is `nMethods`! Read that struct array via `re_read_bytes` to map every Java `native` method straight to its stripped `.so` function VA!
3. **Unity `IL2CPP` & Flutter (`libapp.so`)**:
   - **Unity**: pair `lib/arm64-v8a/libil2cpp.so` with `assets/bin/Data/Managed/Metadata/global-metadata.dat` (magic `0xFAB11BAF` — if magic differs, `il2cpp_init` XOR/XXTEA-decrypts `global-metadata.dat` at startup; reverse the loader first!).
   - **Flutter**: `libflutter.so` = engine (ignore); `libapp.so` = AOT-compiled Dart snapshot (`_kDartIsolateSnapshotInstructions`).

---

## 5. .NET Assemblies (`dnSpy`, Costura & Dynamic Stage Loading)

1. Run `re_inspect_artifact` (extracts ECMA-335 `#~` / `#Strings`, `TypeNames`, `AssemblyRefs`, `EntryPointToken`) and `re_run_static_provider(provider="dnspy")`.
2. **Packed / Embedded Stage-2 Assemblies**:
   - **`Costura.Fody`**: embeds dependencies as deflate-compressed resources named `costura.<name>.dll.compressed`! Decompress via Python `zlib.decompress(raw, -15)` in `re_python_solve` -> save to `ARTEX_EXTRACT_DIR` -> decompile child DLL!
   - **`Assembly.Load(byte[])` / `MethodInfo.Invoke`**: trace the resource stream (`GetManifestResourceStream`) + AES/XOR decryptor feeding `Assembly.Load`, decode statically in `re_python_solve`, and ingest the stage-2 assembly!
   - **Mixed-Mode C++/CLI & NativeAOT**: if `COR20` flags lack `ILONLY` or NativeAOT (`RTRHeader`) is present, analyze native code with `ida` alongside metadata.

---

## 6. Raw Firmware Images, Game ROMs & Binary Protocol Reconstruction

> **Decompiler Note**: Always use `provider="ida"` (with `target_addresses="0x..."` on binaries `> 5 MiB`) for standard native binaries (`x86`, `x64`, `ARM`, `ARM64`). Reserve `provider="ghidra"` **strictly** for game console ROMs (GBA/NDS/N64/PSX/SNES/GB) or exotic MCU/DSP ISAs (SuperH, Tricore, Xtensa, PIC, 8051) that IDA cannot load.

### 6.1 Determining Base Load Address of Headerless `.bin` Firmware
When given a raw `.bin` MCU/bootloader image with **no ELF/PE headers** (`ImageBase` unknown, so all absolute pointers/xrefs fail if loaded at `0x0`):
1. **ARM Cortex-M Vector Table Check (Offset `0x0`)**:
   - Word `0` (`0x00`): Initial `MSP` (e.g. `0x20020000` -> SRAM).
   - Word `1` (`0x04`): `Reset_Handler | 1` (Thumb bit `0` = `1`, e.g. `0x08000189` -> Flash base is `0x08000000` on STM32! Common bases: STM32 `0x08000000`, Nordic nRF `0x00000000`, NXP/LPC `0x00000000` or `0x1A000000`, ESP32 `0x400D0000`/`0x3F400000`, U-Boot ARM `LoadAddr` in `uImage` header).
2. **Literal-Pool String Pointer Alignment (`re_python_solve`)**:
   - Collect file offsets `S = {s_1, s_2, ...}` of ASCII strings inside the `.bin` and all 32-bit aligned words `W` in the image whose high byte looks like a flash region (`0x08xxxxxx`, `0x80xxxxxx`, `0x40xxxxxx`). Compute histogram of `(w - s)` over pairs: the sharp peak IS the exact **Base Load Address**!

### 6.2 Wire Protocol & File Format State-Machine Recovery
- Trace from ingress (`recv`, `read`, `fread`, `mmap`, `USB/UART RX`) through **`Framing -> Header Parse -> Length/Checksum Check -> Opcode Dispatch -> TLV/Field Decode`**:
  - Always check **byte order** (`ntohl`/`ntohs` / `__builtin_bswap32` = Big-Endian network order vs raw struct cast = Little-Endian).
  - Document recovered specs with exact byte-offset tables: `[Offset | Size | Endian | Field | Validation / Constraints | Handler VA]`.

---

## 7. Desktop WebView Apps (Tauri, Electron, Wails) & Embedded V8 / JS-Native Bridges

Modern cross-platform binaries (`15–80 MiB` stripped Rust/C++/Go executables) frequently bundle a web frontend (`HTML/JS/WASM`) PLUS native Rust/C++ host logic (`tauri::command`, `embedded V8`, `QuickJS`). **Never run whole-binary auto-analysis on a 20+ MB WebView/V8 binary!**

### 7.1 Tauri (`tauri-codegen` / `wry` / `tao`) — Headerless Raw-Brotli Asset Table
1. **Why Archive Scanners Fail on Tauri**:
   - Tauri does **NOT** embed a `.zip`, `.tar`, or `.gz` archive! Scanning for `PK\x03\x04` or `\x1f\x8b` will always fail because `tauri-codegen` compresses each frontend file (`index.html`, `/assets/*.js`, `.wasm`, `.css`) at compile time using **headerless raw Brotli** (`brotli.decompress(blob)` — raw Brotli has **no magic bytes**!).
2. **Exact Static Asset Table Recovery (`re_python_solve` with `lief` + `brotli`)**:
   - In compiled Rust (`ELF` `.rodata` + `.data.rel.ro`, or `PE` `.rdata`), Tauri stores an asset map linking each asset path `&str` `(path_va, path_len)` to its compressed `&[u8]` slice `(blob_va, blob_len)`!
   - Run this exact structural recovery pattern in `re_python_solve`:
     ```python
     import os, struct, brotli, lief

     path = os.environ["ARTEX_ARTIFACT_PATH"]
     out_dir = os.environ["ARTEX_EXTRACT_DIR"]
     raw = open(path, "rb").read()
     bin_obj = lief.parse(path)

     # Build fast VA <-> file_offset helpers from LIEF segments/sections
     def off_to_va(off):
         for s in bin_obj.sections:
             if s.offset <= off < s.offset + s.size:
                 return s.virtual_address + (off - s.offset)
         return None

     def va_to_off(va):
         for s in bin_obj.sections:
             if s.virtual_address <= va < s.virtual_address + s.size:
                 return s.offset + (va - s.virtual_address)
         return None

     # 1. Locate candidate asset path strings ("/index.html", "index.html", "/assets/...")
     # 2. Scan .data.rel.ro / .rdata for 64-bit LE Rust slice descriptors: [ptr_va:8][len:8]
     #    Adjacent or table-paired descriptors [blob_va:8][blob_len:8] hold raw Brotli data!
     for sec in bin_obj.sections:
         if sec.size < 32 or sec.offset == 0:
             continue
         buf = raw[sec.offset : sec.offset + sec.size]
         for i in range(0, len(buf) - 32, 8):
             p_va, p_len, b_va, b_len = struct.unpack_from("<QQQQ", buf, i)
             if 1 <= p_len <= 200 and 8 <= b_len <= 20_000_000:
                 p_off, b_off = va_to_off(p_va), va_to_off(b_va)
                 if p_off and b_off and p_off + p_len <= len(raw) and b_off + b_len <= len(raw):
                     s = raw[p_off : p_off + p_len]
                     if s.startswith(b"/") and all(32 <= c < 127 for c in s):
                         try:
                             dec = brotli.decompress(raw[b_off : b_off + b_len])
                             safe_name = "tauri_" + s.decode().strip("/").replace("/", "_")
                             open(os.path.join(out_dir, safe_name), "wb").write(dec)
                             print(f"Extracted {s.decode()} -> {safe_name} ({len(dec)} B)")
                         except Exception:
                             pass
     ```
   - Also check whether `(path_va, path_len)` and `(blob_va, blob_len)` are separated by a PHF (`phf::Map`) hash/displace field (`+8` or `+16` bytes stride) if not directly adjacent (`<QQQQ`)!
3. **Tauri Native IPC Commands (`#[tauri::command]` / `invoke("cmd_name", args)`)**:
   - Once `index.html` / `app.js` is extracted, search JS for `__TAURI__.invoke`, `__TAURI_INTERNALS__.invoke`, or `window.__TAURI__`.
   - Find the exact command name strings in native `.rodata` via `re_search_strings`, locate the Rust handler `VA` in the `invoke_handler` dispatch function, and decompile ONLY that `VA` with `re_run_static_provider(provider="ida", target_addresses="0x...")`!

### 7.2 Electron (`app.asar` / V8 `.jsc`) & Wails (`embed.FS`)
- **Electron**: extract `resources/app.asar` (`[4B header_pickle_sz][4B json_pickle_sz][4B json_str_len][json]` + concatenated files starting at `8 + json_pickle_sz`). If `.js` files only load `.jsc` (`bytenode`), match the exact Electron/Node V8 version header (`magic + version_hash` at bytes `0..12`).
- **Wails (Go)**: assets sit uncompressed or gzip-compressed inside Go `embed.FS` in `.rodata`; locate `index.html` via `re_search_strings` and slice directly via explicit Go `(ptr, len)` descriptors.

### 7.3 Embedded V8 / QuickJS / JSC — Host-Replaced Callback & Built-In Trap!
When a binary statically embeds **V8** (`v8-embedded`: `v8::Isolate`, `v8::FunctionTemplate`, `v8::ObjectTemplate`), **QuickJS** (`JS_NewCFunction`), or **JavaScriptCore**:
1. **Never Trust Standalone JS Execution Alone (Classic Decoy Trap!)**:
   - Extracted JS may look 100% standard (calling `Math.min`, `Array.prototype.sort`, `String.prototype.replaceAll`, `Number.isInteger`, or global helpers), yet running it in stock Node/Python produces a **fake flag or wrong state** because the native C++/Rust host **overrides built-in JS functions or injects native `FunctionTemplate` callbacks** before running the script!
2. **Why Naive String Xrefs Fail in Embedded V8**:
   - Statically linked V8 (`15–30 MiB`) contains thousands of internal built-in name strings (`"min"`, `"replaceAll"`, `"sort"`). Searching xrefs to `"min"` only hits V8's internal bootstrapper table — NOT the user's hook!
3. **How to Locate the Real Native JS Callbacks Fast**:
   - Start from the user entrypoint (`main` / Rust `main` via `__libc_start_main` `rdi` argument or panic `src/main.rs` xrefs — outside V8's giant C++ region!).
   - Follow isolate/context setup right before script compilation (`v8::Script::Compile` / `Run` or embedded JS string `VA` xref!).
   - Scan instructions in that user-code neighborhood (`re_python_solve` + `capstone`) for repeated callback-registration patterns:
     - `lea rdx/rsi/rax, [rip + callback_fn]` feeding `v8::FunctionTemplate::New` / `SetNativeDataProperty` / `Set`, OR a static struct table of `(js_name_ptr, js_name_len, native_fn_va)`.
   - Decompile **only** the user setup function and each registered `callback_fn` VA via **`re_run_static_provider(provider="ida", target_addresses="0x...,0x...")`** (runs with `-a-` in ~3 seconds without analyzing 20 MB of V8!).
   - Verify exact argument unwrapping (`FunctionCallbackInfo<Value>`: `args[0]`, `Int32Value` vs `NumberValue`, return via `GetReturnValue().Set(...)`) and port the **true** native callback semantics into your `re_python_solve` solver!
