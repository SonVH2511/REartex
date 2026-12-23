# Mobile & Managed Runtimes: Android APK/JNI/IL2CPP & .NET

## 1. Android APK, JNI `RegisterNatives`, Unity IL2CPP & Flutter

1. **Java/Kotlin Layer (`jadx`)**:
   - Run `re_run_static_provider(provider="jadx")`. Inspect `AndroidManifest.xml` (`application android:name` for custom `Application.attachBaseContext` packer hooks), exported `Activity`/`Receiver`/`Service`, `res/values/strings.xml`, and `assets/`.
2. **Crossing the JNI Bridge (`Java <-> lib*.so`)**:
   - Extract `lib/arm64-v8a/lib*.so` (or `x86_64`) from the APK ZIP via `re_python_solve` into `ARTEX_EXTRACT_DIR` so it becomes a first-class ELF artifact.
   - **Static JNI**: exported `Java_<pkg>_<Class>_<method>(JNIEnv *env, jobject thiz, arg1, ...)` — `arg1` is the **3rd parameter** (`x2` ARM64, `rdx` x86-64).
   - **Dynamic Obfuscated JNI (`JNI_OnLoad` -> `RegisterNatives`)**:
     - Inspect `JNI_OnLoad(JavaVM *vm, void *reserved)`.
     - Inside `JNIEnv` vtable, `RegisterNatives` is at **`(*env)[215]`** (`0x6B8` 64-bit, `0x35C` 32-bit).
     - Its 3rd arg (`x2`/`rdx`) points to `JNINativeMethod[]` (`[name:8][sig:8][fnPtr:8]`, 24B each on 64-bit) and 4th arg (`x3`/`rcx`) is `nMethods`. Read that array via `re_read_bytes` to map every Java `native` method straight to its stripped `.so` VA.
3. **Unity `IL2CPP` & Flutter**:
   - **Unity**: pair `libil2cpp.so` with `assets/bin/Data/Managed/Metadata/global-metadata.dat` (magic `0xFAB11BAF`; if altered, reverse `il2cpp_init`'s decryption loop first).
   - **Flutter**: `libflutter.so` is the engine; `libapp.so` holds the AOT Dart snapshot (`_kDartIsolateSnapshotInstructions`).

---

## 2. .NET Assemblies (`dnSpy`, Costura & Dynamic Stage Loading)

1. Run `re_inspect_artifact` (extracts ECMA-335 `#~`/`#Strings`, `TypeNames`, `AssemblyRefs`, `EntryPointToken`) and `re_run_static_provider(provider="dnspy")`.
2. **Embedded / Packed Stage-2 Assemblies**:
   - **`Costura.Fody`**: embeds dependencies as raw deflate resources named `costura.<name>.dll.compressed`. Decompress with `zlib.decompress(raw, -15)` in `re_python_solve` -> save to `ARTEX_EXTRACT_DIR` -> decompile child DLL.
   - **`Assembly.Load(byte[])` / `MethodInfo.Invoke`**: trace `GetManifestResourceStream` + AES/XOR decryptor statically in `re_python_solve`, save decoded bytes to `ARTEX_EXTRACT_DIR`, and analyze the child assembly (never load into memory).
   - **Mixed-Mode C++/CLI & NativeAOT**: when `COR20` lacks `ILONLY` or `RTRHeader` is present, analyze native code with `ida`/`ghidra` alongside metadata.
