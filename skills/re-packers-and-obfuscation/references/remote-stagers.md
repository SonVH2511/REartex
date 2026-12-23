# Remote Stagers & Droppers — Safe Passive Stage-N Workflow

When static analysis of a dropper/stager (`.apk`, `.exe`, `.dll`, `.js`, `.ps1`, `.vbs`, `.hta`, macro, or shellcode) shows that **Stage-N is fetched remotely** and decrypted/unpacked/loaded into memory:

## Absolute Rule — Zero Dropper Execution & Zero Memory Loading
Never execute the dropper or invoke `IEX`, `eval`, `exec`, `Assembly.Load`, `InMemoryDexClassLoader`, `LoadLibrary`, or `VirtualAlloc` + `CreateThread` on fetched bytes. Reverse the staging protocol statically first, then replay **only** read-only HTTP/socket fetch + offline decryption into `os.environ["ARTEX_EXTRACT_DIR"]` (auto-ingested into REartex's read-only encrypted Quarantine Vault).

## 5-Step Passive Retrieval Workflow

1. **Reverse Exact Staging Spec Statically**: recover URLs/IPs/ports, HTTP methods, required headers (`User-Agent`, `Cookie`, `Referer`, auth tokens), multi-step handshake paths, archive password, and decryption/decompression algorithm (XOR/RC4/AES/HMAC/gzip/zlib).
2. **Respect `network_policy`**:
   - `network_policy == "restricted"` (authorized passive fetch): run a clean, non-executing Python fetcher via `re_python_solve` (honoring `HTTP_PROXY`/`HTTPS_PROXY` if set, timeout `<= 30s`, bounded read `<= 50 MiB`, synthetic/hardcoded parameters only — **zero real host data**, never hitting destructive/alerting endpoints).
   - `network_policy == "offline"` (airgap): send **zero** external requests; record the verified passive fetcher script + protocol spec in a Fact/Annotation for operator authorization and state the external stage boundary.
3. **Quarantine Raw + Decrypted Bytes to `ARTEX_EXTRACT_DIR`**: write both the raw downloaded response (`stage_next_raw.bin`) and any statically decrypted/extracted child binary using pure file I/O + pure Python crypto (`pycryptodome`, `zipfile`/`pyzipper`, `zlib`).
4. **Verify & Recurse Statically**: record hashes (`MD5`/`SHA-1`/`SHA-256`), HTTP status, defanged URL, response size, and magic header (`PK\x03\x04`, `MZ`, `dex\n`, `\x7fELF`), then run REartex static providers on the newly ingested child artifact.
5. **Handle Dead / Gated C2 Honestly**: if the server returns 404/403/timeout/geofence decoy bytes, record the exact HTTP status and response hash as verified evidence rather than speculating about Stage-N behavior.
