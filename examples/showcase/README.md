# REartex Showcase Tasks

This folder contains **15 sanitized, read-only reverse engineering tasks** you can import into a local REartex instance to explore the UI (Overview, Flow / Report Flow, Artifacts & Decompiled Symbols, Findings, IOCs, C2 Commands, Threat Intelligence Sources & Claims, PoC Gallery, and Client Reports) without running an agent or providing malware samples.

> **Safety & Privacy Notice**
> - **Zero binaries, archives, or scripts are shipped.** There are no `.exe`, `.apk`, `.dll`, `.zip`, `.rar`, `.i64`, or solver scripts in this bundle.
> - **Malware indicators:** Client reports and `re_iocs.defanged` use defanged schemes and domains (`hxxp://`, `hxxps://`, `fxp://`, `[.]`). Canonical indicator strings remain in `re_iocs.value` and decompiled snippets inside `showcase_tasks.json.gz`, with the Android dropper's Telegram bot token secret redacted (`<REDACTED_BOT_TOKEN>`) in both text and its PoC PNG.
> - **No private or runtime data:** Activity traces, LLM transcripts/usage, server logs, side-question sessions, credentials, local host paths, and internal agent metadata are excluded.

## Included Tasks (15)

| # | Category | Task Name |
|---:|---|---|
| 1 | CTF (Flare-On) | `Flare-On #1 — flarecaptcha` |
| 2 | CTF (Flare-On) | `Flare-On #2 — GhostStream` |
| 3 | CTF (Flare-On) | `Flare-On #3 — flareon13_doc` |
| 4 | CTF (Flare-On) | `Flare-On #4 — ToxicMiner` |
| 5 | CTF (Flare-On) | `Flare-On #5 — catthief` |
| 6 | CTF (Flare-On) | `Flare-On #6 — ThreatInvaders` |
| 7 | CTF (Flare-On) | `Flare-On #7 — FlareCalc` |
| 8 | CTF (Flare-On) | `Flare-On #8 — crux` |
| 9 | CTF (Flare-On) | `Flare-On #9 — NeonOutRun` |
| 10 | CTF (RE) | `RE Challenge: venom (FlagApp.exe + venom.paper)` |
| 11 | CTF (RE) | `RE Challenge: re_fk3 (re_fk3.exe)` |
| 12 | CTF (RE) | `RE Challenge: vault0_themidaprotect` |
| 13 | CTF (RE) | `RE Challenge: CUR53D_ENTR0PY` |
| 14 | Malware | `Malware Analysis: Android Dropper (sample.apk)` (6 PoC PNGs + client report) |
| 15 | Malware / CTI | `Malware & Campaign Analysis: NemesIIS Autohunt (CVE-2026-142748)` (30 PoC PNGs + 15 TI sources + client report) |

## Contents

- `showcase_tasks.json.gz` — Portable, gzip-compressed snapshot of the 15 tasks (only referenced `re_symbols` and entry points are kept; `re_xrefs` are omitted to keep the repository lightweight).
- `pocs/task_14/` and `pocs/task_15/` — 36 PoC screenshot PNGs referenced by the two malware reports.
- `load_showcase.py` — Pure Python 3 standard-library loader (zero `pip` dependencies; requires `psql`).

## Quick Start

1. Start REartex at least once so PostgreSQL is running and migrations (`>= 25`) are applied.
2. Run `load_showcase.py` from the repository root (it auto-detects `config.json` and `./data`):

**Windows (PowerShell):**

```powershell
python .\examples\showcase\load_showcase.py --config .\config.json --data-dir .\data
```

If `psql.exe` is not on your `PATH`, pass `--psql "C:\path\to\psql.exe"`.

**Linux / macOS:**

```bash
python3 ./examples/showcase/load_showcase.py --config ./config.json --data-dir ./data
```

### Loader Guarantees & Useful Flags

- **Idempotent:** Re-running skips any active task whose name already exists.
- **Safe on populated databases:** Dynamically offsets all IDs above `MAX(id)`, remaps inline `fact:N` / `finding:N` / `src:N` / `claim:N` / `poc:N` / `art:N` references, reuses existing `re_artifacts` by `sha256`, wraps everything in a single `BEGIN; ... COMMIT;` transaction, and resets PostgreSQL sequences.
- `--dry-run` — Print the remapping plan without modifying PostgreSQL or copying PNGs.
- `--sql-out showcase.sql` — Dump the generated transactional SQL script (combine with `--dry-run --assume-empty` to inspect SQL offline without connecting to PostgreSQL).
- `--host`, `--port`, `--user`, `--password`, `--dbname`, `--sslmode` — Override `config.json` or standard `PG*` environment variables.

## What Works Without Binaries

| UI Feature / Tab | Status | Notes |
|---|---|---|
| Task list, Overview, Goals & Findings | Full | All 15 tasks are marked `done` and `paused`. |
| Artifacts metadata & kept decompiled symbols | Partial | Displays the 40 artifact records, 344 referenced/entry symbols, 236 task overrides, and 282 annotations. Unreferenced symbols and `re_xrefs` are omitted. |
| Execution Flow & Report Flow | Full | Rendered from stored graph JSON and SVG caches. |
| IOCs, C2 Commands, TI Sources & Claims | Full | Complete for the malware showcase tasks. |
| PoC Gallery & Client Reports (Markdown / DOCX / ZIP) | Full | 36 PoC PNGs are copied into `<data-dir>/tasks/task_<id>/pocs/`; `approved_assets` digests are pre-pinned. |
| Re-running IDA/Ghidra/JADX, IDB mutate, binary hex/download, xrefs | Unavailable | Requires the original binary files on disk, which are intentionally excluded. |
