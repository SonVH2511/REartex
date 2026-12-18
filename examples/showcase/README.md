# REartex Showcase Tasks

This folder contains **15 sanitized, read-only reverse engineering tasks** you can import into a local REartex instance to explore the UI (Overview, Flow / Report Flow, Artifacts & Decompiled Symbols, Findings, IOCs, C2 Commands, Threat Intelligence Sources & Claims, PoC Gallery, and Client Reports) without running an agent or providing malware samples.

> **Safety & Privacy Notice**
> - **Zero binaries, archives, or scripts are shipped.** There are no `.exe`, `.apk`, `.dll`, `.zip`, `.rar`, `.i64`, or solver scripts in this bundle.
> - **Malware indicators:** Client reports and `re_iocs.defanged` use defanged schemes and domains (`hxxp://`, `hxxps://`, `fxp://`, `[.]`). Canonical indicator strings remain in `re_iocs.value` and decompiled snippets inside `showcase_tasks.json.gz`, with the Android dropper's Telegram bot token secret redacted (`<REDACTED_BOT_TOKEN>`) in both text and its PoC PNG.
> - **No private or runtime data:** Activity traces, LLM transcripts/usage, server logs, side-question sessions, credentials, local host paths, and internal agent metadata are excluded.

## Included Tasks (15)

[![REartex task list preview showing the showcase CTF and malware analyses](../../docs/images/reartex/showcase-tasks.jpg)](../../docs/images/reartex/showcase-tasks.jpg)

*Workspace task list preview. This bundle includes 15 of these tasks with IDs normalized to `1–15` (omitting the older duplicate draft `#528`, the unfinished `PhantomSiit4` entries, and token-usage/runtime logs).*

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

## Comparing Harness Evolution: Task `#14` vs Task `#15`

You can open Task `#14` (`Android Dropper`) and Task `#15` (`NemesIIS Autohunt`) side by side to see how REartex's agent harness, visual PoC pipeline, and reporting skills progressed across four releases (`v1.0.0` → `v1.3.0`) plus the latest `main` update. Because the two tasks differ in platform and scope (single Android sample vs. Windows/IIS campaign), this is an illustration of harness and workflow maturity rather than a controlled benchmark on the same binary:

| Dimension | `#14` Android Dropper (`sample.apk`) · `2026-12-05..07` (pre-`v1.0.0`) | `#15` NemesIIS Autohunt (`CVE-2026-142748`) · `2026-12-18` (post-`v1.3.0` / `main`) |
| --- | --- | --- |
| PoC & visuals | 6 long `jadx` captures combining multiple behaviors | 30 focused, headerless visuals (`reartex_viewer`, `report_snippet` with highlights/callouts, `report_world-map`) |
| Symbol renaming & sync | 0 `re_task_symbol_overrides` (18 annotations) | 108 `re_task_symbol_overrides` synced with IDA/viewer (19 annotations) |
| Threat Intelligence | 0 structured sources, 0 claims | 15 structured sources (10 `full_text_read`), 9 scoped claims |
| Flow diagrams | `Execution Flow` only (8 stages) | Decoupled `Execution Flow` (13 stages) + `Report Flow` (10 stages, 3 swimlane zones) |
| Asset pinning & delivery | Originally empty `approved_assets` *(7 digests pinned when packaging)* | 31 pre-pinned `approved_assets` (`report_flow.png` + 30 PoCs); audit tables kept out of client prose |

| `#14` Flow (pre-`v1.0.0`, single-zone linear) | `#15` Report Flow (post-`v1.3.0`, 3-zone swimlane) |
| :---: | :---: |
| [<img src="../../docs/images/reartex/report-flow.png" width="460" alt="Task 14 single-zone linear Android Dropper infection flow">](../../docs/images/reartex/report-flow.png) | [<img src="../../docs/images/reartex/report-flow-nemesiis.png" width="460" alt="Task 15 three-zone swimlane NemesIIS Autohunt report flow">](../../docs/images/reartex/report-flow-nemesiis.png) |

| `#14` PoC (long plain `jadx` capture) | `#15` PoCs (focused viewer snippet + offline world map) |
| :---: | :---: |
| [<img src="pocs/task_14/poc_1796655073310_stage-2_targeted_google_play_protect.png" width="460" alt="Task 14 plain multi-method JADX capture without highlights">](pocs/task_14/poc_1796655073310_stage-2_targeted_google_play_protect.png) | [<img src="pocs/task_15/poc_1797558955556_iis_exe_ram-gated_manifest_selection.png" width="460" alt="Task 15 headerless focused code PoC with renamed functions, highlights, and callouts">](pocs/task_15/poc_1797558955556_iis_exe_ram-gated_manifest_selection.png)<br><br>[<img src="pocs/task_15/poc_1797558752532_sihosts_exe_weighted_target_country_.png" width="460" alt="Task 15 offline Natural Earth world map of weighted target countries">](pocs/task_15/poc_1797558752532_sihosts_exe_weighted_target_country_.png) |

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
