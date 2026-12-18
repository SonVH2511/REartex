<div align="center">

<img src="web/public/logo.png" width="84" alt="REartex logo" />

# REartex

**Reverse engineering for analysts and AI agents.**

Map a program’s execution, trace each finding back to the bytes, and hand the investigation to another analyst or agent.

[![License](https://img.shields.io/badge/license-AGPL--3.0-6b34db)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26.11-00ADD8)](go.mod)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1)](docker-compose.yml)
[![MCP](https://img.shields.io/badge/MCP-stdio-218759)](cmd/reartex-mcp/)

[Latest release](#latest-release) · [Windows desktop](#windows-desktop) · [Quick start](#quick-start) · [Showcase tasks](#showcase-tasks) · [Screenshots](#screenshots) · [How it works](#how-it-works) · [Features](#features) · [Installation](#installation) · [Configuration](#configuration) · [Troubleshooting](#troubleshooting)

**[How I built REartex](https://sonvh2511.github.io/post/?slug=blog4)** · Read the design story on my blog (in Vietnamese).

</div>

---

REartex extends [ARTEX](https://github.com/BaaRai/ARTEX) with a self-hosted workspace for binary analysis. Each task keeps the files, analysis history, annotations and evidence together, so a reviewer can check a conclusion without replaying the entire session.

- **Execution Flow** maps the stages of a program, including branches and the evidence for each transition.
- **Exploration Graph** connects goals, work in progress, observations and findings.
- **Analysis Coverage** shows which stages have supporting evidence and which records need review.
- **Binary topology** lets you follow a call across modules and open the corresponding code.
- **Report workbench** turns verified findings and external intelligence into client-ready Markdown, Word (`.docx`), and `.zip` deliverables with decoupled multi-zone / branched Report Flow diagrams, traceable `[1]`/`[2]` citations verified on export, deobfuscated code PoCs, C2 command tables, and verified auto-defanged IOCs.
- **Agent handoff** lets a new reviewer pick up the same task through the web UI, CLI or MCP.

---

## Latest Release

**v1.3.0** · 16 December 2026

- **Structured intelligence sources, scoped claims & mandatory citation integrity (migration `0023`)**: added `/api/tasks/{id}/re/sources` (no blanket source-level `verified` flag) and `/api/tasks/{id}/re/claims` with unified secondary-chain deduplication (`AnalyzeSupportingObservations`, excluding unknown origins and `contradicts`/`limits` from independent counts); converted internal `fact:<id>`/`finding:<id>`/`src:<id>`/`claim:<id>` tokens into readable `[1]`, `[2]` citations with a backward-traceable reference table; and enforced pre-export & post-export citation verification (reading back `report.md` from generated `.zip` and structured XML from `.docx`) on all final exports (`422` line-numbered UI alert, `?mode=draft` warning path for WIP drafts).
- **Decoupled Report Flow & branched / swimlane SVG renderer (`reartex-flow-svg:v3`, migration `0024`)**: separated client-report diagrams (`re_report_flow_graphs`, `/api/tasks/{id}/re/report-flow`) from Binary Topology's `Execution Flow` with one-way `Seed from Execution Flow` (`409` overwrite guard) and non-destructive `source_changed` drift warnings; added `InspectFlowGraphTopology` diagnostics (`linear_chain` / `branched_dag` / `multi_zone_swimlane`); upgraded `re/flow_svg.go` with horizontal multi-zone swimlanes (`stage.zone`), left-to-right fork/join DAG columns with orthogonal elbows, inline `stage.substeps`, and visible `evidence_refs` provenance badges (`src:`/`claim:` resolution); and pinned `assets/report_flow.png|svg` in `approved_assets` and `bundle_hash`.
- **Research methodology, Vietnamese editorial workflow & MCP/API parity (37 MCP tools)**: added `skills/malware-report/references/campaign-intel.md`, `editorial-examples.md`, and `full-report-example-vi.md` (complete synthetic Vietnamese client report with editorial commentary); aligned RE prompts, `writing.md`, `coverage.md`, and `/api/brain/docs` around a 4-pass Researcher → Analyst → Writer → Reviewer workflow; and added 7 new MCP tools (`reartex_record_intel_source`, `reartex_record_intel_claim`, `reartex_render_report_citations`, `reartex_validate_report_citations`, `reartex_get_report_flow`, `reartex_set_report_flow`, `reartex_seed_report_flow`).
- **Confined scratch & staging inside `dataDir`**: routed temporary archive extraction, tool scratch, and solver staging into `data/staging` and `data/artifacts/.staging` (`re/scratch.go`) with explicit `TEMP`/`TMP`/`TMPDIR` overrides instead of host `%TEMP%`.

### Since v1.3.0 (on `main`)

- **IDB sync integrity & richer IDA mutations (migration `0025`)**: validates staged, baseline, and task-private `.i64` files (quarantining corrupt task overlays separately from healthy baselines), reports honest batch sync counts and warnings (including the 50-caller refresh cap), and expands `re_idb_ops` with `define_type`, `set_num_format`, and Hex-Rays `L<n>` comments.
- **Evidence-verified report visuals & cleaner client deliverables**: separates client-facing prose from internal audit tables, hides internal evidence badges on exported Report Flow SVGs, removes decorative PoC header bars, adds offline `reartex_render_snippet` and `reartex_render_world_map` (Natural Earth 1:110m) MCP tools, fixes DOCX nested inline formatting and escaped table pipes, and warns when recorded intelligence sources exist with zero citations and no external reference URLs.
- **Split `threat-intelligence` skill & lean `malware-report`**: extracted OSINT source evaluation and synthesis into a peer `skills/threat-intelligence/` skill (registered in default `builtinSkillVisibility`), replacing the older `campaign-intel.md`, `editorial-examples.md`, and `full-report-example-vi.md` references under `skills/malware-report/`, and streamlined `malware-report/` into Vietnamese docs focused on one-image-one-behavior PoCs and explicit scheme + domain defanging.
- **15 sanitized showcase tasks ([`examples/showcase/`](examples/showcase/))**: added a portable, binary-free snapshot of 13 CTF RE tasks and 2 malware analyses (36 PoC PNGs) with a zero-dependency Python 3 loader (`load_showcase.py`).

## Quick start

| What you want to do | Start here |
| --- | --- |
| Explore the interface without installing anything | Browse the [screenshot gallery](#screenshots) below for the full RE workspace, topology, and report workbench views. |
| Find the Windows app | [Windows desktop](#windows-desktop) builds a single `REartex.exe` containing both the desktop window and the embedded server (`REartex.exe --server`). |
| Check a result in an existing workspace | Follow the [sample task](#first-task) below to inspect a synthetic PE binary without needing a database or model. |
| Load 15 real example tasks locally | Import the sanitized [showcase tasks](#showcase-tasks) (no binaries or scripts; Python 3 stdlib + `psql`). |

### Try the sample without a server

The following example inspects a [synthetic DLL](re/fixtures.go) with Go 1.26.11 or later. It runs in a terminal and needs no database or model. The expected result is a file and a printed address.

```sh
git clone https://github.com/SonVH2511/REartex.git
cd REartex
mkdir example
```

<details>
<summary>Save the sample as <code>example/main.go</code> and check the expected output</summary>

```go
package main

import (
	"fmt"
	"log"
	"os"

	"github.com/Autumn-27/artex/re"
)

func main() {
	data := re.BuildBenignPE64Fixture()
	result, err := re.InspectBytes(data, "fixture.dll")
	if err != nil {
		log.Fatal(err)
	}

	file := result.Artifact
	fmt.Printf("%s %d-bit, %d bytes\n", file.Format, file.Bits, file.Size)
	fmt.Println("SHA-256", file.SHA256)
	va, section, err := result.AddressMap.ResolveFileOffsetToVA(0x400)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("File offset 0x400 maps to %s at %#x\n", section, va)
	if err := os.WriteFile("fixture.dll", data, 0600); err != nil {
		log.Fatal(err)
	}
}
```

The import path follows [go.mod](go.mod). The sample builds the DLL as data and inspects it without executing it.

Expected output

```text
pe 64-bit, 4096 bytes
SHA-256 252b0e16efb7423d567d7cd8901ec41d43108cf43b01bb4e77d61278a50b8dca
File offset 0x400 maps to .text at 0x180001000
```

The section table places `.text` at file offset `0x400` and relative virtual address (RVA) `0x1000`. Adding the image base `0x180000000` gives virtual address (VA) `0x180001000`. All three coordinates point to the start of the same instruction sequence. Recording the address type makes a note reproducible across viewers.

</details>

```sh
cd example
go run .
```

The sample writes `example/fixture.dll` and maps file offset `0x400` to `.text` at `0x180001000`. To open the file in the web UI, see [Installation](#installation).

## Showcase tasks

To explore the live web UI on completed investigations without supplying binaries or running an agent, import the **15 sanitized, read-only tasks** in [`examples/showcase/`](examples/showcase/) (~10 MB total: `showcase_tasks.json.gz` + 36 PoC PNGs). It covers Flare-On `#1–#9`, `venom`, `re_fk3`, `vault0_themidaprotect`, `CUR53D_ENTR0PY`, `Android Dropper (sample.apk)`, and `NemesIIS Autohunt (CVE-2026-142748)`.

[![REartex task list preview showing the showcase CTF and malware analyses](docs/images/reartex/showcase-tasks.jpg)](docs/images/reartex/showcase-tasks.jpg)

*Workspace task list overview. The portable bundle includes 15 of these tasks with IDs normalized to `1–15` (omitting the older duplicate draft `#528`, the unfinished `PhantomSiit4` entries, and token-usage/runtime logs).*

- **No binaries or runtime data:** excludes `.exe`, `.apk`, `.dll`, archives, `.i64` caches, solver scripts, `re_xrefs`, unreferenced symbols, activity traces, LLM records, server logs, and credentials. Malware indicators in client reports and `re_iocs.defanged` are defanged (`hxxp://`, `hxxps://`, `fxp://`, `[.]`), and the Android dropper's Telegram bot token secret is redacted (`<REDACTED_BOT_TOKEN>`) in both JSON and its PoC PNG.
- **Safe & idempotent loader:** requires only Python 3 (stdlib) and `psql`, skips tasks whose active name already exists, remaps all IDs/FKs and inline `fact:N` / `src:N` / `poc:N` references above `MAX(id)`, reuses existing `re_artifacts` by `sha256`, and runs inside a single transaction.

After starting REartex once (so PostgreSQL migrations `>= 25` are applied), load the bundle from the repository root:

```sh
python3 ./examples/showcase/load_showcase.py --config ./config.json --data-dir ./data
```

On Windows PowerShell, use `python .\examples\showcase\load_showcase.py --config .\config.json --data-dir .\data` (pass `--psql "C:\path\to\psql.exe"` if `psql` is not on `PATH`). See [`examples/showcase/README.md`](examples/showcase/README.md) for the full task table, flags (`--dry-run`, `--sql-out`), and what works without binaries on disk.

### Comparing harness evolution: Task `#14` (APK) vs Task `#15` (IIS)

Importing the showcase also lets you compare two real malware analyses side by side to see how REartex's harness, visual evidence pipeline, and reporting skills evolved across four releases (`v1.0.0` → `v1.3.0`) plus the latest `main` update. Because the two tasks differ in platform and scope (a single Android dropper vs. a Windows/IIS campaign), this comparison illustrates workflow and harness maturity rather than a controlled benchmark on the same sample:

| Dimension | `#14` Android Dropper (`sample.apk`) · pre-`v1.0.0` | `#15` NemesIIS Autohunt (`CVE-2026-142748`) · post-`v1.3.0` (`main`) |
| --- | --- | --- |
| PoC & visuals | 6 long `jadx` captures combining multiple behaviors per image | 30 focused, headerless visuals (`reartex_viewer`, `report_snippet` with highlights/callouts, `report_world-map`) |
| Symbol renaming & sync | 0 `re_task_symbol_overrides` (18 annotations) | 108 `re_task_symbol_overrides` synced with IDA/viewer (19 annotations) |
| Threat Intelligence | 0 structured sources, 0 claims | 15 structured sources (10 `full_text_read`), 9 scoped claims |
| Flow diagrams | `Execution Flow` only (8 stages) | Decoupled `Execution Flow` (13 stages) + `Report Flow` (10 stages, 3 swimlane zones) |
| Asset pinning & delivery | Originally empty `approved_assets` *(7 digests pinned on export)* | 31 pre-pinned `approved_assets` (`report_flow.png` + 30 PoCs); audit tables kept out of client prose |

| `#14` Flow (pre-`v1.0.0`, single-zone linear) | `#15` Report Flow (post-`v1.3.0`, 3-zone swimlane) |
| :---: | :---: |
| [<img src="docs/images/reartex/report-flow.png" width="460" alt="Task 14 single-zone linear Android Dropper infection flow">](docs/images/reartex/report-flow.png) | [<img src="docs/images/reartex/report-flow-nemesiis.png" width="460" alt="Task 15 three-zone swimlane NemesIIS Autohunt report flow">](docs/images/reartex/report-flow-nemesiis.png) |

| `#14` PoC (long plain `jadx` capture) | `#15` PoCs (focused viewer snippet + offline world map) |
| :---: | :---: |
| [<img src="examples/showcase/pocs/task_14/poc_1796655073310_stage-2_targeted_google_play_protect.png" width="460" alt="Task 14 plain multi-method JADX capture without highlights">](examples/showcase/pocs/task_14/poc_1796655073310_stage-2_targeted_google_play_protect.png) | [<img src="examples/showcase/pocs/task_15/poc_1797558955556_iis_exe_ram-gated_manifest_selection.png" width="460" alt="Task 15 headerless focused code PoC with renamed functions, highlights, and callouts">](examples/showcase/pocs/task_15/poc_1797558955556_iis_exe_ram-gated_manifest_selection.png)<br><br>[<img src="examples/showcase/pocs/task_15/poc_1797558752532_sihosts_exe_weighted_target_country_.png" width="460" alt="Task 15 offline Natural Earth world map of weighted target countries">](examples/showcase/pocs/task_15/poc_1797558752532_sihosts_exe_weighted_target_country_.png) |

## Screenshots

Click an image to inspect it at full resolution. The screenshots show recorded demo tasks with sanitized sample identifiers; answers, live tokens, and local installation paths are hidden.

### Analysis Coverage

Desktop layout preview showing the evidence map, linked records, and review counts.

[![Desktop layout showing the evidence map, linked records and review counts](docs/images/reartex/analysis-coverage.png)](docs/images/reartex/analysis-coverage.png)

### Execution Flow

Follow all 11 stages across three phases. The lower branch shows where the checks converge on rejection.

[![Execution flow with all 11 stages and 11 transitions](docs/images/reartex/execution-flow-overview.png)](docs/images/reartex/execution-flow-overview.png)

| Call Map | Exploration Graph |
| :---: | :---: |
| <img src="docs/images/reartex/call-map.png" width="390" alt="All 10 modules, including helper groups and standalone modules"> | <img src="docs/images/reartex/exploration-graph.png" width="530" alt="Links between goals, intents, facts and findings"><br><br>**Tool Manager**<br><br><img src="docs/images/reartex/tool-manager.png" width="530" alt="Tool icons, tags, versions and configuration status"> |

| Artifacts & metadata | Intent & activity trace |
| :---: | :---: |
| <img src="docs/images/reartex/metadata.png" width="460" alt="File identity, address mapping and analysis history"> | <img src="docs/images/reartex/intent.png" width="460" alt="Tool output and evidence attached to a completed intent"> |

| Functions & annotations | Report editor & preview |
| :---: | :---: |
| <img src="docs/images/reartex/functions-and-annotations.png" width="460" alt="A function graph alongside IDA pseudocode"> | <img src="docs/images/reartex/report.png" width="460" alt="Markdown draft with its rendered report"> |

### Malware Report Workbench

Publish verified analysis as structured client reports with a deterministic `1920×1080` flow diagram, deobfuscated code PoCs, C2 command inventory, and auto-defanged IOCs.

[![Deterministic 1920x1080 Infection Flow SVG/PNG rendered from the verified fact graph](docs/images/reartex/report-flow.png)](docs/images/reartex/report-flow.png)

| PoC evidence gallery | C2 command inventory & auto-defanged IOCs |
| :---: | :---: |
| [<img src="docs/images/reartex/report-pocs.png" width="460" alt="Deobfuscated code PoC gallery with dimensions, Word height hints, and full-size inspect viewer">](docs/images/reartex/report-pocs.png) | [<img src="docs/images/reartex/report-ioc-c2.png" width="460" alt="Structured C2 command inventory and auto-defanged IOC table with stage, role and conditions">](docs/images/reartex/report-ioc-c2.png) |

## How it works

### Execution Flow and Exploration Graph

**Execution Flow** records what the program does. The demo shows 11 stages and 11 transitions across three phases. Two checks lead to one rejection path. The flow records that ordering and the evidence supporting it. A new task starts with an empty flow.

**Exploration Graph** records how the team reached those conclusions. Parallel branches show which questions the team explored at the same time. Select an intent to see what ran, what it produced and which observations led to the next step.

### Agent handoff

The built-in planner and workers use the model configured under **System → LLM**. The internal engine stays idle until a model is available. An external agent can read the same task through the Model Context Protocol (MCP) bridge or the HTTP API. Its client still controls its own conversation, instructions, and tool permissions.

![The web workspace, MCP bridge and CLI connect to the REartex API. The API and internal workers share a task record that feeds the next reviewer's handoff.](docs/images/reartex/agent-handoff.svg)

The web UI, CLI, and MCP bridge all use the REartex API. Internal workers read and update the same task record. A reviewer can switch clients and pick up the saved work, including the evidence behind each claim. Private chat history and terminal output stay with the original client unless someone records them in the task.

For a single-agent review, pause the task's internal worker loop and check that active work has finished before handing it to an external agent. A parent agent can review the result when the client supports that workflow.

### What survives a handoff

| Record | What the next reviewer learns |
| --- | --- |
| Goal | What needs to be established and which questions remain open. |
| Intent | What a worker set out to do and its current state. |
| Activity | Which operation ran, its output, and where the execution took place. |
| Fact | An observation or inference, its evidence, and any limits on the claim. |
| Finding | A conclusion worth reporting, together with the evidence the reviewer can inspect. |

A handoff summarizes the task and can paginate older records. Follow an activity ID to read the original output. The label `backend_executed` records where an operation ran. The reviewer still needs to check whether its output supports the conclusion. A result submitted by an outside client carries `external_reported` provenance.

For example, the sample's export table supports the statement “the DLL exports `fixture_add`.” The name alone says little about the function's behavior. A useful handoff identifies the exact bytes inspected and which part of the interpretation still needs review.

## Features

### Analysis Coverage

Open **Analysis Coverage** beside **Exploration graph** in an RE task. The tab compares task goals, evidence for stages and transitions, and verified facts. Select a colored cell to see every place that cites the same record.

- **Review** lists unmet goals, active or blocked intents, and facts below the verified tier. It works before the first execution flow is published.
- **Functions** lists the nodes returned by the task topology. Select a function to inspect its code or follow its Call Chain. The separate pseudocode count measures code availability.

### Binary topology

- **Call Map** groups functions by artifact and includes unanalyzed helpers by default. **All Stages** shows all 10 modules in the demo. Select **Focus key flow** to narrow the map, then click the **noise hidden** count to restore it. **Layers** controls linked libraries separately.
- **Call Chain** is a contextual view. Open **Analysis Coverage → Functions**, select a function and choose **Call Chain**, or double-click a function in **Call Map**. The center column holds the selected function. Its callers appear on the left and outgoing references on the right.
- **Functions & annotations** places the control-flow graph beside the available pseudocode. The screenshot shows a function selected from 11,892 symbols, with its IDA pseudocode on the right.

### Artifacts and evidence

- **Static inspection** recognizes PE, ELF, Mach-O, WebAssembly, archives and several firmware containers. Available fields vary by format. Import existing analysis as JSON or use a configured analyzer for additional symbols and cross-references.
- **Findings** can include the file hash, address, byte range and tool output. Open **Details** to check those references.

### Report workbench

Open **Report** in any RE task to assemble evidence and export client deliverables across five sub-tabs:

- **Client Report**: side-by-side Markdown editor and live rendered preview, with non-destructive **Draft from Dossier** previews (Vietnamese or English), readable `[1]`/`[2]` citation rendering + backward-traceable reference tables, and export to **Word (`.docx`, Times New Roman 16pt, repeating table headers, proportional image height clamping)** or a self-contained **Markdown + assets `.zip` bundle**. Final exports enforce PoC approval, asset-hash pinning (`409`), and pre-/post-export citation verification (`422` line-numbered alerts on broken citations, with an explicit `?mode=draft` warning path for work in progress).
- **Report Flow (`1920×1080` SVG / PNG)**: decoupled from Binary Topology's Execution Flow with one-way **Seed from Execution Flow** and non-destructive `source_changed` drift warnings; renders horizontal multi-zone swimlanes (`stage.zone`), left-to-right fork/join branched DAG columns, inline substeps, dashed inferred transitions, and visible `evidence_refs` provenance badges with full-size lightbox inspection and direct SVG/PNG download.
- **PoCs**: capture 2×-DPI code screenshots directly from **Functions & Annotations** (or through `re_capture_poc` / `POST /api/tasks/{id}/re/pocs/capture`) sharing the exact syntax palette, symbol group colors, Sticky Scroll enclosing signature, and inline `decoded:` string annotations — or upload external screenshots (IDA Pro, dnSpyEx, JADX, Wireshark, Procmon). Inspect any capture in a zoomable lightbox (`Fit`, `Fit width`, `+/-`, keyboard navigation) and insert references directly into the report.
- **IOC & C2**: structured **C2 Command Inventory** distinguishing `c2_to_client`, `client_to_c2`, `sdk`, `stub`, and `unimplemented` handlers alongside trigger conditions, plus **Indicators of Compromise** with automatic endpoint defanging (`hxxp`, `[.]`), stage/role attribution, and guards against recording analyst temporary paths.
- **Tech Dump**: template-based technical Markdown dumps (`Program Documentation`, `Firmware Overview`, `Protocol & Format Specification`, `Binary Security Audit`, `Patch Comparison`, `Defensive Malware & IOC Report`, and `Analysis Notes`).

### Solver results

The solver supports `python`, `sage`, and `wsl_python` when those runtimes are available on the backend. By default, a calculation that exceeds the 30-second synchronous wait window continues as a background job. If the response has `promoted: true`, use the returned job ID to check progress before starting another run.

Resuming a calculation depends on the script saving and reading its checkpoint. The job record alone cannot reconstruct variables held only in memory. Check the reported isolation backend for each run. The task's **Offline** setting describes its network policy, while the runtime's isolation fields describe the OS protections applied to that calculation.

## Installation

The Go service stores task records in PostgreSQL and serves the web UI at [127.0.0.1:8787](http://127.0.0.1:8787) by default. The [quick start](#quick-start) also works independently of the web service.

| If you use | Check before opening the UI |
| --- | --- |
| A local build | The backend needs an existing PostgreSQL database and a matching connection configuration. The embedded build includes the frontend. A separate development UI is also available. |
| Docker Compose | The [Compose file](docker-compose.yml) defines the `postgres` and `artex` services. It requires `POSTGRES_PASSWORD` and waits for the database health check. The web service binds to loopback by default. |
| The Windows desktop launcher | The launcher checks for a local PostgreSQL instance on port `5433` and the backend on port `8787`. It expects an initialized database cluster if it needs to start PostgreSQL itself. |

On first use, the server prints a one-time setup token to its console. Open [the setup page](http://127.0.0.1:8787/setup), enter the token, and choose a password of at least 12 characters. The account name is `ARTEX`. The setup token belongs to the running server process, so use the latest console output after a restart.

### Windows desktop

**Open `REartex.exe`.** On Windows, the desktop WebView2 client and the embedded REartex web/API service are compiled into **one executable (`REartex.exe`)**.

| How you run `REartex.exe` | What it does |
| --- | --- |
| Double-click `REartex.exe` | Opens the desktop app, connects to a running local service on `127.0.0.1:8787` or starts `REartex.exe --server` in a separate process, and keeps your data in sync with web browser sessions. |
| `REartex.exe --server` | Runs the embedded web UI and HTTP API headless without opening a desktop window or tray icon (also accepts `-addr`, `-proxy`, `-data`, `--version`). |

#### Build `REartex.exe`

Use **PowerShell on Windows x64** in the folder containing `build-desktop.ps1`. Install [Go for Windows](https://go.dev/dl/) 1.26.11 or newer, then reopen the terminal. Go installed inside WSL belongs to a separate environment. The desktop window also needs [Microsoft Edge WebView2 Runtime](https://developer.microsoft.com/microsoft-edge/webview2/).

```powershell
go version
.\build-desktop.ps1 -BuildUI
.\build-desktop.ps1 -Check
```

Look for `REartex.exe` beside `build-desktop.ps1`. The script generates the icon and manifest from [winres.json](desktop/winres/winres.json), exports the static UI into `server\webui\dist` when `-BuildUI` is passed, and builds the unified binary (`-tags embedui`) from [desktop/](desktop/). Use `-Check` alone to inspect readiness without rebuilding.

#### Before opening the window

1. **If a local REartex service already responds** at [127.0.0.1:8787](http://127.0.0.1:8787), `REartex.exe` reuses it. Exiting the desktop window later shows **Exit desktop** and leaves that service and any open browser tabs running.
2. **If no service is running yet**, `REartex.exe` launches itself as `REartex.exe --server` in an independent child process (logs go to `data\logs\desktop-backend.log`; keep that log private, as first-time setup prints the setup token there). Exiting later shows **Exit REartex** and warns that stopping the local service disconnects open web sessions and active jobs.
3. **On a fresh machine**, check the [installation options](#installation) first. Building `REartex.exe` does not install PostgreSQL or create a database. For local startup it checks port `5433`, then looks for PostgreSQL binaries and an initialized `data\pgdata` cluster.

Once ready, double-click **REartex.exe**. The first visit uses the [setup page](http://127.0.0.1:8787/setup).

**Window controls, tray & Preferences** · By default, `X` and `Alt+F4` hide the window to the Windows system tray (falling back to minimizing to the taskbar if the tray icon is unavailable) without affecting open web sessions. Right-click the tray icon for **Open REartex**, **Open in browser**, **Settings** (`Preferences → Application`), and **Exit REartex** / **Exit desktop**. Configure close behavior (`Hide to tray` vs `Ask before exiting`) in **Preferences → Application** on desktop; Windows-only controls are not shown in web browsers.

## First task

1. Open **Tasks → New task**. Set **Research domain** to **Reverse Engineering**, **RE analysis mode** to **Software Reverse Engineering**, and **RE network policy** to **Offline**.
2. Choose **Upload files** and select `example/fixture.dll`. Keep its role as `primary`. Use `companion` for supporting material such as a format specification.
3. Fill in **Description** and **Goal** using the example below, then create the task.
4. Open **Artifacts & metadata** and compare the SHA-256 with the local output. In **Sections**, locate `.text`. In **Byte viewer**, select `file_offset` and enter `0x400`.
5. Search **Strings** for `fixture_add`. The search result points to the stored name. Use the export table to locate the function body. If you have a disassembly, use **Functions & annotations** to record the function's address and the evidence for your interpretation.

| Field | Example |
| --- | --- |
| Description | A synthetic 64-bit Windows DLL with a single named export. |
| Goal | Identify the exported function, map its RVA to a file offset, and report the first four bytes with the file hash. |

**Expected result** — `fixture_add` has RVA `0x1000`. Its first four bytes at file offset `0x400` are `8D 04 11 C3`. You can check all four values against the [fixture builder](re/fixtures.go).

<details>
<summary>Follow the export from its name to the instructions</summary>

**Strings** finds the name `fixture_add` at offset `0x650` in `.rdata`. The export table points to RVA `0x1000`. In **Sections**, choose **Hex** on the `.text` row to open the code at offset `0x400`.

The first three bytes encode `lea eax, [rcx + rdx]`. The last byte is `ret`. The caller receives the low 32 bits of the sum.

</details>

## Tool Manager

Open **System → Tools → Tool Manager** to see the active backend and UI revisions, detected tools, and saved paths. Paths refer to the machine running the backend. A browser on another computer cannot supply its own installation of an analyzer.

Click a tag beside a tool's name to filter the list. Click it again to clear the filter. You can also type an exact tag such as `#RE` in the search box.

Use **Add tool → Inventory only** to record a name, absolute path, version and icon without an adapter. Tags are optional. Separate multiple tags with commas. These entries do not grant agents permission to launch programs. On Windows, Tool Manager can read the embedded icon and version from a registered local executable. You can also supply them manually. Select a supported adapter to configure a tool for analysis.

### Switch IDA versions

Suppose 9.4 is active and 9.5 is installed alongside it.

The [Tool Manager screenshot](docs/images/reartex/tool-manager.png) shows detected and configured tools with local folders hidden. Check the version returned by **Test** before applying a change.

1. Open the IDA entry. Give the configuration a display name and enter the full path to the new `idat` or `idat64` executable.
2. Click **Test**. REartex sends the bundled fixture to that executable and reads the kernel version and exported functions. The result separately indicates whether Hex-Rays returned pseudocode.
3. Compare the tested version with **In use**. The active selection stays at 9.4 while you test the candidate.
4. Click **Apply**. The next analysis uses the saved selection. Check the task's **Analysis log** to review the run.

Each adapter has one active override. **Add tool** lets you configure a supported adapter. **Rescan** refreshes automatic discovery. **Remove configuration** restores discovery for that adapter and leaves the installation on disk. If the selected executable moves, choose the new path and test it again.

| Component | What the check establishes |
| --- | --- |
| IDA | Kernel version, headless export, and evidence of successful decompilation when available. |
| Ghidra and other CLI tools | Launcher metadata or version output, depending on the adapter. A successful version check covers less than a full analysis run. |
| Python, SageMath, WSL Python | Interpreter version and individual package imports, including module locations and import errors. |

Install optional analyzers separately under their respective licenses. For automatic discovery of static tools, REartex checks tool-specific settings such as `IDA_DIR`, then PATH and the directories in `ARTEX_TOOLS_DIR`. The [provider catalog](re/providers.go) lists supported executable names and discovery rules. A package installed in Windows Python may be absent from a WSL environment. Check the particular runtime selected for the task.

## External agents

### Read a task through MCP

The [stdio bridge](cmd/reartex-mcp/) connects an external client to an existing REartex server. **System → MCP** manages servers that REartex itself calls. For access in the other direction, register `reartex-mcp` in your external client.

The executable accepts `ARTEX_URL` (default `http://127.0.0.1:8787`) and either `ARTEX_TOKEN` or the pair `ARTEX_USER` and `ARTEX_PASS`. A token takes precedence. Supply credentials through the client's private environment. The following example assumes the executable is on the client's PATH and inherits those variables.

```json
{
  "mcpServers": {
    "reartex": {
      "command": "reartex-mcp"
    }
  }
}
```

A short read-only review can start with this prompt.

> Use `reartex_list_tasks` to find the fixture task. Read `reartex_handoff` for its task ID and `reartex_get_flow` for the saved flow. For each conclusion, use `reartex_get_activity` to check the cited output where available. Tell me which claims the bytes support and what remains uncertain. Leave the task as you found it.

Clients that support MCP resources can also open `reartex://docs/api`, `reartex://docs/openapi`, and `reartex://skills/re-methodology`.

### Read a task from the command line

The [CLI](scripts/reartex_cli.py) uses the Python 3 standard library and the same connection variables as the bridge. Run these commands from the repository root. Replace `42` with the ID returned by `tasks`.

```sh
python scripts/reartex_cli.py docs
python scripts/reartex_cli.py tasks
python scripts/reartex_cli.py handoff --task 42 --markdown
python scripts/reartex_cli.py get-flow --task 42
python scripts/reartex_cli.py list-activities --task 42
python scripts/reartex_cli.py solver-env --task 42
```

For an HTTP client, the authenticated server publishes the manual at `GET /api/brain/docs` and the OpenAPI document at `GET /api/openapi.json`. The [API guide](skills/re-artex-api/SKILL.md) covers the request fields and evidence references.

## Configuration

### Workspace components

| Component | Requirements and reference |
| --- | --- |
| Static inspector | Go 1.26.11 or later. The example above works independently of the database and model settings. See [re/](re/). |
| Web workspace | The [Go service](cmd/artex/) serves the API. The [Next.js frontend](web/) can run separately during development or be embedded in the service. |
| Database | PostgreSQL stores task records. The [Compose configuration](docker-compose.yml) uses PostgreSQL 16. |
| Windows desktop | The optional [WebView2 launcher](desktop/) is a separate Go module that specifies Go 1.27.4. |
| Integrations | [Static analysis adapters](re/runners.go) and [skills](skills/) supply optional analysis and review capabilities. |

The [source build script](build.sh) uses npm and rsync. It exports the frontend, copies it to `server/webui/dist`, and builds the backend with the `embedui` tag. The [Dockerfile](Dockerfile) describes the container build. The native IDA and Ghidra adapters also need the [RE helper scripts](scripts/re/) available to the backend. The current container image omits these two scripts. Host applications and Python packages must be accessible from the backend's environment. A container has its own filesystem and PATH.

### Database and local state

The backend reads database settings in this order.

1. `ARTEX_PG_DSN` for a complete connection string.
2. `ARTEX_PG_HOST`, `ARTEX_PG_PORT`, `ARTEX_PG_USER`, `ARTEX_PG_PASSWORD`, `ARTEX_PG_DBNAME`, and `ARTEX_PG_SSLMODE` for individual fields.
3. The `database` section of `config.json`. Set `ARTEX_CONFIG` to choose another file.

By default, the backend looks for `config.json` in the current directory and then beside the executable. The [example configuration](config.example.json) uses port `5433` and an explicit skill directory. Adjust both for your installation. The individual environment fields default to port `5432` when the port is omitted.

| Location | Contents |
| --- | --- |
| `data/` | Local task files, artifact storage, and `tool-inventory.json` software records and saved `re-toolchain.json` adapter selections. The backend's `-data` option changes this root. |
| `skills/` | Instructions available to the workspace. `ARTEX_SKILL_DIR` takes precedence over `skill_dir` in the configuration. |
| `ARTEX_JWT_KEY_DIR` | Directory for local key files. The native default is the executable's directory. Compose uses a separate `keys/` mount. |

Keep local configuration, keys, samples, task exports, and runtime data out of source control. Back up the database, data directory, and matching key material together.

### Frontend development

Use Node.js 22 or later with npm. With a backend already running, start the development UI from the repository root.

```sh
cd web
npm ci --ignore-scripts
npm run dev
```

Open the address printed by Next.js. The development server forwards `/api` to `http://localhost:8787` by default. Set `AUTOPENTEST_API` to use a different backend URL. The [Next.js configuration](web/next.config.mjs) defines both development and static export behavior.

For a static UI build, use `npm run build:static` in a POSIX shell. In PowerShell, run the following from `web/`.

```powershell
$env:NEXT_EXPORT = "1"
npm run build
Remove-Item Env:NEXT_EXPORT
```

The export lands in `web/out/`. The running embedded UI changes after the backend is rebuilt with those assets and restarted.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Double-clicking a headless backend binary opens a console or exits quickly | Headless builds (`cmd/artex` or `REartex.exe --server`) are the HTTP service — check terminal output or `data\logs\desktop-backend.log`. Use [Windows desktop](#windows-desktop) (`REartex.exe`) for the native desktop window with system tray. |
| PowerShell says `go` is not recognized | Run `Get-Command go.exe` in Windows PowerShell. Install the Windows toolchain if missing and reopen PowerShell. |
| Bash reports `invalid option name` near `pipefail` | Check `git ls-files --eol build.sh`. Bash expects LF. A fresh checkout with the repository attributes uses LF for shell scripts. |
| The window reports a missing database or startup failure | Run `.\build-desktop.ps1 -Check` and inspect the scrollable error details or `data\logs\desktop-backend.log`. Ensure PostgreSQL is reachable on port `5433` or `data\pgdata` is initialized. |
| The client shows an old UI | Rebuild with `.\build-desktop.ps1 -BuildUI` after exiting REartex so the new static frontend is embedded inside `REartex.exe`. |
| The window disappears after clicking Close | Check the Windows notification area, including hidden icons, or change close behavior under **Preferences → Application** (`Hide to tray` vs `Ask before exiting`). |
| The setup page asks for a token | Check the console of the current backend process. After setup, use the login page. |
| The database connection fails | Compare the configured host and port with the running database. Check whether an environment variable overrides the file. |
| An analyzer is detected but returns no functions | Test the exact executable in **Tool Manager** and inspect the task's **Analysis log**. Verify format support and any required license. |
| An import succeeds locally but fails in a job | Compare the selected runtime, WSL distribution, and module location with **Last successful check**. Retest after changing packages. |
| The agent reports a result that is missing from the task | Read the activity list. An external client's local terminal output stays with that client until it is recorded. |
| A UI change is missing | Compare the UI and backend revisions in **Tool Manager**. For embedded builds, check which static export was packaged. |

### Check version labels

[`VERSION`](VERSION) holds the default version. A revision ID identifies the source snapshot. Two snapshots can share a version number.

- `node scripts/sync-version.mjs --check` checks the README, web package and lockfile, Windows resources and backend version label.
- `node scripts/sync-version.mjs --check-public` also compares those labels with the local Git reference `origin/main`. It does not contact GitHub or check a running app.

After editing `VERSION`, run `node scripts/sync-version.mjs` to update the labels. Review the release notes, date and draft status separately. An explicit version override still takes priority.

## Project references

- [Analysis methodology](skills/re-methodology/SKILL.md) and [platform and runtime notes](skills/re-platforms-and-runtimes/SKILL.md)
- [RE API guide](skills/re-artex-api/SKILL.md) and [MCP tool definitions](cmd/reartex-mcp/tools.go)
- [Artifact metadata](re/metadata.go), [address translation](re/address.go), and [evidence records](re/evidence.go)
- [Showcase tasks & loader](examples/showcase/README.md) (15 sanitized RE/malware tasks, no binaries)

REartex builds on [ARTEX](https://github.com/BaaRai/ARTEX) and is licensed under the [GNU Affero General Public License v3.0](LICENSE). See [Third-party notices](THIRD_PARTY_NOTICES.md) for component credits and licensing details.
