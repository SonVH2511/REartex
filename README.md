<div align="center">

<img src="web/public/logo-mark.svg" width="124" alt="REartex logo" />

# REartex

**A self-hosted Reverse Engineering, CTF & Malware Analysis workspace for analysts and AI agents.**<br>
Evolved from the [ARTEX](https://github.com/BaaRai/ARTEX) orchestration core — shipping curated RE/CTF prompts & skills, solver workflows, binary/malware analysis, and evidence-backed reporting today, with broader CTI capabilities planned on the [roadmap](#roadmap).

**[How I built REartex ↗](https://sonvh2511.github.io/post/?slug=blog4)** (Vietnamese)

[![License](https://img.shields.io/badge/license-AGPL--3.0-6b34db)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26.11-00ADD8)](go.mod)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1)](docker-compose.yml)
[![MCP](https://img.shields.io/badge/MCP-stdio-218759)](cmd/reartex-mcp/)

[Quick start](#quick-start) · [Showcase](#showcase-tasks) · [Screenshots](#screenshots) · [Installation](#installation) · [Latest release](#latest-release) · [Roadmap](#roadmap)

</div>

## Features

| In the workspace | What you can do |
| --- | --- |
| [RE & CTF skills & solvers](#solver-results) | Guide AI agents with bundled RE/CTF prompts & playbooks (methodology, custom VMs, packers, crypto/Z3/GF(2)/lattice solvers) and checkpointed background solver jobs. |
| [Binary analysis](#binary-topology) | Follow a call across files, read pseudocode beside the function graph and annotate the instructions behind a finding. |
| [Malware analysis](#malware-report-workbench) | Map behavior across stages, review indicators and C2 commands, and capture the code that supports each conclusion. |
| [Intel & IOC lookups](#malware-analysis-and-threat-intelligence) | Trace claims to original sources, check indicators against public records and count independent observations. |
| [Reporting](#client-report) | Edit a report in English or Vietnamese, review figures and export a Word document or a Markdown bundle. |
| [Investigation review](#analysis-coverage) | Find gaps in the evidence and see which questions led to each finding. |
| [Agent handoff](#agent-handoff) | Continue a saved investigation with the built-in workers, an external MCP client or the CLI. |
| [Tool Manager](#tool-manager) | Check installed analyzers and runtime packages, then choose the version to use. |

## Quick start

- **Explore a completed investigation** with the [showcase tasks](#showcase-tasks). No model key or sample binaries required.
- **Run the workspace** using the [Windows desktop app](#windows-desktop) or the [web service](#installation).
- **Try a small example** with the [synthetic DLL walkthrough](#first-task). The terminal exercise runs without a server.

### Showcase tasks

The [showcase collection](https://github.com/SonVH2511/REartex/tree/main/examples/showcase) includes 13 reverse engineering challenges and two malware investigations. Open the Android or Windows case to compare the analyst’s notes, indicators and figures with the finished report.

## Latest Release

**v1.7.0** · 31 December 2026 · [Release notes & binaries](https://github.com/SonVH2511/REartex/releases/tag/v1.7.0)

> [!NOTE]
> Tagged releases are usually updated later than `main` (changes are pushed to source first and releases are packaged less frequently). Some features mentioned in this README may already be on `main` but not yet included in the latest release binary — if you want the newest build, clone the repository and [build from source](#installation).

- **Public Custom VM Devirtualization Demo Kit ([`deobf-kits/custom-vm-llvm/`](deobf-kits/custom-vm-llvm/README.md))**: Published a public LLVM-based custom VM devirtualization toolkit featuring Unicorn/Triton reconnaissance, rolling-key & direct-threaded multi-arm VM CFG lifting (`threaded_vm_cfg.py`) with native Clang `.dll`/`.so` oracle compilation, optional [Trail of Bits CoBRA](https://github.com/trailofbits/CoBRA) persistent `--server` MBA simplification (`cobra_mba.py`), structured DAG if-conversion, Boolean-masked A2B/B2A gadget detection, `Z/2^64Z` SNF state peeling, sound SSA unmasking, checkpoint algebra fitting (`semantic_peel.py`), and differential Unicorn verification.
- **External-Agent UX, Raw Upload & Provenance Hardening**: Added a live **`External Agent Active`** status badge when a paused task has active external leases, solver jobs, or external-brain intents; exempted `POST /api/re/artifacts/upload` from the 32 MiB JSON body cap (restoring up to 512 MiB raw uploads); accepted `provenance_activity_id` as an alias of `activity_id` on `/brain/facts` (rejecting mismatched pairs with `400`); eliminated false `"without disasm or pseudocode"` warnings when importing symbols onto VAs that already have stored IDA/Ghidra code; and added `--bind-artifact` / `--va` / `--bindings-json` flags to `reartex_cli.py log-finding`.
- **Hardened RE Methodology Skills & Flow References**: Added five devirtualization & solver pivot gates across `re-vm-and-bytecode`, `re-solvers-and-crypto`, `re-methodology`, and `re-artex-api`, plus the AMSP ISO 1920×1080 flow diagram reference for `malware-report-flow`.
- **Includes all v1.6.4–v1.6.0 highlights**: Interactive CFG graph & full `Pseudocode` / `ASM` / `Linear` views, skill-driven custom Report Flow artwork (`POST /re/report-flow/image`), read-only GitHub update checker, negative overlay symbol IDs & `/analyze` `409 Conflict` guard, async `/analyze` jobs, print-grade 2x-DPI `cfg` / `cfg_overview` PoCs, persistent headless IDA (`idalib`) sessions, `kuna` devirtualization provider, multi-provider symbol provenance, and completed Turkish (`tr`) & Simplified Chinese (`zh-CN`) UI translations.

## Roadmap

> [!NOTE]
> **Planned — not yet implemented:** The capabilities listed below represent future direction and are **not available in current releases yet**. See [Features](#features) and [Latest Release](#latest-release) for everything implemented and usable today.

REartex started with curated prompts & skills for CTF and reverse engineering, binary analysis, and malware reporting — and plans to expand toward broader **Cyber Threat Intelligence (CTI)** workflows in future releases.

| Planned area | Status | What we are building toward |
| --- | --- | --- |
| **Campaign hunting & cross-task clustering** | Planned | Introduce a Campaign / Cluster layer across tasks to correlate multiple samples, code-signing certificates, PDB/Rich headers, imphash/TLSH similarity, YARA matches, decoy artifacts, and shared C2 infrastructure — rather than analyzing every sample in isolation. |
| **Broader OSINT & infrastructure pivoting** | Planned | Expand read-only pivoting beyond exact-IOC lookups into sample and infrastructure relationships (URLScan DOM/favicon/ASN pivots, MalwareBazaar attribute pivots, VirusTotal relations / passive DNS, Shodan/Censys certificate & JARM pivots) alongside contextual sources such as Telegram OSINT and threat feeds. |
| **Vulnerability research & N-day analysis** | Planned | Support the vulnerability research / exploit-analysis role inside TI teams: structured binary patch diffing, root-cause and reachability analysis, vulnerability reproduction/verification tracking, and linking exploited CVEs directly to active campaigns and malware tooling. |
| **Detection engineering & operational CTI delivery** | Planned | Connect verified sample, vulnerability, and campaign records to actionable defensive outputs (YARA/Sigma rule drafting, structured IOC/CTI bundle exports, and executive/technical intelligence briefs). |

## Malware analysis and threat intelligence

Select **Malware Analysis** when creating a reverse engineering task. Use **Report** to compare what you can establish from the sample with what other researchers observed in the field.

### Intel & Sources

Harbor Labs recorded **24 alerts on 8 endpoints** in the demo. Field Notes repeated those figures. Once you link the second article to the original report, REartex counts **one independent observation**. Neither source establishes how many machines were infected.

[![Two publications linked to one observation, with the original table and the secondary article attached to the claim](docs/images/reartex/intel-and-sources.png)](docs/images/reartex/intel-and-sources.png)

- **Sources** record the publisher, URL, dates, upstream source and whether the analyst read the full text or an excerpt.
- **Claims** distinguish sample observations, external context and the analyst’s synthesis. Link a passage, table or local finding and mark whether it supports, contradicts or limits the claim.
- **Assessments** include the scope, time period, confidence and rationale for each claim. Record what new evidence would change the assessment.

The [OSINT research guide](skills/threat-intelligence/SKILL.md) walks agents through finding original publications, [reconciling conflicting figures](skills/threat-intelligence/references/source-evaluation.md) and [weighing competing explanations](skills/threat-intelligence/references/intelligence-synthesis.md) before drafting a report.

### Indicator lookups

With **Restricted** network access, check a hash, domain, IP address or URL against existing public records. Supported services include VirusTotal, MalwareBazaar, ThreatFox, URLhaus, OTX, Tria.ge and InternetDB. Availability depends on the indicator and provider configuration.

The lookup sends the indicator to the provider and leaves the sample file on the host. **Offline** tasks disable lookups.

[![Lookup history with a match and a no-hit result for two fictional domains](docs/images/reartex/ti-lookups.png)](docs/images/reartex/ti-lookups.png)

Lookup history preserves the date, provider responses, family names and tags. When a result links to a public report, **+src** opens a draft source record for review. You can return to the task’s sources, claims and lookups from **Overview**.

### Malware Report Workbench

| Report tab | What to review |
| --- | --- |
| **Intel & Sources** | Compare the original passage with the claim and check which observations are independent. |
| **IOC & C2** | Review defanged indicators by role, stage and verification status. Check command direction and conditions, including handlers that are only stubs. |
| **Flow** | Upload bespoke 1920×1080 SVG/PNG infection flows generated by an agent (or analyst) following the [malware-report-flow](skills/malware-report-flow/SKILL.md) visual contract, or fall back to structured JSON. REartex preserves custom artwork verbatim across preview, ZIP, and DOCX exports while flagging Execution Flow drift. |
| **PoCs** | Inspect code captures and imported screenshots at full size. Choose which figures to approve for the client. |
| **Client Report** | Compare a draft with its preview, review citations and export the approved text and figures. |
| **Tech Dump** | Generate technical Markdown for an analyst, such as a protocol description or a firmware overview. |

The Android case below shows how the stages fit together. **Report Flow** exports to SVG and PNG. Compare the diagram with the [evidence gallery](docs/images/reartex/report-pocs.png) and [IOC and command tables](docs/images/reartex/report-ioc-c2.png) from the same case.

[![Report Flow for an Android sample showing the stages and a summary of capabilities](docs/images/reartex/report-flow.png)](docs/images/reartex/report-flow.png)

#### Report Flow: Built-in JSON Renderer vs. Skill-Driven AI Artwork

Filling structured JSON fields works well for interactive Binary Topology navigation (`Execution Flow`), but produces repetitive uniform boxes for client-facing malware reports. Instead, REartex lets agents follow the [malware-report-flow](skills/malware-report-flow/SKILL.md) design contract (`references/lxbase_flow_reference.png` + `assets/style-tokens.json`) to author custom 1920×1080 SVG/PNG diagrams directly — with tailored vector pictograms, inline sub-pipelines, varied card widths, and red checkmark callouts — and upload them via `POST /api/tasks/{id}/re/report-flow/image` (MCP `reartex_upload_report_flow_image`, or **Upload Flow (SVG/PNG)** in the UI). REartex sanitizes custom SVGs, returns uploaded PNGs losslessly, and embeds the exact artwork into the Web UI, ZIP bundle, and Word `.docx` export.

| Built-in JSON box renderer (Before) | AI skill-generated custom artwork (After — `malware-report-flow`) |
| :---: | :---: |
| [![Auto-rendered JSON box flow diagram for a Trend Micro AMSP sideloading stager](docs/images/reartex/report-flow-auto-rendered.png)](docs/images/reartex/report-flow-auto-rendered.png) | [![Agent-authored 1920x1080 SVG flow diagram for the same Trend Micro AMSP sideloading stager following the malware-report-flow skill](docs/images/reartex/report-flow-skill-generated.png)](docs/images/reartex/report-flow-skill-generated.png) |
| Rigid equal-width cards, repeated generic `[BIN]` icons, text compressed into uniform pills. | Bespoke per-stage pictograms (ISO/LNK/terminal/DLL/Registry/Mutex), inline horizontal decode-to-callback pipeline, clear branch/relaunch arrows, and dashed offline Stage-2 boundary. |

Through the [MCP bridge](#external-agents), an agent can also prepare excerpts with highlighted lines and callouts, or render an offline map comparing two groups of countries. These figures go through the same approval step as screenshots.

### Client Report

Start with your own Markdown or preview **Draft from Dossier** in English or Vietnamese. The generated draft leaves out unverified indicators and unapproved figures. In **Split** view, check the text and the rendered report side by side.

[![Client Report with the Markdown editor and a live preview of a fictional case](docs/images/reartex/report.png)](docs/images/reartex/report.png)

Export a **Word document (.docx)** for editing or a **ZIP** with Markdown and its images. If an approved image or diagram changes, REartex asks for another review before final export. The export API also supports an audit copy with a citation table linking the text to the underlying records.

> [!NOTE]
> **Report languages & contributions welcome:** The bundled client-report writing skills (`skills/malware-report/`) currently cover **English** and **Vietnamese** only — I only have the proficiency to write and verify natural technical prose in those two languages. **Contributors are very welcome** to open a pull request adding localized writing prompts/skills for your language (for example, mirroring `skills/malware-report/references/writing.md` with natural security terminology and style guidance) so agents produce stronger native-language reports, or adapt them locally after cloning.

## Screenshots

### Analysis Coverage

Select a stage or transition to see the records that support it. **Review** surfaces open goals, blocked work and observations that still need verification, even before a flow exists.

[![Analysis Coverage with an evidence map, linked records and review counts](docs/images/reartex/analysis-coverage.png)](docs/images/reartex/analysis-coverage.png)

### Binary topology

Open the [Call Map](docs/images/reartex/call-map.png) to see how functions connect across files. Select a function to inspect its callers and outgoing references, then compare its control flow with the available pseudocode. Annotations stay with the task.

| Functions & annotations | Artifacts & metadata |
| :---: | :---: |
| [![Function graph alongside the decompiler output](docs/images/reartex/functions-and-annotations.png)](docs/images/reartex/functions-and-annotations.png) | [![File identity, address mapping and analysis history](docs/images/reartex/metadata.png)](docs/images/reartex/metadata.png) |

The static inspector reads PE, ELF, Mach-O, WebAssembly, archives and several firmware formats. Browse [sections](docs/images/reartex/sections.png), [strings](docs/images/reartex/strings.png) and [raw bytes](docs/images/reartex/bytes.png) or open a [finding](docs/images/reartex/finding.png) to check its evidence.

### Execution Flow

**Execution Flow** shows what the program does. In this example, two checks lead to the same rejection path. **Exploration Graph** shows how the investigation unfolded. Follow an intent to see the observations it produced and the questions they prompted. Dense branches of three or more leaf facts fold into an expandable stack while keeping follow-up evidence and findings visible.

| Execution Flow | Exploration Graph |
| :---: | :---: |
| [![Program stages with two branches converging on the same outcome](docs/images/reartex/execution-flow-overview.png)](docs/images/reartex/execution-flow-overview.png) | [![Links between goals, intents, facts and findings](docs/images/reartex/exploration-graph.png)](docs/images/reartex/exploration-graph.png) |

## How it works

### Agent handoff

The built-in planner and workers use the model configured under **System → LLM**. An [external agent](#external-agents) connects through MCP or the HTTP API. Both can read the goals, [activity history](docs/images/reartex/intent.png), observations and findings saved in a task.

![The web workspace, MCP bridge and CLI share task records through the REartex API](docs/images/reartex/agent-handoff.svg)

A reviewer can open the original activity behind a finding and check whether the result came from the backend or an external client. Private chat and terminal output stay with the original client unless someone records them in the task.

### Solver results

The task tracks the status and output of background calculations. Resuming a calculation requires a checkpoint saved by the script. The run details show the runtime and isolation settings.

## Custom VM Devirtualization (Demo Kit)

Alongside standard `kuna` routing in [re-vm-and-bytecode](skills/re-vm-and-bytecode/SKILL.md), REartex includes a **public demo** of its LLVM-based custom VM devirtualization toolkit under [`deobf-kits/custom-vm-llvm/`](deobf-kits/custom-vm-llvm/README.md) *(other local deobfuscation kits remain private)*.

- **Zero-host-execution lifting (`devirt_kit.py`, `vm_probe.py`, `concolic_lifter.py`, `vip_cfg_lifter.py`, `threaded_vm_cfg.py`, `branch_stitcher.py`, `cfg_lifter.py`)**: Unicorn/Triton reconnaissance, rolling-key and direct-threaded multi-arm VM CFG lifting with native Clang `.dll`/`.so` oracle compilation, Z3-guided multi-branch `VM_JCC` stitching, cyclic VIP-CFG loop recovery, and a unified `DevirtSession` CLI (`probe` / `lift` / `patch`).
- **Z3-verified MBA simplification (`ir_passes.py`, `cobra_mba.py`, `mba_simplify.py`)**: Fixpoint LLVM `-O2`/`-O3` pipeline backed by built-in SiMBA plus optional [Trail of Bits CoBRA](https://github.com/trailofbits/CoBRA) (persistent `--server` worker, up to 16 variables) and optional GAMBA — fail-closed with full-width equivalence checks and strict op-count reduction.
- **Semantic peeling & differential verification (`semantic_peel.py`, `diff_oracle.py`, `pe_devirt_patcher.py`)**: Structured DAG if-conversion, Boolean-masked A2B/B2A gadget detection, general `Z/2^64Z` Smith Normal Form state peeling, sound SSA unmasking, checkpoint algebra fitting (including smooth-prime modular exponentiation), fail-closed paired-mask collapsing, Unicorn differential verification, and selective `.devirt` PE patching.

### deobf-kits test

[This toolkit](deobf-kits/custom-vm-llvm/), [methodology skill set](skills/), and agent harness have been validated end-to-end on a real-case custom-VM crackme challenge ([`ctf.lain.ovh`](https://ctf.lain.ovh/)).

[![Solver board listing the REartex harness on a real-case custom-VM crackme challenge](docs/images/reartex/devirt-ctf-solvers.png)](docs/images/reartex/devirt-ctf-solvers.png)

## Installation

The Go service stores task records in PostgreSQL and serves the web UI at [127.0.0.1:8787](http://127.0.0.1:8787) by default. You can run the [terminal example](#try-the-sample-without-a-server) without the web service.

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

### Try the sample without a server

The following example inspects a [synthetic DLL](re/fixtures.go) with Go 1.26.11 or later. It runs in a terminal and needs no database or model. It produces the file used in the workspace exercise below.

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

The sample writes `example/fixture.dll` and maps file offset `0x400` to `.text` at `0x180001000`.

### Inspect the sample in the workspace

After [installation](#installation), open the desktop app or web UI.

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

Open **System → Tools → Tool Manager** to see which tools the backend detects, which versions are active and which runtimes have the packages you need. Filter the list by name or tag.

For a supported tool, **Test** checks the selected installation. **Apply** makes it the default for future analyses. Use **Inventory only** to list other local tools without giving agents permission to launch them.

[![Tool Manager showing tool icons, tags, versions and configuration status](docs/images/reartex/tool-manager.png)](docs/images/reartex/tool-manager.png)

### Python RE & deobfuscation packages

Install the analytical solver, deobfuscation, devirtualization, and Word/image export stack into the Python 3 interpreter shown in **Tool Manager → Python**:

```sh
pip install -r requirements-re.txt
```

The manifest in [requirements-re.txt](requirements-re.txt) covers binary parsing and patching (`pefile`, `pyelftools`, `lief`, `capstone`, `keystone-engine`), CPU emulation (`unicorn`), symbolic/IR/MBA lifting (`z3-solver`, `triton-library`, `pyvex`, `angr`), cryptanalysis (`pycryptodome`, `sympy`, `gmpy2`, `python-flint`, `galois`), and report rendering (`python-docx`, `pymupdf`, `Pillow`). On Windows, you can also install Linux-only or WSL packages (such as `fpylll`, `sagemath`, `triton-library`, `keystone-engine`, `lief`, `angr`) inside WSL and select `wsl_python` or `sage` in **Tool Manager**.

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
| Windows desktop | Unified WebView2 client and embedded server built from [desktop/](desktop/) under the root Go module (`-tags embedui`). |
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

## Project references

- [Threat intelligence](skills/threat-intelligence/SKILL.md), [malware reports](skills/malware-report/SKILL.md) and [report diagrams](skills/malware-report-flow/SKILL.md)
- [Analysis methodology](skills/re-methodology/SKILL.md) and [platform and runtime notes](skills/re-platforms-and-runtimes/SKILL.md)
- [RE API guide](skills/re-artex-api/SKILL.md) and [MCP tool definitions](cmd/reartex-mcp/tools.go)
- [Artifact metadata](re/metadata.go), [address translation](re/address.go), and [evidence records](re/evidence.go)

REartex builds on [ARTEX](https://github.com/BaaRai/ARTEX) and is licensed under the [GNU Affero General Public License v3.0](LICENSE). See [Third-party notices](THIRD_PARTY_NOTICES.md) for component credits and licensing details.
