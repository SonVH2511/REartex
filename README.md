<div align="center">

<img src="web/public/logo.png" width="84" alt="REartex logo" />

# REartex

**Reverse engineering for analysts and AI agents.**

Map a program’s execution, trace each finding back to the bytes, and hand the investigation to another analyst or agent.

[![License](https://img.shields.io/badge/license-AGPL--3.0-6b34db)](LICENSE)
[![Go](https://img.shields.io/badge/Go-1.26.11-00ADD8)](go.mod)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-16-4169E1)](docker-compose.yml)
[![MCP](https://img.shields.io/badge/MCP-stdio-218759)](cmd/reartex-mcp/)

[Quick start](#quick-start) · [Screenshots](#screenshots) · [How it works](#how-it-works) · [Features](#features) · [Installation](#installation) · [Configuration](#configuration) · [Troubleshooting](#troubleshooting)

**[How I built REartex](https://sonvh2511.github.io/post/?slug=blog4)** · Read the design story on my blog (in Vietnamese).

</div>

---

REartex extends [ARTEX](https://github.com/BaaRai/ARTEX) with a self-hosted workspace for binary analysis. Each task keeps the files, analysis history, annotations and evidence together, so a reviewer can check a conclusion without replaying the entire session.

- **Execution Flow** maps the stages of a program, including branches and the evidence for each transition.
- **Exploration Graph** connects goals, work in progress, observations and findings.
- **Binary topology** lets you follow a call across modules and open the corresponding code.
- **Agent handoff** lets a new reviewer pick up the same task through the web UI, CLI or MCP.

---

## Quick start

Already running REartex? [Create your first task](#first-task). For a local example with no database or model, use Go 1.26.11 or later to inspect the [synthetic DLL](re/fixtures.go).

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

## Screenshots

Open an image at full size to read the labels. The Vault screenshots show a recorded task with the answer redacted. The smaller examples use the DLL from the quick start.

| Execution Flow · Vault | Artifacts & metadata |
| :---: | :---: |
| <img src="docs/images/reartex/vault-flow.webp" width="460" alt="All 11 stages and transitions across three phases"> | <img src="docs/images/reartex/metadata.png" width="460" alt="File identity, address mapping and analysis history"> |

| Exploration Graph · Vault | Call Chain · Vault |
| :---: | :---: |
| <img src="docs/images/reartex/vault-exploration.webp" width="460" alt="The Vault investigation with goals, intents, facts and findings"> | <img src="docs/images/reartex/vault-chain.webp" width="460" alt="Callers and outgoing references around BN_mod_inverse"> |

| Call Map · Vault | Intent & activity trace |
| :---: | :---: |
| <img src="docs/images/reartex/vault-map.webp" width="460" alt="All 10 modules including helpers and standalone modules"> | <img src="docs/images/reartex/intent.png" width="460" alt="Tool output and evidence attached to a completed intent"> |

| Functions & annotations · Vault | Report editor & preview |
| :---: | :---: |
| <img src="docs/images/reartex/vault-workspace.webp" width="460" alt="A function graph alongside IDA pseudocode"> | <img src="docs/images/reartex/report.png" width="460" alt="Markdown draft with its rendered report"> |

<details>
<summary>More screenshots (sections, strings, bytes, annotations, evidence and Tool Manager)</summary>

| Sections | Strings |
| :---: | :---: |
| <img src="docs/images/reartex/sections.png" width="460" alt="Section names, virtual addresses and file offsets"> | <img src="docs/images/reartex/strings.png" width="460" alt="The export name at file offset 0x650"> |

| Byte viewer | Disassembly & pseudocode |
| :---: | :---: |
| <img src="docs/images/reartex/bytes.png" width="460" alt="A byte slice at offset 0x400"> | <img src="docs/images/reartex/code-viewer.png" width="460" alt="Assembly and annotated pseudocode for fixture_add"> |

| Execution Flow · fixture.dll | Exploration Graph · fixture.dll |
| :---: | :---: |
| <img src="docs/images/reartex/execution-flow.png" width="460" alt="The three stages of the addition example"> | <img src="docs/images/reartex/exploration.png" width="460" alt="The offset check leads to an observation and a finding"> |

| Finding & evidence | Tool Manager |
| :---: | :---: |
| <img src="docs/images/reartex/finding.png" width="460" alt="A finding bound to four bytes of the sample"> | <img src="docs/images/reartex/toolchain.png" width="460" alt="Unsaved example configuration with the current installation path hidden"> |

</details>

## How it works

### Execution Flow and Exploration Graph

**Execution Flow** records what the program does. In Vault, the analyst mapped 11 stages and 11 transitions across three phases. Two checks lead to one rejection path. The flow records that ordering and the evidence supporting it. A new task starts with an empty flow.

**Exploration Graph** records how the team reached those conclusions. Vault’s 25 nodes capture parallel lines of inquiry. Select an intent to see what ran, what it produced and which observations led to the next step.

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

### Binary topology

- **Call Map** groups functions by artifact. Choose **All Stages** and click the **noise hidden** count to reveal helper functions. Vault shows all 10 modules in this view. **Focus key flow** restores the smaller view.
- **Call Chain** shows a function between its callers and its outgoing references. Select a card and choose **Focus Call Chain** to follow a different function.
- **Functions & annotations** places the control-flow graph beside the available pseudocode. In the Vault screenshot, the selected artifact has 11,892 symbols. The pseudocode comes from IDA.

### Artifacts and evidence

- **Static inspection** recognizes PE, ELF, Mach-O, WebAssembly, archives and several firmware containers. Available fields vary by format. Import existing analysis as JSON or use a configured analyzer for additional symbols and cross-references.
- **Findings** can include the file hash, address, byte range and tool output. Open **Details** to check those references.
- **Client Report** shows the Markdown source and the rendered report side by side.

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

The first three bytes encode `lea eax, [rcx + rdx]`. The last byte is `ret`. The caller receives the low 32 bits of the sum. Compare the result with the [screenshots](#screenshots), which include imported disassembly, hand-written pseudocode and an analyst-authored flow.

</details>

## Tool Manager

Open **System → Tools → Tool Manager** to see the active backend and UI revisions, detected tools, and saved paths. Paths refer to the machine running the backend. A browser on another computer cannot supply its own installation of an analyzer.

Click a tag beside a tool's name to filter the list. Click it again to clear the filter. You can also type an exact tag such as `#RE` in the search box.

Use **Add tool → Inventory only** to record a name, absolute path, version and icon without an adapter. Tags are optional. Separate multiple tags with commas. These entries do not grant agents permission to launch programs. On Windows, Tool Manager can read the embedded icon and version from a registered local executable. You can also supply them manually. Select a supported adapter to configure a tool for analysis.

### Switch IDA versions

Suppose 9.4 is active and 9.5 is installed alongside it.

The [Tool Manager screenshot](#screenshots) shows an unsaved example with the current path hidden. Check the version returned by **Test** before applying a change.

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
| The setup page asks for a token | Check the console of the current backend process. After setup, use the login page. |
| The database connection fails | Compare the configured host and port with the running database. Check whether an environment variable overrides the file. |
| An analyzer is detected but returns no functions | Test the exact executable in **Tool Manager** and inspect the task's **Analysis log**. Verify format support and any required license. |
| An import succeeds locally but fails in a job | Compare the selected runtime, WSL distribution, and module location with **Last successful check**. Retest after changing packages. |
| The agent reports a result that is missing from the task | Read the activity list. An external client's local terminal output stays with that client until it is recorded. |
| A UI change is missing | Compare the UI and backend revisions in **Tool Manager**. For embedded builds, check which static export was packaged. |

## Project references

- [Analysis methodology](skills/re-methodology/SKILL.md) and [platform and runtime notes](skills/re-platforms-and-runtimes/SKILL.md)
- [RE API guide](skills/re-artex-api/SKILL.md) and [MCP tool definitions](cmd/reartex-mcp/tools.go)
- [Artifact metadata](re/metadata.go), [address translation](re/address.go), and [evidence records](re/evidence.go)

REartex builds on [ARTEX](https://github.com/BaaRai/ARTEX) and is licensed under the [GNU Affero General Public License v3.0](LICENSE). See [Third-party notices](THIRD_PARTY_NOTICES.md) for component credits and licensing details.
