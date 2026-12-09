# HuntKit roadmap: Standard and God Mode, adapted to the real codebase

Status: active, private (lives only in `HuntKit-Pro`). Source: the master
roadmap (v0.4.0 to commercial 1.0), re-cut against the code on `main` at a8ad35d.

The master roadmap is kept in intent. What changes is where each phase lands in
the tree we actually have, what is already done, and the order in which a solo
developer can ship it without breaking the public edition.

## 0. Repository model (decided 2026-12-09)

Two repositories, one codebase lineage:

| Repo | Visibility | Content |
| --- | --- | --- |
| `Raresney/HuntKit` | public, MIT | Standard edition. All core and safety work lands here first. |
| `Raresney/HuntKit-Pro` | private | God Mode. A full copy of HuntKit (history kept) plus the God Mode code. |

Rules that keep the two in sync and keep God Mode private:

1. **Core changes go public first.** Anything Standard should have (bug fixes,
   policy engine, Milestone B, audit work) is built in `HuntKit`, then pulled into
   Pro with `git fetch upstream && git merge upstream/main`.
2. **God Mode code lives in its own paths:** `huntkit/godmode/`, `tests/godmode/`,
   `docs/godmode/`. Upstream merges then touch different files and do not
   conflict. A core file is edited in Pro only for a small hook; if the hook is
   generic (an entry point group, an extension point), it goes upstream instead.
3. **Pro never reaches a public surface.** In the Pro clone the `upstream` push
   URL is disabled. Every publishing job (`release.yml` to PyPI, `docker.yml` to
   GHCR, `demo-scan.yml`) carries `if: github.repository == 'Raresney/HuntKit'`,
   so it is skipped in Pro. Tags are not pushed to Pro until a private release
   pipeline exists.
4. **License of copied code.** The copied Standard code stays under MIT (its
   notice is kept). New files under `huntkit/godmode/` are proprietary; a
   `huntkit/godmode/LICENSE` states that once the first module lands.

Two tracks run side by side:

- **Public track (Standard, in `HuntKit`):** Phase 0 audit, Phase 1 split of
  `app/main.py` and entry points, Phase 2 policy engine, Milestone B, the
  Standard half of Milestone C.
- **Private track (God Mode, here):** the `godmode` package, HTTP intelligence,
  licensing, Burp extension, agents, evidence engine, attack graph, web
  dashboard.

Where a section below says "private repo `HuntKit-Pro`, package `huntkit-pro`",
read it with this model: God Mode is the same `huntkit` package plus
`huntkit/godmode/`, built from this repo.

## 1. What the code actually is today

Read from `huntkit/` on `main`, not from the README.

| Area | Real location | State |
| --- | --- | --- |
| CLI | `huntkit/app/main.py` (1098 lines, 18 commands) + `config_cmd.py`, `plugins_cmd.py`, `workspace_cmd.py` | Works. One large module, every command in one file. |
| Config, state, cache, runner, pacing | `huntkit/core/*.py` (flat modules) | Works. |
| Workspace + scope | `huntkit/core/workspace.py` | `in_scope` (wildcards, CIDR), `network_in_scope`, `safe_join` path guard. |
| Recon pipeline | `huntkit/pipeline.py` + `huntkit/plugins/` (18 plugins) | Parallel waves, resume, cache. |
| Active scan | `huntkit/scanner/` | nuclei + dalfox, re-scope-filtered. |
| Verification (Milestone A) | `huntkit/verify/` | Merged in #39. Bounded probe, soft-404 baseline, no redirects. |
| Intelligence | `huntkit/intel/` | Rule tables, scoring, attack paths, `VerifyState` on `Signal`. |
| Knowledge | `huntkit/knowledge/playbooks.py` | 9 bug-class playbooks as data. |
| Reporting | `huntkit/report/` | md, html, json, sarif, pdf (best effort). |
| History, monitor, notify | `huntkit/history/`, `monitor/`, `notify/` | Snapshots, diff, webhook. |
| AI | `huntkit/ai/` | Ollama, Claude, OpenAI over stdlib `urllib`. Cloud approval gate in `advisor.py`. |
| Other | `enrich/`, `shots/`, `secrets/`, `fingerprint/`, `tui/` | Works. |

Grounded advisor (Milestone B) has a written plan
(`docs/superpowers/plans/2026-11-20-grounded-advisor-milestone-b.md`, untracked)
and no code yet. Milestone C (curl + Burp export + Burp extension) is designed in
`docs/superpowers/specs/2026-11-19-verified-recon-advisor-design.md`, not planned.

## 2. Phase 0 findings already visible from the code

These answer the six questions in master roadmap section 0.2. They go into
`ARCHITECTURE_AUDIT.md` as the starting list; the audit confirms and extends them.

1. **Plugin interface.** All 18 tools subclass `ToolPlugin` in
   `plugins/base.py`. Uniform. But `plugins/registry.py` discovers only inside
   `huntkit.plugins` and explicitly rejects any subclass whose `__module__` is
   outside the package. An external package (God Mode) cannot add a tool today.
2. **Scope on every active path.** Enforced, but in seven separate places:
   the recon and monitor seed checks in `app/main.py`, the output filter in
   `pipeline.py`, target selection in `scanner/runner.py`, `enrich/engine.py`,
   `shots/runner.py`, `verify/engine.py`. Each module calls `ws.in_scope` itself.
   Nothing structural stops a new module from forgetting it.
3. **Normalized findings.** No. `scans/findings.json` stores raw tool lines keyed
   by tool name (`{"tools": {"nuclei": [...], "dalfox": [...]}}`). Parsing
   happens later inside `intel/signals.py`.
4. **Traceability.** Partial. `Signal` carries `host`, one representative
   `evidence` string, `count`, and after verify a `state` + `verified_evidence`.
   No source tool, no run id, no link back to the raw line or file.
5. **Reproducible monitoring.** Snapshots are timestamped JSON of the result
   sets, so a diff is reproducible. The raw tool output that produced a snapshot
   is not pinned to it.
6. **Program isolation.** Workspaces are separated by folder with a traversal
   guard. The tool cache is shared: one `.cache` under the workspace root for all
   programs (`app/context.py`), content-addressed by binary + args + stdin.
   Record it; decide whether the cache moves inside each workspace.

Other items for the audit:

- **Audit trail.** `state.json` records stage lifecycle only (status, start,
  finish, error, counts). There is no per-action record of who asked for what,
  against which target, and what the decision was.
- **Approval gate.** Exists once, for cloud AI sends (`ai/advisor.py`), enforced
  inside the layer, not just the CLI. This is the pattern to generalize.
- **Rate limiting.** `core/pacing.py` renders one policy into each tool's own
  flags; Python-side probes (verify, enrich, notify) use `config.http.delay`
  sleeps. Delegated, not enforced centrally.
- **Packaging.** `pyproject.toml` still declares `ai = ["httpx>=0.27"]` but the AI
  layer uses stdlib `urllib`. Stale extra.

## 3. Edition split, adjusted for what is already public

Everything already released under MIT (PyPI 0.4.0, the GHCR image, the GitHub
Action) stays MIT and stays in Standard. That includes the `advise` command with
local and cloud providers and the `verify` pass. God Mode adds on top; it does not
take anything back.

| Capability | Standard (public, MIT) | God Mode (private package) |
| --- | --- | --- |
| Recon, scan, enrich, shots, monitor, diff | yes | yes |
| Intel scoring, attack paths, playbooks | yes | yes |
| Verification of signals (`verify`) | yes | yes |
| Reports md/html/json/sarif/pdf | yes | yes, plus advanced report |
| Single-shot advisor (`advise`) | yes (already shipped) | yes |
| Evidence per endpoint + deterministic test plan (Milestone B) | open decision, see section 6 | yes |
| Export: curl commands, Burp scope and URL files | yes | yes |
| Burp extension (Montoya, live bridge) | no | yes |
| HTTP intelligence over captured traffic | no | yes |
| Multi-agent orchestrator | no | yes |
| Evidence intelligence (hashing, timeline, confidence) | basic record | full |
| Attack graph | attack paths table | graph engine + interactive view |
| Web dashboard | Rich TUI | web app |
| Policy engine, scope, rate limits, approvals, audit log | yes | yes (same engine) |

Safety stays in core and is never a paid feature, as the master roadmap says.

## 4. Structure: map, do not move

The master roadmap proposes a new tree (`core/config/`, `recon/`, `scan/`,
`reporting/`, `cli/` ...). Renaming working packages breaks every import, the
tests, the console script (`huntkit = "huntkit.app.main:run"`), and anyone
importing HuntKit as a library, for no functional gain. So existing packages keep
their names, and only genuinely new concerns get new packages.

| Master roadmap path | Real path | Action |
| --- | --- | --- |
| `core/config/` | `core/config.py` | keep |
| `core/workspace/` | `core/workspace.py` | keep; scope matching moves to `policy/scope.py`, `Workspace.in_scope` delegates |
| `core/runner/` | `core/runner.py`, `utils/process.py` | keep |
| `core/state/` | `core/state.py` | keep |
| `core/events/` | event dicts already passed via `EventFn` in pipeline/scanner | lift into `core/events.py` |
| `core/exceptions/` | none | new `core/errors.py` |
| `policy/` | scattered `in_scope` calls, `core/pacing.py`, `ai/advisor.py` gate | **new package** |
| `recon/` | `pipeline.py` + `plugins/` | keep |
| `scan/` | `scanner/` | keep |
| `intel/` | `intel/` + `verify/` | keep |
| `knowledge/` | `knowledge/` | keep |
| `reporting/` | `report/` | keep |
| `monitoring/` | `monitor/`, `notify/`, `history/` | keep |
| `integrations/` | none | **new**: curl and Burp file export (Milestone C, Standard half) |
| `licensing/` | none | **not in public core**, lives in `huntkit/godmode/licensing/` (see Phase 3) |
| `cli/` | `app/` | keep the name; split `main.py` into `app/commands/<name>.py` |
| feature registry | none | **new** `editions/` |

## 5. Phases, re-cut

Version numbers follow the master roadmap where they still make sense. Each phase
is one or more PRs on `main` with tests, ruff, format, mypy, bandit, pip-audit
green and coverage at or above 90%.

### Phase 0: audit and baseline (no behaviour change)

- `docs/ARCHITECTURE_AUDIT.md`: section 2 above, confirmed and extended, one row
  per finding with file:line and a severity.
- `docs/SECURITY_AUDIT.md`: run the security-audit workflow over the package
  (network egress points, subprocess argv construction, file writes, webhook,
  AI send path, Action/container). Fix nothing in this phase; record.
- `docs/DEVELOPMENT_BASELINE.md`: test count, coverage per package, CI jobs,
  command list with which ones have CLI tests and which do not.
- One CLI smoke test per command that lacks one (the exit criterion "every
  documented command has a test").

Exit: three documents merged, every command has at least one test, CI green.

### Phase 1 (v0.5.0): editions foundation

1. Split `app/main.py` into `app/commands/` modules, one per command, same CLI
   surface. Pure move, existing tests unchanged.
2. `editions/` package: `Feature(id, edition, min_core, requires, status, reason)`
   and a `FEATURES` catalog for what Standard ships. `huntkit edition` and
   `huntkit features` commands.
3. Entry points, three groups:
   - `huntkit.plugins`: external `ToolPlugin` classes. The registry keeps the
     in-package walk and adds entry-point loading; the `__module__` filter applies
     only to the in-package walk.
   - `huntkit.commands`: an external package attaches a Typer sub-app
     (this is how `huntkit godmode ...` and `huntkit license ...` appear).
   - `huntkit.features`: an external package registers its features.
   A broken or incompatible entry point is reported in `doctor` and skipped, never
   a CLI crash.
4. Compatibility contract: God Mode declares `huntkit>=X,<Y`; core exposes
   `huntkit.editions.CORE_API_VERSION`; workspace layout gets a version field in
   `state.json` with a migration hook.
5. Drop the stale `ai` extra.

Deliverables: `docs/ARCHITECTURE.md`, `docs/FEATURE_REGISTRY.md`,
`docs/EDITION_COMPATIBILITY.md`.

Exit: a dummy test package registered through entry points adds a plugin, a
command, and a feature; uninstalled, Standard runs unchanged.

### Phase 2 (v0.5.1): policy engine and action gateway

New `huntkit/policy/`:

- `scope.py`: the matching code from `core/workspace.py`; `Workspace` delegates,
  so every existing call keeps working.
- `engagement.py`: the engagement file from the master roadmap (authorization
  reference, scope, limits, permissions), stored as
  `<workspace>/engagement.yaml`. Existing `scope/in_scope.txt` and
  `out_scope.txt` stay the source for scope and are read into it, so old
  workspaces need no migration.
- `risk.py`: R0 offline, R1 low-impact recon, R2 controlled active test (needs
  approval), R3 destructive (blocked by default). The level comes from the action
  type in code, never from the caller, so nothing can lower its own level.
- `gateway.py`: `ActionRequest(actor, action, target, risk, params)` then
  `PolicyDecision(allowed, reason, approval_id)`. Scope, permission, rate limit,
  risk, approval, in that order.
- `audit.py`: append-only JSON lines at `<workspace>/audit.jsonl`, one entry per
  decision and per result: actor, engagement, target, action, decision,
  approval, outcome, timestamp, evidence id. No secrets, no response bodies.
- `approvals.py`: generalize the advisor gate. An approval binds to the exact
  action, target, and parameters and has an expiry; any change invalidates it.

Migration: route the seven scope call sites from section 2 through the gateway
one PR at a time (verify first, it is the newest and smallest). The advisor gate
becomes a gateway call with risk "egress to cloud".

Exit test (architecture test in the suite): every module that opens a socket or
spawns a process does it through an approved entry point that consults the
gateway. Implemented as an AST scan over `huntkit/` for `urlopen`, `subprocess`,
and `socket` usage outside an allowlist.

### Phase 2b (v0.6.0, Standard): Milestone B and the Standard half of C

Milestone B as already planned, with two adjustments so it becomes the seed of
God Mode evidence instead of a parallel model:

- The `Evidence` record gets a stable id and a SHA-256 of what it captured, so
  the Phase 8 evidence store can adopt it as is.
- The reflection canary probe goes through the policy gateway (R1).

Then Milestone C, Standard half: `huntkit/integrations/` with curl output per
hypothesis and Burp-importable scope and URL files. The Burp extension moves to
God Mode (Phase 4).

### Phase 3: licensing, split in two

- **3a, with the first God Mode feature:** `huntkit/godmode/licensing/` with
  offline Ed25519 verification of a signed payload (product, edition, license
  id, features, issued, expires, grace period). Public key embedded in the God
  Mode build. `huntkit license activate|status|deactivate` and
  `huntkit godmode status|doctor` are a Typer sub-app from `huntkit/godmode/`.
  The public core contains no license code at all, so Standard has nothing to
  nag about and the public repo has no check to patch out. Keys can be issued by
  hand with a small signing script until there are paying users.
- **3b, at commercial launch (Phase 12):** the license server (FastAPI,
  PostgreSQL, Stripe webhooks, revocation list). Building it earlier means
  running billing infrastructure for a product that does not exist yet.

Distribution of the God Mode build: a private index or authenticated download,
never public PyPI and never inside the public `ghcr.io/raresney/huntkit` image.

### Phase 4+5 (v0.7.x, God Mode): HTTP intelligence first, Burp bridge second

Reverse the master order inside this block:

1. HTTP intelligence engine in Python, fed by **file import** first: Burp's
   saved-items XML and HAR. Normalization, endpoint templating
   (`/api/users/{id}`), parameter intelligence, context graph. Deterministic and
   fully testable offline. Redaction of cookies, tokens, and auth headers happens
   at import, before anything is stored or indexed.
2. Burp extension (Java, Montoya API) as a live transport into the same engine:
   ingestion, then context menu actions, then Repeater drafts the operator sends
   by hand. Local bridge with a per-session token, loopback bind, payload size
   limits. Community first, Professional extras behind a capability check.

This order means the analysis is proven on recorded traffic before any Java is
written, and the bridge only has to deliver data the engine already handles.

Exit: same traffic, any import order, identical normalized output.

### Phase 6 (v0.8.0, God Mode): agent framework

Build on `huntkit/ai/providers.py` (same interface, same three providers) and the
policy gateway. Start with an orchestrator and two agents (HTTP analysis and
hypothesis), read-only tools only. Typed tool calls, each one an
`ActionRequest`. Traffic, HTML, and tool output enter the context as quoted,
labelled data, never as instructions (prompt-injection guard). Token budget and
cost tracked per investigation. Add more agents only after the first two are
reliable.

### Phase 7 and 8 (v0.8.1 to v0.9.0, God Mode): testing engine and evidence

- Research knowledge per bug class extends `knowledge/playbooks.py` data (Pro
  adds procedures; the 9 public playbooks stay as they are).
- Test plan generator extends the Milestone B `TestPlan`.
- Confidence separate from severity: Low, Medium, High, Confirmed, with explicit
  criteria. The existing `VerifyState` maps into it.
- Evidence store under `<workspace>/evidence/HK-NNNN/` with redacted request and
  response, hashes, timeline from `audit.jsonl`. A finding reaches Confirmed only
  when its criteria are met by stored evidence, never by an agent setting it.

### Phase 9 to 12

- **9, attack graph:** grows from `IntelReport.attack_paths()` plus the context
  graph from Phase 5.
- **10, web dashboard:** God Mode. The Rich TUI stays in Standard.
- **11, skills:** markdown skills with frontmatter, discovered through an entry
  point group like plugins. Instructions only; the gateway stays the authority.
- **12, commercial release:** site, license server (3b), signed artifacts, SBOM,
  launch testing on Juice Shop, crAPI, DVWA, WebGoat.

## 6. Open decisions for the operator

Decided 2026-12-09:

- **Milestone B edition:** Standard, public, as planned. God Mode's investigation
  plans are the agent-driven version built on top of it.
- **Where this roadmap lives:** here, private. Not in the public repo.

Still open:

1. **Tool cache isolation.** Keep one shared content-addressed cache, or move it
   inside each workspace.
2. **God Mode delivery.** Private index service, authenticated download from the
   license server, or pip from this private repo with a token. Also whether the
   build keeps the distribution name `huntkit` (replaces Standard on install) or
   gets its own name.

## 7. First concrete steps

Private track (this repo):

1. **G0, skeleton:** `huntkit/godmode/` package with a feature catalog,
   `huntkit godmode status|doctor`, edition detection, `tests/godmode/`. One
   small hook in `app/main.py` to attach the sub-app.
2. **G1, HTTP intelligence over imported traffic:** Burp saved-items XML and HAR
   import, redaction at import, normalization, endpoint templating, parameter
   intelligence. Offline and deterministic (R0), so it does not wait for the
   policy engine.
3. **G2, licensing 3a:** offline Ed25519 verification and the `license` commands.

Public track (`HuntKit`), merged into Pro as each lands:

1. Phase 0 PR: the three audit documents, CLI smoke tests for any command
   without one.
2. Phase 1: split `app/main.py` into `app/commands/`, then `editions/` + entry
   points.
3. Phase 2: `policy/` with scope and audit first, then the gateway, then the
   seven call sites migrated one at a time, then the architecture test. Agents
   (Phase 6) and the Burp bridge actions wait for this.
4. Milestone B on the gateway.
