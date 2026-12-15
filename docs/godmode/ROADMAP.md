# HuntKit roadmap: Standard and God Mode, adapted to the real codebase

Status: active, private (lives only in `HuntKit-Pro`). Source: the master
roadmap (v0.4.0 to commercial 1.0), re-cut against the code on `main` at a8ad35d.

The master roadmap keeps its intent. This version changes where each phase lands
in the tree we actually have, records what is already done, and orders the work
so a solo developer can ship it without breaking the public edition.

## 0. Repository model (decided 2026-12-09)

Two repositories, one codebase lineage:

| Repo | Visibility | Content |
| --- | --- | --- |
| `Raresney/HuntKit` | public, MIT | Standard edition. All core and safety work lands here first. |
| `Raresney/HuntKit-Pro` | private | God Mode. A full copy of HuntKit (history kept) plus the God Mode code. |

Rules that keep the two in sync and keep God Mode private:

1. Core changes go public first. Anything Standard should have (bug fixes,
   policy engine, Milestone B, audit work) is built in `HuntKit`, then pulled
   into Pro with `git fetch upstream && git merge upstream/main`.
2. God Mode code lives in `huntkit/godmode/`, `tests/godmode/`, and
   `docs/godmode/`, so upstream merges touch different files and do not
   conflict. Pro edits a core file only for a small hook. If the hook is generic
   (an entry point group, an extension point), it goes upstream instead.
3. Pro never reaches a public surface. In the Pro clone the `upstream` push URL
   is disabled. Every publishing job (`release.yml` to PyPI, `docker.yml` to
   GHCR, `demo-scan.yml`) carries `if: github.repository == 'Raresney/HuntKit'`,
   so Pro skips it. Tags stay off Pro until a private release pipeline exists.
4. The copied Standard code stays under MIT, with its notice kept. Files under
   `huntkit/godmode/`, `tests/godmode/`, and `docs/godmode/` are proprietary, as
   `huntkit/godmode/LICENSE` states.

Two tracks run side by side. The public track (Standard, in `HuntKit`) covers
the Phase 0 audit, the Phase 1 split of `app/main.py` and entry points, the
Phase 2 policy engine, Milestone B, and the Standard half of Milestone C. The
private track (God Mode, here) covers the `godmode` package, HTTP intelligence,
licensing, the Burp extension, agents, the evidence engine, the attack graph,
and the web dashboard.

## 1. What the code actually is today

Read from `huntkit/` on `main`. The master roadmap warned against trusting the
README for this.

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
(`docs/superpowers/plans/2026-11-20-grounded-advisor-milestone-b.md`, untracked
in the public repo) and no code yet. Milestone C (curl + Burp export + Burp
extension) is designed in
`docs/superpowers/specs/2026-11-19-verified-recon-advisor-design.md` but has no
plan.

## 2. Phase 0 findings already visible from the code

These answer the six questions in master roadmap section 0.2. They go into
`ARCHITECTURE_AUDIT.md` as the starting list, and the audit confirms and extends
them.

1. Plugin interface. All 18 tools subclass `ToolPlugin` in `plugins/base.py`,
   so the interface is uniform. `plugins/registry.py`, however, discovers only
   inside `huntkit.plugins` and rejects any subclass whose `__module__` is
   outside the package, so an external package cannot add a tool today.
2. Scope on every active path. Scope is enforced in seven separate places: the
   recon and monitor seed checks in `app/main.py`, the output filter in
   `pipeline.py`, target selection in `scanner/runner.py`, `enrich/engine.py`,
   `shots/runner.py`, and `verify/engine.py`. Each module calls `ws.in_scope`
   itself, and nothing structural stops a new module from forgetting to.
3. Normalized findings. `scans/findings.json` stores raw tool lines keyed by
   tool name (`{"tools": {"nuclei": [...], "dalfox": [...]}}`), and parsing
   happens later inside `intel/signals.py`. There is no common finding format.
4. Traceability. `Signal` carries `host`, one representative `evidence` string,
   `count`, and after verify a `state` + `verified_evidence`. It records no
   source tool, no run id, and no link back to the raw line or file.
5. Reproducible monitoring. Snapshots are timestamped JSON of the result sets,
   so a diff is reproducible. The raw tool output behind a snapshot is not
   pinned to it.
6. Program isolation. Workspaces are separate folders behind a traversal guard.
   The tool cache is shared: one `.cache` under the workspace root for all
   programs (`app/context.py`), content-addressed by binary + args + stdin. The
   audit records this, and section 6 lists the open decision.

Other items for the audit:

- `state.json` records stage lifecycle only (status, start, finish, error,
  counts). There is no per-action record of who asked for what, against which
  target, and what the decision was.
- The approval gate exists once, for cloud AI sends (`ai/advisor.py`), and the
  layer enforces it, so a caller outside the CLI cannot skip it. Phase 2
  generalizes this pattern.
- `core/pacing.py` renders one rate policy into each tool's own flags, and the
  Python-side probes (verify, enrich, notify) sleep for `config.http.delay`.
  Each tool enforces its own limit; nothing enforces one centrally.
- `pyproject.toml` still declares `ai = ["httpx>=0.27"]`, but the AI layer uses
  stdlib `urllib`, so the extra is stale.

## 3. Edition split, adjusted for what is already public

Everything already released under MIT (PyPI 0.4.0, the GHCR image, the GitHub
Action) stays MIT and stays in Standard. That includes the `advise` command with
local and cloud providers and the `verify` pass. God Mode only adds.

| Capability | Standard (public, MIT) | God Mode (private) |
| --- | --- | --- |
| Recon, scan, enrich, shots, monitor, diff | yes | yes |
| Intel scoring, attack paths, playbooks | yes | yes |
| Verification of signals (`verify`) | yes | yes |
| Reports md/html/json/sarif/pdf | yes | yes, plus advanced report |
| Single-shot advisor (`advise`) | yes (already shipped) | yes |
| Evidence per endpoint + deterministic test plan (Milestone B) | yes | yes, agent-driven plans on top |
| Export: curl commands, Burp scope and URL files | yes | yes |
| Burp extension (Montoya, live bridge) | no | yes |
| HTTP intelligence over captured traffic | no | yes |
| Multi-agent orchestrator | no | yes |
| Evidence intelligence (hashing, timeline, confidence) | basic record | full |
| Attack graph | attack paths table | graph engine + interactive view |
| Web dashboard | Rich TUI | web app |
| Policy engine, scope, rate limits, approvals, audit log | yes | yes (same engine) |

Safety stays in core and is never a paid feature, as the master roadmap says.

## 4. Structure: keep existing packages, add new ones

The master roadmap proposes a new tree (`core/config/`, `recon/`, `scan/`,
`reporting/`, `cli/` ...). Renaming working packages breaks every import, the
tests, the console script (`huntkit = "huntkit.app.main:run"`), and anyone
importing HuntKit as a library, and gains no function. Existing packages keep
their names, and new packages appear only for new concerns.

| Master roadmap path | Real path | Action |
| --- | --- | --- |
| `core/config/` | `core/config.py` | keep |
| `core/workspace/` | `core/workspace.py` | keep; scope matching moves to `policy/scope.py`, `Workspace.in_scope` delegates |
| `core/runner/` | `core/runner.py`, `utils/process.py` | keep |
| `core/state/` | `core/state.py` | keep |
| `core/events/` | event dicts already passed via `EventFn` in pipeline/scanner | lift into `core/events.py` |
| `core/exceptions/` | none | new `core/errors.py` |
| `policy/` | scattered `in_scope` calls, `core/pacing.py`, `ai/advisor.py` gate | new package |
| `recon/` | `pipeline.py` + `plugins/` | keep |
| `scan/` | `scanner/` | keep |
| `intel/` | `intel/` + `verify/` | keep |
| `knowledge/` | `knowledge/` | keep |
| `reporting/` | `report/` | keep |
| `monitoring/` | `monitor/`, `notify/`, `history/` | keep |
| `integrations/` | none | new: curl and Burp file export (Milestone C, Standard half) |
| `licensing/` | none | not in the public core; lives in `huntkit/godmode/licensing/` (see Phase 3) |
| `cli/` | `app/` | keep the name; split `main.py` into `app/commands/<name>.py` |
| feature registry | none | new `editions/` in core; the God Mode catalog is `huntkit/godmode/features.py` |

## 5. Phases, re-cut

Version numbers follow the master roadmap where they still fit. Each phase is
one or more PRs on `main` with tests, ruff, format, mypy, bandit, and pip-audit
green and coverage at or above 90%.

### Phase 0: audit and baseline (no behaviour change)

- `docs/ARCHITECTURE_AUDIT.md`: section 2 above, confirmed and extended, one row
  per finding with file:line and a severity.
- `docs/SECURITY_AUDIT.md`: run the security-audit workflow over the package
  (network egress points, subprocess argv construction, file writes, webhook,
  AI send path, Action/container). This phase records findings and fixes none.
- `docs/DEVELOPMENT_BASELINE.md`: test count, coverage per package, CI jobs,
  and the command list marked with which commands have CLI tests.
- One CLI smoke test per command that lacks one (the exit criterion "every
  documented command has a test").

Exit: three documents merged, every command has at least one test, CI green.

### Phase 1 (v0.5.0): editions foundation

1. Split `app/main.py` into `app/commands/` modules, one per command, with the
   same CLI surface. Pure move, existing tests unchanged.
2. `editions/` package: `Feature(id, edition, min_core, requires, status, reason)`
   and a `FEATURES` catalog for what Standard ships, plus `huntkit edition` and
   `huntkit features` commands.
3. Entry points, three groups:
   - `huntkit.plugins`: external `ToolPlugin` classes. The registry keeps the
     in-package walk and adds entry-point loading; the `__module__` filter applies
     only to the in-package walk.
   - `huntkit.commands`: an external package attaches a Typer sub-app.
   - `huntkit.features`: an external package registers its features.
   `doctor` reports a broken or incompatible entry point and skips it, and the
   CLI keeps running.
4. Compatibility contract: core exposes `huntkit.editions.CORE_API_VERSION`, and
   the workspace layout gets a version field in `state.json` with a migration
   hook. God Mode already checks a minimum core version (`MIN_CORE` in
   `huntkit/godmode/edition.py`).
5. Drop the stale `ai` extra.

Deliverables: `docs/ARCHITECTURE.md`, `docs/FEATURE_REGISTRY.md`,
`docs/EDITION_COMPATIBILITY.md`.

Exit: a dummy test package registered through entry points adds a plugin, a
command, and a feature; with it uninstalled, Standard runs unchanged.

### Phase 2 (v0.5.1): policy engine and action gateway

New `huntkit/policy/`:

- `scope.py`: the matching code from `core/workspace.py`. `Workspace` delegates
  to it, so every existing call keeps working.
- `engagement.py`: the engagement file from the master roadmap (authorization
  reference, scope, limits, permissions), stored as
  `<workspace>/engagement.yaml`. Existing `scope/in_scope.txt` and
  `out_scope.txt` stay the source for scope and are read into it, so old
  workspaces need no migration.
- `risk.py`: R0 offline, R1 low-impact recon, R2 controlled active test (needs
  approval), R3 destructive (blocked by default). The level comes from the action
  type in code and never from the caller, so nothing can lower its own level.
- `gateway.py`: `ActionRequest(actor, action, target, risk, params)` in,
  `PolicyDecision(allowed, reason, approval_id)` out. Checks run in this order:
  scope, permission, rate limit, risk, approval.
- `audit.py`: append-only JSON lines at `<workspace>/audit.jsonl`, one entry per
  decision and per result: actor, engagement, target, action, decision,
  approval, outcome, timestamp, evidence id. Entries hold no secrets and no
  response bodies.
- `approvals.py`: the advisor gate, generalized. An approval binds to the exact
  action, target, and parameters and has an expiry; any change invalidates it.

Migration: route the seven scope call sites from section 2 through the gateway
one PR at a time, starting with verify because it is the newest and smallest.
The advisor gate becomes a gateway call with risk "egress to cloud".

Exit test (an architecture test in the suite): every module that opens a socket
or spawns a process does it through an approved entry point that consults the
gateway. It is an AST scan over `huntkit/` for `urlopen`, `subprocess`, and
`socket` usage outside an allowlist.

### Phase 2b (v0.6.0, Standard): Milestone B and the Standard half of C

Milestone B as already planned, with two adjustments so God Mode evidence can
build on it:

- The `Evidence` record gets a stable id and a SHA-256 of what it captured, so
  the Phase 8 evidence store can adopt it as is.
- The reflection canary probe goes through the policy gateway (R1).

Then Milestone C, Standard half: `huntkit/integrations/` with curl output per
hypothesis and Burp-importable scope and URL files. The Burp extension moves to
God Mode (Phase 4).

### Phase 3: licensing, split in two

- 3a, with the first paid God Mode feature: `huntkit/godmode/licensing/` with
  offline Ed25519 verification of a signed payload (product, edition, license
  id, features, issued, expires, grace period), and the public key embedded in
  the God Mode build. `huntkit license activate|status|deactivate` joins the
  `huntkit godmode` command group built in G0. The public core contains no
  license code, so Standard never nags and the public repo has no check to patch
  out. A small signing script issues keys by hand until there are paying users.
- 3b, at commercial launch (Phase 12): the license server (FastAPI, PostgreSQL,
  Stripe webhooks, revocation list). Building it earlier means running billing
  infrastructure for a product that does not exist yet.

The God Mode build ships through a private index or an authenticated download,
never through public PyPI or the public `ghcr.io/raresney/huntkit` image.

### Phase 4+5 (v0.7.x, God Mode): HTTP intelligence first, Burp bridge second

This block reverses the master order:

1. HTTP intelligence engine in Python, fed first by file import: Burp's
   saved-items XML and HAR. It covers normalization, endpoint templating
   (`/api/users/{id}`), parameter intelligence, and the context graph, all
   deterministic and testable offline. Cookies, tokens, and auth headers are
   redacted at import, before anything is stored or indexed.
2. Burp extension (Java, Montoya API) as a live transport into the same engine:
   ingestion, then context menu actions, then Repeater drafts the operator sends
   by hand. The local bridge uses a per-session token, a loopback bind, and
   payload size limits. Community comes first, with Professional extras behind a
   capability check.

With this order the analysis is proven on recorded traffic before any Java is
written, and the bridge only delivers data the engine already handles.

Exit: the same traffic, imported in any order, gives identical normalized output.

### Phase 6 (v0.8.0, God Mode): agent framework

Build on `huntkit/ai/providers.py` (same interface, same three providers) and the
policy gateway. Start with an orchestrator and two agents (HTTP analysis and
hypothesis) that only have read-only tools. Tool calls are typed, and each one is
an `ActionRequest`. Traffic, HTML, and tool output enter the context as quoted,
labelled data and never as instructions, which guards against prompt injection.
Token budget and cost are tracked per investigation. More agents come only after
the first two are reliable.

### Phase 7 and 8 (v0.8.1 to v0.9.0, God Mode): testing engine and evidence

- Research knowledge per bug class extends the `knowledge/playbooks.py` data.
  Pro adds procedures, and the 9 public playbooks stay as they are.
- The test plan generator extends the Milestone B `TestPlan`.
- Confidence is separate from severity: Low, Medium, High, Confirmed, each with
  explicit criteria. The existing `VerifyState` maps into it.
- The evidence store lives under `<workspace>/evidence/HK-NNNN/` with redacted
  request and response, hashes, and a timeline from `audit.jsonl`. A finding
  reaches Confirmed only when stored evidence meets its criteria; an agent cannot
  set the status directly.

### Phase 9 to 12

- 9, attack graph: grows from `IntelReport.attack_paths()` plus the context
  graph from Phase 5.
- 10, web dashboard: God Mode. The Rich TUI stays in Standard.
- 11, skills: markdown skills with frontmatter, discovered through an entry
  point group the way plugins are. Skills are instructions; the gateway stays
  the authority on what runs.
- 12, commercial release: site, license server (3b), signed artifacts, SBOM,
  launch testing on Juice Shop, crAPI, DVWA, WebGoat.

## 6. Decisions

Decided 2026-12-09:

- Milestone B ships in Standard, public, as planned. God Mode's investigation
  plans are the agent-driven version built on top of it.
- This roadmap stays here, private, and is not in the public repo.

Still open:

1. Tool cache isolation: keep one shared content-addressed cache, or move it
   inside each workspace.
2. God Mode delivery: how the bundle from `build_release.py` reaches a buyer
   (a download link from the payment provider, a private index, or the license
   server). The wheel keeps the distribution name `huntkit` and replaces
   Standard on install; INSTALL.md tells buyers to use a separate virtual
   environment.

## 7. Next steps

Private track (this repo):

1. G0, skeleton. Done: `huntkit/godmode/` with the edition info and minimum-core
   check, the feature catalog (`features.py`), readiness checks (`doctor.py`),
   `huntkit godmode status|doctor`, `tests/godmode/`, and one hook in
   `app/main.py` that mounts the command group.
2. G1, HTTP intelligence over imported traffic. Done: `huntkit/godmode/traffic/`
   reads Burp saved-items XML and HAR, redacts credential headers, cookies,
   sensitive parameters and secret-catalog matches before storing anything,
   drops hosts outside the program scope, templates endpoints
   (`/api/users/{int}`), and flags parameters by bug class from the
   `PARAM_RULES` catalog. Commands: `huntkit godmode traffic import|endpoints|params`.
   Output is the same whatever order the traffic is imported in. The context
   graph from Phase 4+5 moves to G6, where the attack graph needs it.
3. G2, licensing 3a. Done: `huntkit/godmode/licensing/` verifies
   `HK1.<payload>.<signature>` tokens offline against the Ed25519 public keys in
   `keys.py`, and `huntkit godmode license activate|status|deactivate` manages
   the stored token. Paid features (every catalog row with `paid=True`, today
   the `traffic` commands) stop with exit code 3 when no license grants them;
   during the grace period they run and warn. `scripts/godmode/issue_license.py`
   creates keys and signs licenses by hand, and the private key stays outside
   every repository. The license server is still Phase 3b.

4. G3, Burp bridge, ingestion half. Done: `huntkit godmode bridge serve|info`
   runs a loopback-only HTTP bridge with a per-session token, `Host` and
   `Origin` checks, and body and batch limits. It feeds the G1 traffic engine.
   It refuses a workspace without an in-scope list, because it sees everything
   Burp proxies. `extensions/burp/` is the Montoya extension, with a suite tab,
   "Send to HuntKit" on selected items, and opt-in forwarding of in-scope proxy
   traffic. The Repeater drafts and other actions that change traffic wait for
   the policy gateway (public Phase 2).

5. G4, agent framework, first slice. Done: `huntkit godmode agents run|list|show`
   runs an HTTP analyst and then a hypothesis writer over the imported traffic.
   Both use the same providers as `advise`. Their four tools are read-only
   (`list_endpoints`, `get_endpoint`, `get_exchanges`, `list_signals`), and
   each call is an `agent.read` request to the gateway. Each model call is
   `ai.local_send` or `ai.cloud_send`; for a cloud model the operator agrees
   once per investigation and every send still gets its own single-use
   approval. Workspace data reaches the model inside nonce-marked data blocks.
   Endpoint keys and exchange ids the agents cite are checked against the
   workspace and dropped when they do not exist. Hypotheses stop at medium
   confidence until G5 evidence exists. A call and token budget bounds each
   investigation, and results go to `godmode/investigations/<id>/`.

6. G4, Repeater drafts. Done: `agents run --drafts` adds a third agent that
   turns hypotheses into request drafts, and `huntkit godmode drafts
   list|show|approve|reject` reviews them. A draft starts from a stored
   exchange and may change only the method, path, query, headers and body.
   Scheme, host and port stay those of the exchange, and credential headers
   can be removed but not set. Saving a draft is `draft.create` (R0) and
   handing it to Burp is `draft.deliver` (R1), both scoped to the draft's
   host, so a scope change after approval still stops delivery. The bridge
   gained `GET /v1/drafts/next` and `POST /v1/drafts/ack`, and the extension a
   Fetch drafts button that opens each approved draft in Repeater. HuntKit
   never sends a draft; the operator does, from Burp. Replays that HuntKit
   sends itself belong to G5, with the evidence store.

7. G5, evidence store, first slice. Done: `huntkit godmode evidence
   new|add|list|show|timeline|verdict|verify|criteria`. A finding (`HK-NNNN`)
   is opened by the operator, by hand or from a Repeater draft, and lives in
   `<workspace>/evidence/HK-NNNN/`. Evidence comes from Burp "Save items"
   exports of requests the operator already sent: each pair is redacted like a
   traffic import, the response body is kept after a stricter scrub (credential
   JSON members and form inputs), and both files get a SHA-256. The timeline is
   built from `audit.jsonl`. Confidence is never stored: Low with no intact
   evidence, Medium with any intact item, High with a baseline and a test item
   whose responses differ, Confirmed only when the operator's confirmed verdict
   names an indicator found in a test response and in no baseline. Changed files
   drop out and flag the finding. Opening, storing and verdicts are
   `finding.create`, `evidence.store` and `finding.verdict` (R0, scoped), and
   agents cannot record a verdict. Replays that HuntKit sends itself are the
   next slice, once there is a design for supplying credentials without storing
   them.

8. G5, evidence from Burp. Done: the bridge gained `GET /v1/findings` and
   `POST /v1/evidence`, and the extension a Send to HuntKit as evidence item
   on any request that has a response. The operator picks the finding, the
   kind and a note; the bridge redacts the pairs like `evidence add` and stores
   them as `burp-bridge` through `evidence.store`. Both routes answer 403 when
   the license lacks `evidence_engine`.

9. G5, test plans. Done: `huntkit godmode evidence plan new|show|add|step`.
   A new plan is a generic skeleton: a baseline step, one test step per
   Repeater draft linked to the finding (or one open test step), and with
   `--playbook <id>` one step per item of that playbook's detection checklist.
   Playbook steps point at the public knowledge base by id and index, so the
   checklist text is not copied into Pro. The operator fills in what each step
   expects and what would refute it. `evidence add --step S2` links the stored
   items to the step and marks it done. A plan never changes confidence; that
   still comes from the evidence. Plan writes are `plan.write` (R0, scoped) and
   agents cannot make them, except the planner below.

10. G5, planner agent. Done: `huntkit godmode agents plan HK-NNNN`. The
    planner gets the finding, its linked drafts and the playbook index, reads
    checklists with a `playbook_checks` tool (detection items only) and can
    look at the finding's traffic. Each step it returns must cite a linked
    draft, a playbook check by id and number, or the baseline; anything else is
    dropped with the reason. What a step says to do comes from that draft or
    playbook, not from the model, which only picks, orders and titles steps and
    writes one line each on what would support or refute the finding. The plan
    is written as `planner` through `plan.write`, every step to do. The planner
    never replaces a plan with progress, replaces an untouched one only with
    `--replace`, and cannot add or edit steps, link evidence or record a
    verdict. Runs are kept in `<workspace>/godmode/planner/`. Needs both
    `ai_agents` and `advanced_testing`.

11. G6, attack graph. Done: `huntkit godmode graph summary|paths|node|export`.
    The graph is built on every read from what the workspace holds: hosts and
    live recon signals from `huntkit analyze`, traffic endpoints and their
    parameters with bug-class hints, agent hypotheses, Repeater drafts, and
    findings with their plans and evidence. Nothing is stored or sent. Each
    playbook something points at becomes an attack path with a stage: surface
    (only signals or parameter hints), lead (a hypothesis or draft), finding
    (open, Low), evidence (open, Medium or High), confirmed (operator verdict
    with an indicator). Refuted findings are listed but never raise a stage.
    `paths` ranks by stage, then recon severity, then reach, and names the
    HuntKit command that moves each path along. `--host` narrows any command
    to one host. `export` writes JSON, Graphviz DOT or a Mermaid flowchart;
    labels come from traffic and agents, so each format escapes them. The
    interactive view belongs to G7.

12. G7, web dashboard, read-only first slice. Done: `huntkit godmode
    dashboard`. A local web view of one workspace: overview, attack paths,
    the graph drawn in columns with a node panel, findings with plan,
    evidence (redacted request and response), verdict and timeline, traffic
    endpoints with parameter hints, agent investigations and drafts. The
    server binds loopback only and serves GET and HEAD only. The CLI prints a
    `/?t=<token>` link that sets an HttpOnly, SameSite=Strict cookie and
    redirects so the token leaves the address bar. It checks the `Host`
    header, refuses foreign `Origin` and cross-site `Sec-Fetch-Site`, and
    sends a strict Content-Security-Policy with no inline script. The page
    code writes workspace text as text, never as markup. Actions from the
    browser (approving drafts, verdicts, plan steps) are a later slice; the
    CLI stays the way to change anything.

13. Agents on a local model. Done: only the HTTP analyst browses the traffic
    with tools, starting from HuntKit's own candidate leads. The hypothesis
    writer gets a summary of each endpoint the analyst named, and the drafter
    gets one captured request per hypothesis endpoint, so both answer in one
    reply. Each step in `events.jsonl` records how long its model call took.
    On a 6 GB laptop GPU a full run with `--drafts` took 152 seconds on
    `qwen2.5:7b`, which fits the card. On `qwen2.5:14b`, which spills to the
    CPU, the same run took about 16 minutes.

14. G7, dashboard actions. Done: the Agents page approves and rejects drafts,
    and a finding's page records or clears the operator's verdict and sets
    the status of each plan step. Each action is a POST that calls the same
    store function as its CLI command, so the same rules hold. Verdicts and
    plan edits pass the gateway as `operator` and land in the audit log, and
    each action checks the license feature of its command. On top of the
    read-only guards, a POST needs the dashboard's own `Origin`, a JSON
    content type, an `X-HuntKit-CSRF` header matching a second random token
    from `/api/session`, and a body of at most 16 KB.

15. Audited draft reviews. Done: approving or rejecting a draft, from the
    CLI or the dashboard, is a `draft.review` action (R0, scoped to the
    draft's host). The gateway decides first and the outcome lands in the
    audit log, so an engagement file can deny reviews and a host that left
    scope cannot be approved. Agents cannot review drafts, and the move to
    delivered stays with the bridge.

16. Distribution kit. Done: `scripts/godmode/build_release.py` builds the
    buyer bundle (wheel, Burp jar, install guide, both license texts,
    SHA256SUMS, zip) and audits the wheel and jar first: required files
    present, no private key, license file, issuing script, test or workspace
    data. The wheel now ships `huntkit/godmode/LICENSE` and its metadata
    names both licenses. `issue_license.py` appends every license to a
    ledger (token hash only) and lists it. Buyer guide in
    [INSTALL.md](INSTALL.md), release checklist in
    [BURP_TEST.md](BURP_TEST.md), sales copy draft in
    [SALES_PAGE.md](SALES_PAGE.md). Open: price, payment provider, support
    address, refund terms, the release version, and where the page lives.

Every row of the feature catalog is now available.

Public track (`HuntKit`), merged into Pro as each piece lands:

1. Phase 0 PR: the three audit documents and CLI smoke tests for any command
   without one.
2. Phase 1: split `app/main.py` into `app/commands/`, then `editions/` and entry
   points.
3. Phase 2: `policy/` with scope and audit first, then the gateway, then the
   seven call sites migrated one at a time, then the architecture test. Done in
   HuntKit #40 to #47 and merged into Pro. That includes the advisor send as
   `ai.cloud_send` (R2, one approval per send) and the optional
   `engagement.yaml` with permissions, `max_risk` and per-minute limits.
   God Mode registers its own actions through
   `register_action` (HuntKit #44) in `huntkit/godmode/actions.py`; today that
   is `traffic.store` (R0), which `traffic/store.py` uses for both imports and
   the Burp bridge. The bridge server is on the Pro copy of the architecture
   allowlist. G4 agents and the Burp bridge actions can now build on the
   gateway.
4. Milestone B on the gateway.
