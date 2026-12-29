# HuntKit

[![CI](https://github.com/Raresney/HuntKit/actions/workflows/ci.yml/badge.svg)](https://github.com/Raresney/HuntKit/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-blue)
![Coverage](https://img.shields.io/badge/coverage-97%25-brightgreen)
[![PyPI](https://img.shields.io/pypi/v/huntkit)](https://pypi.org/project/huntkit/)
[![Downloads](https://img.shields.io/pypi/dm/huntkit)](https://pypi.org/project/huntkit/)
[![GHCR](https://img.shields.io/badge/ghcr.io-huntkit-2496ED?logo=docker&logoColor=white)](https://github.com/Raresney/HuntKit/pkgs/container/huntkit)
![Release](https://img.shields.io/badge/release-v0.6.0-blue)

Local-first bug-bounty recon, methodology and workflow framework for _authorised_ testing. Free and open source under MIT.

HuntKit has two halves, in one package:

- **Standard** drives the bug-bounty toolchain you already use (subfinder,
  httpx, naabu, gau, nuclei, ffuf, dalfox, and the rest), keeps each engagement
  in its own workspace, scores the attack surface it finds, points you at the
  playbooks for the likely bug classes, and writes a report you can share.
- **God Mode** (`huntkit godmode ...`) works with live HTTP traffic: a Burp
  Suite extension and a loopback bridge, AI agents that read captured traffic
  and propose Repeater drafts, an evidence store with confidence levels, an
  attack graph, and a local web dashboard. HuntKit never sends a request to a
  target: it proposes, you send every request yourself from Burp.

Everything runs offline on your machine. Data leaves only through a cloud-AI
call you approve first. [docs/godmode/INSTALL.md](docs/godmode/INSTALL.md) sets
up the God Mode half.

> Authorised testing only. Use HuntKit against assets you own or that are
> explicitly in scope for a bug-bounty program or signed engagement. It keeps a
> per-program scope list and refuses recon on hosts you haven't declared in
> scope. You are responsible for staying within the rules.

## Demo

![HuntKit: an end-to-end recon run](docs/demo.svg)

A full pass (scope guard, recon, scan, analyze, report, then continuous
`monitor` and the live `dashboard`) against Acunetix's public, intentionally
vulnerable test site. [DEMO.md](DEMO.md) has the step-by-step walkthrough with
real output.

## God Mode: Burp + AI, with you in control

God Mode plugs HuntKit into the manual part of a bug hunt. Proxy a target
through Burp, and the HuntKit extension streams in-scope traffic over a
loopback bridge into a workspace, redacting credentials and emails at the door.
AI agents (a local Ollama model, or a cloud model you approve per send) read
that traffic and propose hypotheses and ready-to-send Repeater drafts. Nothing
reaches the target on its own: you approve a draft, fetch it into Repeater, and
send it yourself. Confirmed findings collect hashed evidence, a confidence
level, and a per-finding test plan, all visible on a local dashboard.

The whole engagement on one screen, read-only and loopback-only:

![God Mode dashboard: workspace overview and attack paths by stage](docs/godmode/img/dashboard-overview.jpg)

A finding with its evidence, confidence, operator verdict and test plan:

![A finding with evidence, confidence and a test plan](docs/godmode/img/dashboard-finding.jpg)

The attack graph: hosts, endpoints, parameters, hypotheses, drafts, findings
and evidence, with ranked attack paths and DOT/Mermaid export:

![The attack graph of one engagement](docs/godmode/img/dashboard-graph.jpg)

What makes it safe to run on a real engagement:

- **HuntKit never sends to the target.** Agents only read stored traffic and
  propose; the operator sends every request from Burp. A draft is refused if
  its host is out of scope.
- **Secrets never reach a model.** Credentials and emails are redacted at
  import, so a cloud summary never carries them.
- **No auto-confirm.** A finding is only "confirmed" when the confirming
  indicator appears in a stored test response and not in the baseline.
- **Everything is audited.** Every approval, verdict and plan edit, from the
  CLI or the dashboard, goes through the same scope, policy and audit checks.

Set it up with [docs/godmode/INSTALL.md](docs/godmode/INSTALL.md); the Burp
extension lives in [extensions/burp](extensions/burp).

## Highlights

- The recon pipeline (`subdomains → resolve → live → ports → urls`) runs every
  available tool in each wave in parallel, dedupes on disk, resumes by stage,
  and has an opt-in content-addressed cache. Seed it with a domain, or with an
  IP/CIDR to scan an address range (that skips the subdomain/DNS phase).
- Each external tool is one file in `huntkit/plugins/`. To add a tool, drop in
  a file; the pipeline wires it in by capability.
- `scan` drives the vuln/fuzz plugins (nuclei, dalfox, and so on) over the URLs
  recon gathered, re-checks them against scope, and writes findings to the
  workspace's `scans/` dir. `analyze` folds those findings into host scoring.
- The intelligence engine turns recon output and scan findings into scored,
  prioritised hosts and attack paths (which bug class to run, and where), using
  a declarative signal catalog. It runs offline and never touches the target.
- The knowledge base has full playbooks for 9 bug classes (detection, payloads,
  bypasses, tools, references), linked from the attack paths.
- Reports come from one model, rendered to Markdown, a self-contained HTML
  page, JSON, or SARIF 2.1.0 for GitHub code scanning and CI. PDF needs
  `weasyprint`; without it you get print-ready HTML.
- The optional AI advisor hands the scored surface to a local Ollama model, or
  to a cloud model (Claude/OpenAI) after an approval prompt that shows exactly
  what will be sent.
- Two content scanners: one finds secrets and JS endpoints and redacts what it
  prints, the other fingerprints CDN, WAF, cloud and tech from headers.
- `enrich` hashes each origin's favicon (the Shodan `http.favicon.hash:` pivot)
  and maps every host to its ASN and BGP prefix, so one asset leads you to the
  rest of the estate.
- `shots` drives `gowitness` over the live URLs, and the report embeds the
  captures as an inlined grid, so the HTML stays a single file. It helps when
  you need to skim a large surface.
- `diff` snapshots a program's result set and shows the delta on the next
  sweep: new subdomains, newly live URLs, and new findings.
- `dashboard` shows the whole engagement on one screen (priority, recon
  surface, top hosts, attack paths, notable exposures, enrichment), and
  `--watch` redraws it live. It uses Rich and needs no extra deps.
- `monitor` re-sweeps a program, diffs the result against the last snapshot,
  and posts to a Slack/Discord webhook when a new finding turns up.
  `--interval N` repeats the sweep every N minutes.

## Install

Requires Python 3.10+. Runtime deps are `typer`, `rich` and `pyyaml`.

```bash
pip install huntkit         # or: pipx install huntkit
huntkit doctor
```

Or from source:

```bash
git clone https://github.com/Raresney/HuntKit.git
cd HuntKit
pip install -e .            # or: pipx install .

# run it:
python -m huntkit doctor
```

The external tools are the usual bug-bounty stack. `doctor` shows what you have
and prints an install hint for anything missing. HuntKit skips the stages whose
tools are absent, so it still runs on a fresh box.

On a Debian-family box (Kali, Ubuntu) one script installs the toolchain and
HuntKit itself:

```bash
bash scripts/install-tools.sh    # apt + go install + arjun, then huntkit in a venv
```

The tools are Linux-native, so a Kali VM (or WSL) is the intended runtime.

### Docker image with the full toolchain

The image carries HuntKit and every external tool, so you can run it anywhere
Docker runs without setting up a Linux box. Pull the published image from GHCR:

```bash
docker pull ghcr.io/raresney/huntkit:latest
docker run --rm ghcr.io/raresney/huntkit doctor
```

Or build it yourself:

```bash
docker build -t huntkit .
docker run --rm huntkit doctor

# a real run: mount a dir to keep workspaces, add caps for naabu's SYN scan
docker run --rm -v "$PWD/hk-data:/data" \
    --cap-add=NET_ADMIN --cap-add=NET_RAW \
    huntkit recon acme.com -p acme
```

Engagement data lives in the `/data` volume (`HUNTKIT_HOME`). Mount a host
directory to keep it between runs; the image never contains a workspace.

### GitHub Action: scheduled recon into the Security tab

HuntKit ships a composite Action (`action.yml`) that runs a full sweep in the
toolchain container and writes a SARIF report. Add
`github/codeql-action/upload-sarif` after it and the findings show up in your
repo's Security → Code scanning view:

```yaml
permissions:
  security-events: write
  contents: read

steps:
  - uses: Raresney/HuntKit@v0.6.0
    id: hunt
    with:
      target: example.com # domain, IP, or CIDR; authorised assets only
      scope: "*.example.com" # defaults to the target
  - uses: github/codeql-action/upload-sarif@v3
    with:
      sarif_file: ${{ steps.hunt.outputs.sarif }}
      category: huntkit
```

Inputs: `target` (required), `scope`, `program`, `scan` (run nuclei/dalfox,
default `true`), `verify` (confirm signals with a bounded HTTP probe, default
`true`), `image`, `output`. A sweep that finds nothing still writes a valid,
empty SARIF, so the upload step does not fail. A copy-paste workflow is in
[`examples/code-scanning.yml`](examples/code-scanning.yml).

[docs/CASE_STUDY.md](docs/CASE_STUDY.md) walks through a real run against
`scanme.nmap.org` (Nmap's public host that allows scanning), from recon to six
scored signals to the SARIF in the Security tab. The SARIF it produced is
checked in at [`examples/scanme.nmap.org.sarif`](examples/scanme.nmap.org.sarif),
and the [`demo-scan` workflow](.github/workflows/demo-scan.yml) reproduces the
run from the Actions tab.

## Quick start

```bash
# 1. create a workspace + declare scope
python -m huntkit init acme -s "*.acme.com" -x blog.acme.com

# 2. run the recon pipeline
python -m huntkit recon acme.com -p acme

# 3. actively scan the gathered URLs (nuclei, dalfox, …)
python -m huntkit scan -p acme

# 4. enrich: favicon hashes (Shodan pivot) + ASN/BGP origins
python -m huntkit enrich -p acme

# 5. screenshot every live URL (feeds the report gallery)
python -m huntkit shots -p acme

# 6. score the surface into prioritised hosts + attack paths
python -m huntkit analyze -p acme

# 7. pull a full playbook for a bug class the analysis points at
python -m huntkit playbook ssrf

# 8. write a shareable report (embeds the screenshot gallery)
python -m huntkit report -p acme -f html

# 9. (optional) ask a local LLM to prioritise it
python -m huntkit advise -p acme --provider ollama

# 10. (optional) re-sweep on a schedule, ping me when a new finding lands
python -m huntkit monitor acme.com -p acme \
    --webhook "$SLACK_WEBHOOK" --interval 360
```

With a single workspace, `-p` is inferred.

## Commands

| Command                                                                                              | What it does                                                                                                                                                     |
| ---------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `doctor`                                                                                             | Show which external tools are installed / missing, and where data lives.                                                                                         |
| `init <program> -s <scope>`                                                                          | Create a workspace and set in/out scope (`*.wildcards` ok).                                                                                                      |
| `recon <domain\|ip\|cidr> [--stage] [--threads] [--fresh] [--no-cache] [--no-verify]`                | Parallel, resumable recon pipeline. An IP/CIDR seed skips the subdomain phase. Confirms signals with a bounded probe afterwards unless `--no-verify`.            |
| `verify -p <program>`                                                                                | Confirm path/panel signals against the live target (scope-guarded). Marks each confirmed, dead, or unverified so reports and SARIF separate findings from leads. |
| `scan -p <program> [--tool] [--threads] [--no-cache] [--nuclei-arg]`                                 | Run the vuln/fuzz scanners (nuclei, dalfox) over the gathered in-scope URLs. `-N` passes extra args through to nuclei.                                           |
| `enrich -p <program> [--favicon/--no-favicon] [--asn/--no-asn]`                                      | Favicon hashes (Shodan pivot) + ASN/BGP origin per host.                                                                                                         |
| `shots -p <program>`                                                                                 | Screenshot every live in-scope URL (gowitness) for the report gallery.                                                                                           |
| `analyze -p <program>`                                                                               | Score hosts Low→Critical and roll signals into attack paths.                                                                                                     |
| `playbook [<id>] [--md]`                                                                             | List the bug-class knowledge base, or render one playbook.                                                                                                       |
| `report -p <program> [-f md\|html\|json\|sarif\|pdf]`                                                | Write an engagement report. `-f sarif` emits SARIF 2.1.0 for GitHub code scanning / CI.                                                                          |
| `diff -p <program> [--save] [--against <id>] [--list]`                                               | Snapshot the result set and show what changed since a baseline.                                                                                                  |
| `dashboard -p <program> [--watch <secs>]`                                                            | One-screen engagement overview; `--watch` redraws it live.                                                                                                       |
| `monitor <domain> -p <program> [--webhook <url>] [--notify-on findings\|changes] [--interval <min>]` | Re-sweep, diff vs. last snapshot, and webhook-notify on new findings.                                                                                            |
| `advise -p <program> [--provider] [--yes]`                                                           | LLM action plan (local, or cloud with approval).                                                                                                                 |
| `secrets <paths…> [--endpoints] [--out]`                                                             | Scan gathered text for leaked secrets + JS endpoints (redacted).                                                                                                 |
| `fingerprint <file\|-> [--out]`                                                                      | Identify CDN / WAF / cloud / tech from response headers.                                                                                                         |
| `config` · `plugins` · `workspace`                                                                   | Manage config, inspect the tool registry, list workspaces.                                                                                                       |
| `clean -p <program>`                                                                                 | Reset stage state and/or clear the tool cache.                                                                                                                   |
| `godmode status` · `godmode doctor`                                                                  | Show the God Mode edition and its features, or check this machine is ready for them.                                                                             |
| `godmode bridge serve -p <program>`                                                                  | Loopback bridge that receives captured traffic from the Burp extension.                                                                                          |
| `godmode traffic import\|endpoints\|params -p <program>`                                             | Import Burp/HAR traffic (redacted) and inspect endpoints and parameters.                                                                                         |
| `godmode agents run -p <program> [--drafts]`                                                         | AI agents read the traffic and propose hypotheses and Repeater drafts.                                                                                           |
| `godmode drafts list\|approve\|reject -p <program>`                                                  | Review proposed Repeater drafts; approve one to fetch into Burp, or reject it.                                                                                    |
| `godmode evidence ... -p <program>`                                                                  | Findings with hashed evidence, confidence levels and per-finding test plans.                                                                                     |
| `godmode graph paths -p <program>`                                                                   | Attack graph: ranked attack paths, with DOT/Mermaid export.                                                                                                      |
| `godmode dashboard -p <program>`                                                                     | The whole engagement in a local, read-only web view.                                                                                                             |

Bug classes: `idor`, `bac`, `xss`, `ssrf`, `sqli`, `ssti`, `subtakeover`,
`authn`, `cors`.

## How it fits together

```
recon  ──▶  scan  ──▶  intel.analyze  ──▶  report  ──▶  advise
(tools)    (nuclei/    (scores recon +     (md/html/json   (LLM, gated)
            dalfox)     scan findings →      /sarif)  │
                        attack paths)            │
                              └──────▶ knowledge playbooks (huntkit playbook <id>)

enrich  : favicon hashes + ASN/BGP origins over the recon surface (pivot outward)
shots   : gowitness screenshots of the live URLs, embedded in the HTML report
secrets / fingerprint : standalone scanners over content you've gathered
diff    : snapshot the result set and show the delta on the next sweep
monitor : re-sweep on a schedule; diff vs. last snapshot; webhook on new findings
```

The recon layer is a thin orchestrator over plugins. The analysis, knowledge,
reporting, AI and scanner layers are feature packages with no side effects,
built on a small `core` (config, workspace, state, runner) and `utils`.

## Security model

- Recon refuses any host that the program's in-scope list does not match, and
  honours out-of-scope patterns.
- Tools run argv-only, never through a shell.
- `http.rate_limit` (requests/sec), `http.delay` (seconds between requests)
  and `general.rate` (port-scan packets/sec) form one policy that HuntKit maps
  onto the native flags of every rate-aware tool (subfinder, dnsx, httpx,
  naabu, katana, nuclei, ffuf, dalfox), so you can slow a whole program down in
  one place. Real programs ban noisy scanners.
- The secret scanner masks every match, so its tables and JSON locate a leak
  without printing it again.
- A local AI provider (Ollama) stays offline. A cloud provider gets nothing
  until you confirm, after HuntKit shows you the exact text and the destination
  host. The advisor layer enforces this check, so it also holds when the CLI is
  bypassed.
- `monitor` only POSTs to a webhook you pass with `--webhook`, and only over
  http(s). Sending a diff to Slack or Discord gives engagement data to a third
  party, so it never happens by default, and the CLI names the destination host
  before it sends.
- `enrich` fetches favicons from in-scope targets over http/https, and its ASN
  lookup sends a resolved in-scope IP to Team Cymru's public WHOIS. That is the
  one call to a non-target host, and the CLI announces it before it runs.
- Engagement data is gitignored. Never commit a workspace.

## Extending HuntKit

Most extensions are a new row in a declarative catalog, with no new code path:

| To add…                    | Drop a row in…                                                |
| -------------------------- | ------------------------------------------------------------- |
| an external tool           | a one-file plugin in `huntkit/plugins/`                       |
| a scoring heuristic        | `PORT_RULES` / `PATH_RULES` / … in `huntkit/intel/signals.py` |
| a bug-class playbook       | `PLAYBOOKS` in `huntkit/knowledge/playbooks.py`               |
| a secret pattern           | `SECRET_PATTERNS` in `huntkit/secrets/patterns.py`            |
| a CDN/WAF/tech fingerprint | `FINGERPRINT_RULES` in `huntkit/fingerprint/rules.py`         |

## Workspace layout

```
~/.huntkit/<program>/
├── scope/     in/out scope lists
├── recon/     subdomains.txt, resolved.txt, live.txt, ports.txt
├── urls/      urls.txt
├── scans/     intel.json, findings.json, enrich.json, screenshots.json …
├── notes/     your own notes
├── history/   timestamped result snapshots (for `diff`)
├── reports/   generated md / html / json / sarif  (+ shots/ screenshots)
└── state.json stage tracking + counts
```

Override the base dir with `-w <dir>` or `$HUNTKIT_HOME`.

## Development

```bash
pip install -e ".[dev]"
ruff check huntkit tests     # lint
ruff format huntkit tests    # format (CI checks with --check)
mypy huntkit                 # type-check
pytest --cov=huntkit         # tests (97% coverage, gate at 90%)
```

CI runs lint, format-check, type-check and tests on Python 3.10 to 3.13.

[CONTRIBUTING.md](CONTRIBUTING.md) covers setup, conventions, and how to open a
pull request.

## Contributing and security

- [CONTRIBUTING.md](CONTRIBUTING.md): dev setup, the checks CI runs, and how
  to extend a catalog.
- [SECURITY.md](SECURITY.md): report vulnerabilities privately, not in a public
  issue.
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md): community standards.

## Acknowledgements

HuntKit orchestrates an open-source bug-bounty toolchain and owes it credit:
ProjectDiscovery's suite (subfinder, dnsx, httpx, naabu, katana, nuclei,
chaos), ffuf, dalfox, gowitness, gau, waybackurls, assetfinder, hakrawler,
amass, findomain, and arjun.

HuntKit is also listed on the [XERJ Corpus Hub](https://hub.xerj.org) as an AI
corpus, under this repository's MIT license with attribution.

## Changelog

See [CHANGELOG.md](CHANGELOG.md). Current release: v0.6.0.

## License

MIT, see [LICENSE](LICENSE). This covers all of HuntKit, God Mode included.
