# Contributing to HuntKit

Thanks for contributing. HuntKit is a local-first recon and methodology
framework for authorised security testing, and changes to it follow the same
rules as using it.

## Ground rules

- Authorised testing only. Every example, test fixture and doc you add must
  target hosts that are safe and legal to probe: your own, or public sandboxes
  built to be scanned, such as `scanme.nmap.org` and `testphp.vulnweb.com`.
  Never commit output, payloads or defaults aimed at systems you do not own or
  have permission to test.
- No secrets in commits. API keys, tokens, cookies, real target data and
  personal information stay out of the code, the tests and the fixtures.
- Be respectful. See the [Code of Conduct](CODE_OF_CONDUCT.md).

## Getting set up

HuntKit needs Python 3.10 or newer, and its only runtime dependencies are
Typer, Rich and PyYAML. The external recon tools (subfinder, httpx, nuclei and
the rest) are needed only for live recon; the test suite runs without them.

```bash
git clone https://github.com/Raresney/HuntKit
cd HuntKit
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
```

## Before you open a PR

CI runs lint, format check, type check and the full test suite on Python 3.10
to 3.13. Run the same checks locally first:

```bash
ruff check huntkit tests      # lint
ruff format huntkit tests     # format (CI enforces with --check)
mypy huntkit                  # type-check
pytest --cov=huntkit          # tests + coverage (gate at 90%)
```

All four must pass. New behaviour needs tests, and CI fails a PR that takes
coverage below 90%.

## Design conventions

Most HuntKit features are rows in a catalog. Before you add a command or an
`if`, check whether what you want fits an existing table:

- A recon tool is a one-file plugin in `huntkit/plugins/`; the pipeline picks
  it up by capability.
- A scoring rule is a row in `PORT_RULES`, `PATH_RULES` and the other tables
  in `huntkit/intel/signals.py`.
- A bug-class playbook is a row in `PLAYBOOKS` in
  `huntkit/knowledge/playbooks.py`.
- A secret pattern or a CDN/WAF/tech fingerprint is a row in
  `huntkit/secrets/patterns.py` or `huntkit/fingerprint/rules.py`.

The [Extending](README.md#extending-huntkit) section of the
README has the full table.

Other conventions:

- Commands do what their `--help` says, and the machine formats (`json`,
  `sarif`) always write a valid document, even when a sweep finds nothing.
- Anything that reaches the network goes through the scope guard.
- `ruff format` owns layout, so match the surrounding code and do not
  hand-format.

## Commits and pull requests

- One logical change per PR. Small diffs get reviewed and merged sooner.
- Give the PR a clear title and say why the change is needed.
- Reference the issue it closes (`Closes #123`).
- Add an entry to `CHANGELOG.md` under `Unreleased` when behaviour changes.

## Reporting bugs and requesting features

Use the [issue templates](https://github.com/Raresney/HuntKit/issues/new/choose).
For anything security-sensitive, follow the [Security Policy](SECURITY.md) and
report it privately instead of in a public issue.
