# Installing HuntKit God Mode

God Mode is HuntKit Standard plus a licensed layer for working with live HTTP
traffic: Burp import and a Burp extension, AI agents that propose Repeater
drafts, an evidence store with confidence levels, an attack graph and a local
web dashboard. Everything runs on your machine. HuntKit never sends a request
to a target; you send every request yourself, from Burp.

Use it only on systems you are authorised to test.

## What is in the bundle

| File | What it is |
| --- | --- |
| `huntkit-<version>-py3-none-any.whl` | The Python package, Standard core plus God Mode |
| `huntkit-burp-<version>.jar` | The Burp Suite extension |
| `INSTALL.md` | This guide |
| `LICENSE-GODMODE.txt` | The terms for God Mode |
| `LICENSE-MIT.txt` | The terms for the Standard core |
| `SHA256SUMS` | Checksums of the files above |

Check the download before you install it:

```bash
sha256sum -c SHA256SUMS                       # Linux, macOS (shasum -a 256 -c)
Get-FileHash .\huntkit-*.whl -Algorithm SHA256  # Windows PowerShell, compare by eye
```

## Requirements

- Python 3.10 or newer.
- Burp Suite Community or Professional, for the bridge and the extension.
  The extension needs Java 17 or newer, which Burp already bundles.
- For the AI agents, one of:
  - [Ollama](https://ollama.com) running locally. Nothing leaves your machine.
  - An Anthropic or OpenAI API key. Traffic summaries are then sent to that
    provider, and HuntKit asks before each cloud send.

## 1. Install the package

Use a virtual environment so God Mode does not mix with a Standard install:

```bash
python -m venv ~/.venvs/huntkit
source ~/.venvs/huntkit/bin/activate          # Windows: ~\.venvs\huntkit\Scripts\activate
pip install ./huntkit-<version>-py3-none-any.whl
```

If you already have HuntKit Standard from PyPI in the same environment, the
wheel replaces it. Both install the `huntkit` command.

## 2. Activate your license

You receive a license file (or an `HK1.` token) by email. Activate it once
per machine:

```bash
huntkit godmode license activate path/to/your.license
huntkit godmode license status
```

The license is checked offline against a public key built into the package.
No server is contacted, now or later. It is stored under `~/.config/huntkit`
(or `$HUNTKIT_CONFIG_HOME`). After the expiry date there is a grace period,
shown by `license status`; renew before it ends.

## 3. Check the machine

```bash
huntkit godmode status      # edition, versions, license, which features are unlocked
huntkit godmode doctor      # core version, workspace, AI settings, prerequisites
```

Fix anything `doctor` marks as failing before you go on.

## 4. Create a workspace with a scope

Every God Mode step checks the workspace scope first. Out-of-scope traffic is
dropped at import and drafts for out-of-scope hosts are refused.

```bash
huntkit init acme -s "*.acme.com"
```

An optional `engagement.yaml` in the workspace can forbid actions or cap their
rate. Every decision, allowed or refused, is written to `audit.jsonl` in the
workspace.

## 5. Load the Burp extension

1. In Burp, open Extensions, then Installed, then Add.
2. Extension type: Java. Select `huntkit-burp-<version>.jar`.
3. A HuntKit tab appears.

Start the bridge, then click Load session in the HuntKit tab:

```bash
huntkit godmode bridge serve -p acme
```

Send traffic with right-click, Send to HuntKit, or tick "Forward in-scope
proxy traffic as it happens". Live forwarding needs the target in Burp's
Target > Scope; with an empty scope the counter line shows every request as
"out of scope" and nothing is sent. Without Burp you can import a saved file
instead:

```bash
huntkit godmode traffic import burp-items.xml -p acme   # or a .har file
```

## 6. Set up the AI agents

For a local model, install Ollama and pull a model. On a GPU with 6 GB of
memory, `qwen2.5:7b` runs a full investigation in a few minutes; larger
models give better hypotheses and need more memory.

```bash
ollama pull qwen2.5:7b
huntkit godmode agents run -p acme --provider ollama --model qwen2.5:7b --drafts
```

The agents only read workspace data. They propose hypotheses and Repeater
drafts; nothing is sent until you approve a draft, fetch it into Repeater and
send it yourself.

## 7. Day to day

```bash
huntkit godmode traffic endpoints -p acme      # what the traffic covers
huntkit godmode traffic params -p acme         # parameters worth testing
huntkit godmode drafts list -p acme            # review what the agents proposed
huntkit godmode drafts approve DR-xxxxxxxxxx -p acme
huntkit godmode evidence new --draft DR-xxxxxxxxxx -p acme
huntkit godmode evidence verdict HK-0001 confirmed --indicator "..." -p acme
huntkit godmode graph paths -p acme            # attack paths and the next step
huntkit godmode dashboard -p acme              # the same, in your browser
```

The dashboard listens on 127.0.0.1 only. The link it prints signs your
browser in, so keep it to yourself. From
it you can approve or reject drafts, record verdicts and tick off plan steps;
those go through the same checks and audit log as the commands above.

## Updating

Install the new wheel over the old one. Your license and workspaces stay
where they are.

```bash
pip install --force-reinstall ./huntkit-<new-version>-py3-none-any.whl
```

## Removing

```bash
huntkit godmode license deactivate
pip uninstall huntkit
```

Workspaces are left on disk; delete them yourself if you no longer need them.

## Getting help

Run `huntkit godmode doctor` and include its output, your license id (from
`license status`) and the command that failed when you write to support.
Never send your license file, workspace data or captured traffic unless you
are asked for a specific file.
