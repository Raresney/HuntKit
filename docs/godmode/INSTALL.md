# Installing HuntKit God Mode

God Mode is the HuntKit layer for working with live HTTP traffic: Burp import
and a Burp extension, AI agents that propose Repeater drafts, an evidence store
with confidence levels, an attack graph and a local web dashboard. It ships in
the same package as the Standard core and is free and open source under the
MIT license. Everything runs on your machine. HuntKit never sends a request to
a target; you send every request yourself, from Burp.

Use it only on systems you are authorised to test.

## Requirements

- Python 3.10 or newer.
- Burp Suite Community or Professional, for the bridge and the extension.
  The extension needs Java 17 or newer, which Burp already bundles.
- For the AI agents, one of:
  - [Ollama](https://ollama.com) running locally. Nothing leaves your machine.
  - An Anthropic or OpenAI API key. Traffic summaries are then sent to that
    provider, and HuntKit asks before each cloud send.

## 1. Install the package

From PyPI, in a virtual environment:

```bash
python -m venv ~/.venvs/huntkit
source ~/.venvs/huntkit/bin/activate          # Windows: ~\.venvs\huntkit\Scripts\activate
pip install huntkit
```

Or from a clone of the repository, for the latest code:

```bash
git clone https://github.com/Raresney/HuntKit
cd HuntKit
pip install -e .
```

Both install the `huntkit` command, Standard and God Mode together.

## 2. Check the machine

```bash
huntkit godmode status      # edition, versions, and the feature catalog
huntkit godmode doctor      # core version, workspace, AI settings, prerequisites
```

Fix anything `doctor` marks as failing before you go on.

## 3. Create a workspace with a scope

Every God Mode step checks the workspace scope first. Out-of-scope traffic is
dropped at import and drafts for out-of-scope hosts are refused.

```bash
huntkit init acme -s "*.acme.com"
```

An optional `engagement.yaml` in the workspace can forbid actions or cap their
rate. Every decision, allowed or refused, is written to `audit.jsonl` in the
workspace.

## 4. Load the Burp extension

Build the extension jar from `extensions/burp` (see its README), then:

1. In Burp, open Extensions, then Installed, then Add.
2. Extension type: Java. Select the `huntkit-burp-<version>.jar` you built.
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

## 5. Set up the AI agents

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

## 6. Day to day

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
browser in, so keep it to yourself. From it you can approve or reject drafts,
record verdicts and tick off plan steps; those go through the same checks and
audit log as the commands above.

## Updating

```bash
pip install --upgrade huntkit        # from PyPI
git pull && pip install -e .         # from a clone
```

Your workspaces stay where they are.

## Getting help

Run `huntkit godmode doctor` and open an issue with its output and the command
that failed. Never attach workspace data or captured traffic unless you are
asked for a specific file.
