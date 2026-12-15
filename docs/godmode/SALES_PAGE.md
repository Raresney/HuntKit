# Sales page draft

Copy for the God Mode page. Nothing here is published. Items in
[brackets] are decisions still open: price, payment provider, support
address, refund terms. Every claim below matches what the build does today;
keep it that way when editing.

---

## HuntKit God Mode

**Your Burp traffic, read by agents that never send a request.**

HuntKit Standard is free and open source: recon, methodology playbooks and
reports for authorised testing. God Mode adds the part that starts once you
are logged in and clicking through the app. It reads the traffic you already
captured, points at the endpoints and parameters worth a closer look, drafts
Repeater requests for you to review, and keeps the evidence that backs a
finding.

It runs on your machine. With a local model, no traffic leaves it.

### What you get

- **HTTP intelligence.** Import Burp or HAR traffic, or stream it from the
  Burp extension. HuntKit groups requests into templated endpoints, lists
  the parameters worth testing and the bug class each one suggests.
  Session cookies and tokens are redacted on the way in.
- **Burp extension.** Send requests to HuntKit with a right-click, or
  forward in-scope proxy traffic as you browse. Approved drafts open in
  their own Repeater tabs. Works in Community and Professional.
- **AI agents.** An analyst, a hypothesis writer and a drafter work over
  the stored traffic and propose Repeater drafts with a rationale and what
  to expect. They use Ollama locally, or Anthropic or OpenAI if you choose,
  with a prompt before every cloud send.
- **Evidence and confidence.** Store the baseline and test responses for a
  finding, hashed. A finding only reaches Confirmed when the response you
  stored shows the indicator you named.
- **Test plans.** A planner agent turns a finding into manual steps from
  the public playbooks, each with what confirms it and what refutes it.
- **Attack graph.** Hosts, endpoints, parameters, leads and findings in one
  graph, with the most advanced attack paths first and the next step for
  each. Export to Graphviz or Mermaid.
- **Local dashboard.** All of the above in your browser, on 127.0.0.1.
  Approve drafts, record verdicts and tick off plan steps there.

### What it will not do

- Send requests to a target. You send every request yourself, from Burp.
- Touch anything outside your scope. Every step checks the workspace scope,
  and an engagement file can forbid actions or cap their rate.
- Act without a record. Every decision, allowed or refused, goes to an
  audit log in the workspace.
- Call home. The license is checked offline, against a key in the package.

### Who it is for

Bug bounty hunters and pentesters who already use Burp and want help
deciding what to test next, and a clean trail of what they tested.

### Requirements

Python 3.10+, Burp Suite Community or Professional, and for the agents
either Ollama (a 6 GB GPU runs `qwen2.5:7b`) or an Anthropic or OpenAI key.
Tested on Windows and Linux. [macOS once tested.]

### Pricing

[Price] per year, one user, all God Mode features, updates for the year.
After it expires, God Mode keeps working through a [14]-day grace period,
then the paid commands lock. HuntKit Standard keeps working either way.

[Payment provider] handles checkout. Your license file arrives by email
within [time].

[Refund terms.]

### Questions

**Does my traffic go anywhere?** Not with a local model. With a cloud
provider, the agents send endpoint summaries and request samples with
secrets already redacted, after you confirm.

**Is it legal to use?** Only on systems you are authorised to test. HuntKit
checks your scope, but you define it.

**Can I try it first?** HuntKit Standard is free on GitHub. [Trial terms,
if any.]

**Support:** [support address]
