# Manual release test: Burp and the full flow

Run this before shipping a build. It covers what the automated tests cannot:
the extension inside a real Burp, a real model, and a browser. Use a target
you are authorised to test, such as a local lab (OWASP Juice Shop, DVWA) or
an in-scope bug bounty asset.

Install from the bundle, not from the repository, so the test covers what a
buyer gets. Tick each box; anything that fails is a release blocker unless it
is written down as a known issue.

## 0. Setup

- [ ] `python scripts/godmode/build_release.py --dev` finishes and prints
      checksums for the wheel and the jar.
- [ ] Fresh virtual environment, `pip install` of the wheel from the bundle.
- [ ] `huntkit godmode status` shows God Mode, core compatible, no license.
- [ ] A paid command (`huntkit godmode traffic endpoints`) refuses with a
      license message.
- [ ] Issue a short test license (`--days 2`), then
      `huntkit godmode license activate` it. `license status` shows it valid.
- [ ] `huntkit godmode doctor` has no failing check.
- [ ] `huntkit init lab -s "<lab host>"` creates the workspace.

## 1. Extension and bridge

- [ ] Burp loads `huntkit-burp-<version>.jar` with no error in the
      extension's Errors tab. A HuntKit tab appears.
- [ ] `huntkit godmode bridge serve -p lab` starts and prints its session.
- [ ] Load session in the HuntKit tab connects.
- [ ] Stop the bridge, click Load session again: the tab reports it cannot
      connect, and Burp keeps working.
- [ ] Restart the bridge and connect again.

## 2. Traffic in

- [ ] Browse the lab through Burp's proxy for a few minutes, logged in.
- [ ] Right-click a few requests in Proxy history, Send to HuntKit. The
      bridge logs them.
- [ ] Add the target in Target > Scope. Tick "Forward in-scope proxy traffic
      as it happens", browse more, and check new requests arrive. With the
      scope empty the counter reads "out of scope" and nothing is sent.
- [ ] Browse a host outside the workspace scope. Nothing from it is stored.
- [ ] `huntkit godmode traffic endpoints -p lab` lists templated endpoints.
- [ ] `huntkit godmode traffic params -p lab` lists parameters with bug
      classes.
- [ ] Open a stored exchange file in the workspace: `Cookie` and
      `Authorization` values read `[REDACTED]`.

## 3. Agents and drafts

- [ ] `huntkit godmode agents run -p lab --provider ollama --model qwen2.5:7b --drafts`
      finishes with hypotheses and at least one draft. Note the time.
- [ ] `huntkit godmode drafts list -p lab` shows them as proposed.
- [ ] `drafts show` on one: the path is a real path, the base exchange
      exists, and an unsafe method carries the warning.
- [ ] Approve one draft, reject another.
- [ ] Fetch drafts in the HuntKit tab. Only the approved one opens, in its
      own Repeater tab, not sent.
- [ ] Redacted headers still read `[REDACTED]` in Repeater. Fill them in
      and send the request yourself.
- [ ] Fetch drafts again: nothing new arrives.

## 4. Evidence

- [ ] `huntkit godmode evidence new --draft DR-... -p lab` opens a finding.
- [ ] Right-click the original request and the Repeater response, choose
      Send to HuntKit as evidence, and pick the finding (baseline, then test).
- [ ] `evidence show HK-0001 -p lab` lists the request and response with
      their hashes.
- [ ] `evidence verdict HK-0001 confirmed -i "<text only the test response has>"`
      is accepted. A made-up indicator is refused or leaves the finding below
      Confirmed.
- [ ] `huntkit godmode agents plan HK-0001 -p lab` writes a test plan.
- [ ] `evidence verify HK-0001 -p lab` reports every file intact.
- [ ] `evidence timeline HK-0001 -p lab` shows the draft review, the
      delivery and the verdict.

## 5. Graph and dashboard

- [ ] `huntkit godmode graph paths -p lab` lists paths with a next step.
- [ ] `huntkit godmode graph export -f mermaid -o graph.mmd -p lab` produces
      a file a Mermaid viewer opens (`-f dot` for Graphviz).
- [ ] `huntkit godmode dashboard -p lab` opens the browser and signs in.
- [ ] Every page loads: Overview, Attack paths, Graph, Findings, Traffic,
      Agents, and a finding's own page.
- [ ] Approve a draft from the Agents page, set a plan step to done, record
      a refuted verdict. Each one shows in the CLI afterwards.
- [ ] The dashboard URL without the login link gives no data.
- [ ] Ctrl+C stops the dashboard cleanly.

## 6. Policy

- [ ] Add `engagement.yaml` with `permissions: deny: [draft.review]`.
      Approving a draft is refused from both the CLI and the dashboard.
- [ ] `audit.jsonl` holds a decision for every step above, and no request
      was sent by HuntKit itself.
- [ ] Remove the test license with `license deactivate`. Paid commands
      refuse again.

## Notes

Write down the Burp edition and version, the OS, the model and its run time,
and anything that felt slow or confusing. Those notes become the known-issues
list and the first round of fixes.
