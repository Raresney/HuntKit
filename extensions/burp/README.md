# HuntKit for Burp

This Burp Suite extension, built on the Montoya API, sends captured traffic to
a HuntKit God Mode workspace. Each request and response goes through the same
redaction, scope check and endpoint inventory as `huntkit godmode traffic
import`. The extension only forwards what Burp already captured. It never
sends a request to a target.

It works in Burp Community and Professional.

## Build

The extension needs JDK 17 or newer. With Gradle installed:

```bash
cd extensions/burp
gradle jar        # writes build/libs/huntkit-burp-0.1.0.jar
```

Without Gradle, download `montoya-api-2023.12.1.jar` from Maven Central
(`net.portswigger.burp.extensions:montoya-api`) and compile by hand:

```bash
cd extensions/burp
javac --release 17 -cp montoya-api-2023.12.1.jar -d build/classes \
    $(find src/main/java -name '*.java')
jar cf huntkit-burp.jar -C build/classes .
```

Load the jar in Burp under Extensions → Installed → Add, with type Java.

## Use

1. Give the workspace a scope. The bridge refuses to start without one,
   because it receives everything Burp proxies:

   ```bash
   huntkit init acme -s "*.acme.com"
   ```

2. Start the bridge. It needs a God Mode license that grants `burp_bridge`:

   ```bash
   huntkit godmode bridge serve -p acme
   ```

3. In Burp, open the HuntKit tab and click Load session. The extension reads
   the URL and token from the `bridge.json` session file that the bridge
   writes. Its default location is `~/.config/huntkit`, or
   `$HUNTKIT_CONFIG_HOME` if you set it.

4. Send traffic to HuntKit in either way:
   - Right-click any requests (proxy history, site map, Repeater) and choose
     Send to HuntKit.
   - Tick "Forward in-scope proxy traffic as it happens". This forwards only
     requests inside Burp's own target scope, and HuntKit then applies the
     workspace scope on top. Add the target in Target > Scope first: with an
     empty scope nothing matches, and the counter line shows the skipped
     requests as "out of scope".

5. Read the results with `huntkit godmode traffic endpoints -p acme` and
   `huntkit godmode traffic params -p acme`.

6. Optional: let the agents propose Repeater drafts, then review them.

   ```bash
   huntkit godmode agents run -p acme --drafts
   huntkit godmode drafts list -p acme
   huntkit godmode drafts show DR-xxxxxxxxxx -p acme
   huntkit godmode drafts approve DR-xxxxxxxxxx -p acme
   ```

   In the HuntKit tab, click Fetch drafts. Each approved draft opens in its
   own Repeater tab, named after the draft. The extension does not send it.
   Headers that were redacted at import still read `[REDACTED]`, so put your
   session values in before you send.

7. Optional: keep what you sent as evidence. Open a finding first:

   ```bash
   huntkit godmode evidence new --draft DR-xxxxxxxxxx -p acme
   ```

   Then, in Repeater or in Proxy history, right-click a request that has a
   response and choose Send to HuntKit as evidence. Pick the finding (the
   newest one for that host is preselected), the kind (`test`, `baseline` or
   `observation`) and an optional note. Do it once for the original request as
   `baseline` and once for your test as `test`. The dialog answers with the
   finding's confidence after the add.

   Without the bridge, save the items from Burp (Save item) and add the files:

   ```bash
   huntkit godmode evidence add HK-0001 original.xml --kind baseline -p acme
   huntkit godmode evidence add HK-0001 test.xml --kind test -p acme
   huntkit godmode evidence show HK-0001 -p acme
   ```

   Either way, everything is redacted before it is stored, response bodies
   included, and evidence must come from the finding's host.
   `huntkit godmode evidence criteria` lists what each confidence level needs.

## Protocol

The bridge listens on loopback only. Every call carries
`Authorization: Bearer <token>`. The bridge also rejects any request whose
`Host` header is not the loopback address and port, and any request that
carries an `Origin` header, so a web page in a browser cannot reach it.

- `GET /v1/session` returns the program, its scope, the limits and the
  counters.
- `POST /v1/exchanges` takes
  `{"items": [{"url", "method", "request", "response", "status"}]}`, where
  `request` and `response` are base64 raw HTTP messages. The limits are
  16 MiB per body and 500 items per batch, and a client that stops sending
  its body is cut off after 30 seconds. The extension cuts requests and
  responses at 1 MiB each and keeps a batch under 8 MiB.
- `GET /v1/drafts/next` returns the oldest approved draft whose host is still
  in scope, as `{"id", "title", "url", "method", "unsafe", "raw"}`, or
  `{"id": null}` when none is waiting. `raw` is the HTTP/1.1 request text.
- `POST /v1/drafts/ack` takes `{"id": "<draft id>"}` once the draft is open in
  Repeater and marks it delivered. A draft that was never acknowledged stays
  approved and comes back on the next fetch.
- `GET /v1/findings` returns `{"count", "findings"}`, where `findings` is one
  line per finding that is not refuted, with id, host, confidence and title
  separated by tabs.
- `POST /v1/evidence` takes `{"finding", "kind", "note", "items": [...]}`,
  with items shaped as for `/v1/exchanges`, and returns `{"finding", "added",
  "ids", "duplicates", "refused", "errors", "confidence"}`. A malformed body
  gets 400, an unknown finding or kind gets 409. Both evidence routes answer
  403 when the license does not include `evidence_engine`.
