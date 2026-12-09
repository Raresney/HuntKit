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
     workspace scope on top.

5. Read the results with `huntkit godmode traffic endpoints -p acme` and
   `huntkit godmode traffic params -p acme`.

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
  16 MiB per body and 500 items per batch. The extension cuts responses at
  1 MiB.
