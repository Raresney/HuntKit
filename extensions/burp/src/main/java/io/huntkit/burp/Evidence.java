package io.huntkit.burp;

import java.util.ArrayList;
import java.util.List;

/**
 * Sends request/response pairs the operator picked in Burp to a HuntKit
 * finding as evidence. The bridge redacts them before anything is stored.
 */
final class Evidence {
    /** Evidence kinds, in the order the dialog offers them. */
    static final List<String> KINDS = List.of("test", "baseline", "observation");

    /** One finding that can take evidence, as the bridge lists it. */
    record Finding(String id, String host, String confidence, String title) {
        @Override
        public String toString() {
            return id + "  " + host + "  [" + confidence + "]  " + title;
        }
    }

    private final BridgeClient client;

    Evidence(BridgeClient client) {
        this.client = client;
    }

    /** The open findings, newest last. */
    List<Finding> findings() throws Exception {
        return parse(Json.stringField(client.findings(), "findings"));
    }

    /** Store the pairs; returns a one-line summary for the operator. */
    String send(String finding, String kind, String note, List<Capture> items) throws Exception {
        String body = client.sendEvidence(finding, kind, note, items);
        long added = Json.intField(body, "added");
        long duplicates = Json.intField(body, "duplicates");
        long refused = Json.intField(body, "refused");
        StringBuilder sb = new StringBuilder()
                .append(finding).append(": ").append(added).append(" stored");
        if (duplicates > 0) {
            sb.append(", ").append(duplicates).append(" already stored");
        }
        if (refused > 0) {
            sb.append(", ").append(refused).append(" refused (").append(Json.stringField(body, "errors")).append(')');
        }
        return sb.append(". Confidence: ").append(Json.stringField(body, "confidence")).toString();
    }

    /** Parse the tab-separated finding lines the bridge sends. */
    static List<Finding> parse(String lines) {
        List<Finding> out = new ArrayList<>();
        if (lines == null || lines.isBlank()) {
            return out;
        }
        for (String line : lines.split("\n")) {
            String[] f = line.split("\t", 4);
            if (f.length == 4) {
                out.add(new Finding(f[0], f[1], f[2], f[3]));
            }
        }
        return out;
    }

    /** Index of the newest finding for {@code host}, or the newest finding, or -1. */
    static int preferred(List<Finding> findings, String host) {
        for (int i = findings.size() - 1; i >= 0; i--) {
            if (findings.get(i).host().equalsIgnoreCase(host)) {
                return i;
            }
        }
        return findings.size() - 1;
    }
}
