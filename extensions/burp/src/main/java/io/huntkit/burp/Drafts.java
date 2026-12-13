package io.huntkit.burp;

import java.net.URI;
import java.util.HashSet;
import java.util.Set;

/**
 * Pulls approved Repeater drafts from the bridge, one at a time.
 *
 * <p>Each draft is handed to a {@link Sink} (Burp Repeater in the extension)
 * and acknowledged only after the sink took it, so a draft that failed to
 * open stays approved and comes back on the next fetch. Nothing here sends a
 * request to a target; the operator does that from Repeater.
 */
final class Drafts {
    /** Where a fetched draft goes. */
    interface Sink {
        void open(String host, int port, boolean secure, String raw, String name) throws Exception;
    }

    /** At most this many drafts per fetch, so a stuck bridge cannot loop forever. */
    static final int MAX_PER_FETCH = 50;

    private final BridgeClient client;
    private final Sink sink;

    Drafts(BridgeClient client, Sink sink) {
        this.client = client;
        this.sink = sink;
    }

    /** Fetch every approved draft; returns how many were opened. */
    int fetchAll() throws Exception {
        Set<String> seen = new HashSet<>();
        int opened = 0;
        while (opened < MAX_PER_FETCH) {
            String body = client.nextDraft();
            String id = Json.stringField(body, "id");
            if (id == null || !seen.add(id)) {
                break;
            }
            URI uri = URI.create(Json.stringField(body, "url"));
            boolean secure = "https".equalsIgnoreCase(uri.getScheme());
            int port = uri.getPort() != -1 ? uri.getPort() : (secure ? 443 : 80);
            String title = Json.stringField(body, "title");
            String name = "HK " + (title == null || title.isBlank() ? id : title);
            if (name.length() > 40) {
                name = name.substring(0, 40);
            }
            sink.open(uri.getHost(), port, secure, Json.stringField(body, "raw"), name);
            client.ackDraft(id);
            opened++;
        }
        return opened;
    }
}
