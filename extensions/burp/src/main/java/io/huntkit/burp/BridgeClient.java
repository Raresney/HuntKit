package io.huntkit.burp;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Set;

/** Talks to the HuntKit bridge. Refuses any address that is not loopback. */
final class BridgeClient {
    private static final Set<String> LOOPBACK = Set.of("127.0.0.1", "localhost", "[::1]", "::1");

    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(3))
            .followRedirects(HttpClient.Redirect.NEVER)
            .proxy(HttpClient.Builder.NO_PROXY)
            .build();
    private volatile URI base;
    private volatile String token;

    /** Point the client at a bridge; throws if the URL is not a loopback http URL. */
    void configure(String url, String newToken) {
        URI uri = URI.create(url.trim().replaceAll("/+$", ""));
        if (!"http".equals(uri.getScheme()) || uri.getHost() == null
                || !LOOPBACK.contains(uri.getHost().toLowerCase())) {
            throw new IllegalArgumentException("bridge URL must be http://127.0.0.1:<port>");
        }
        if (newToken == null || newToken.isBlank()) {
            throw new IllegalArgumentException("bridge token is empty");
        }
        this.base = uri;
        this.token = newToken.trim();
    }

    boolean configured() {
        return base != null && token != null;
    }

    /** GET /v1/session: returns the JSON body, or throws with the bridge's error. */
    String session() throws IOException, InterruptedException {
        HttpRequest req = request("/v1/session").GET().build();
        return check(http.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)));
    }

    /** POST /v1/exchanges with one batch; returns the JSON summary. */
    String send(List<Capture> batch) throws IOException, InterruptedException {
        StringBuilder body = new StringBuilder("{\"items\":[");
        for (int i = 0; i < batch.size(); i++) {
            if (i > 0) {
                body.append(',');
            }
            body.append(batch.get(i).toJson());
        }
        body.append("]}");
        HttpRequest req = request("/v1/exchanges")
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body.toString(), StandardCharsets.UTF_8))
                .build();
        return check(http.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)));
    }

    /** GET /v1/drafts/next: the next approved draft, or {"id": null}. */
    String nextDraft() throws IOException, InterruptedException {
        HttpRequest req = request("/v1/drafts/next").GET().build();
        return check(http.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)));
    }

    /** POST /v1/drafts/ack: the draft is open in Repeater, mark it delivered. */
    void ackDraft(String id) throws IOException, InterruptedException {
        HttpRequest req = request("/v1/drafts/ack")
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(
                        "{\"id\":" + Json.quote(id) + "}", StandardCharsets.UTF_8))
                .build();
        check(http.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)));
    }

    /** GET /v1/findings: findings that can take evidence, as tab-separated lines. */
    String findings() throws IOException, InterruptedException {
        HttpRequest req = request("/v1/findings").GET().build();
        return check(http.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)));
    }

    /** POST /v1/evidence: store the pairs as evidence for a finding. */
    String sendEvidence(String finding, String kind, String note, List<Capture> items)
            throws IOException, InterruptedException {
        StringBuilder body = new StringBuilder("{\"finding\":").append(Json.quote(finding))
                .append(",\"kind\":").append(Json.quote(kind))
                .append(",\"note\":").append(Json.quote(note == null ? "" : note))
                .append(",\"items\":[");
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) {
                body.append(',');
            }
            body.append(items.get(i).toJson());
        }
        body.append("]}");
        HttpRequest req = request("/v1/evidence")
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body.toString(), StandardCharsets.UTF_8))
                .build();
        return check(http.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8)));
    }

    private HttpRequest.Builder request(String path) {
        if (!configured()) {
            throw new IllegalStateException("bridge not configured: load the session first");
        }
        return HttpRequest.newBuilder(base.resolve(path))
                .timeout(Duration.ofSeconds(15))
                .header("Authorization", "Bearer " + token);
    }

    private static String check(HttpResponse<String> resp) throws IOException {
        if (resp.statusCode() != 200) {
            String err = Json.stringField(resp.body(), "error");
            throw new IOException("bridge answered " + resp.statusCode()
                    + (err != null ? ": " + err : ""));
        }
        return resp.body();
    }
}
