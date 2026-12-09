package io.huntkit.burp;

import java.util.Base64;

/** One captured request/response pair, already reduced to what the bridge accepts. */
record Capture(String url, String method, byte[] request, byte[] response, int status) {

    /** Responses past this size are cut; the engine only needs headers and a sample. */
    static final int MAX_RESPONSE = 1024 * 1024;

    static Capture of(String url, String method, byte[] request, byte[] response, int status) {
        byte[] resp = response;
        if (resp != null && resp.length > MAX_RESPONSE) {
            resp = java.util.Arrays.copyOf(resp, MAX_RESPONSE);
        }
        return new Capture(url, method, request, resp, status);
    }

    String toJson() {
        Base64.Encoder b64 = Base64.getEncoder();
        StringBuilder sb = new StringBuilder(256)
                .append("{\"url\":").append(Json.quote(url))
                .append(",\"method\":").append(Json.quote(method == null ? "" : method))
                .append(",\"request\":\"").append(b64.encodeToString(request)).append('"');
        if (response != null && response.length > 0) {
            sb.append(",\"response\":\"").append(b64.encodeToString(response)).append('"');
        }
        if (status > 0) {
            sb.append(",\"status\":").append(status);
        }
        return sb.append('}').toString();
    }
}
