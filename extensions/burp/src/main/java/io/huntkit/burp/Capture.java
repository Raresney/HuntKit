package io.huntkit.burp;

import java.util.Base64;

/** One captured request/response pair, already reduced to what the bridge accepts. */
record Capture(String url, String method, byte[] request, byte[] response, int status) {

    /** Messages past this size are cut; the engine keeps headers and a sample of the body. */
    static final int MAX_RESPONSE = 1024 * 1024;
    static final int MAX_REQUEST = 1024 * 1024;

    static Capture of(String url, String method, byte[] request, byte[] response, int status) {
        byte[] req = request;
        if (req != null && req.length > MAX_REQUEST) {
            req = java.util.Arrays.copyOf(req, MAX_REQUEST);
        }
        byte[] resp = response;
        if (resp != null && resp.length > MAX_RESPONSE) {
            resp = java.util.Arrays.copyOf(resp, MAX_RESPONSE);
        }
        return new Capture(url, method, req, resp, status);
    }

    /** About how many bytes this capture adds to a JSON batch (base64 grows by a third). */
    long encodedSize() {
        long raw = (long) request.length + (response == null ? 0 : response.length);
        return raw / 3 * 4 + 8 + url.length() * 2L + 64;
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
