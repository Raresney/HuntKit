package io.huntkit.burp;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;

/** Reads the bridge.json that `huntkit godmode bridge serve` writes. */
record SessionFile(String url, String token, String program) {

    static Path defaultPath() {
        String home = System.getenv("HUNTKIT_CONFIG_HOME");
        Path dir = home != null && !home.isBlank()
                ? Path.of(home.replaceFirst("^~", System.getProperty("user.home")))
                : Path.of(System.getProperty("user.home"), ".config", "huntkit");
        return dir.resolve("bridge.json");
    }

    static SessionFile load(Path path) throws IOException {
        String json = Files.readString(path, StandardCharsets.UTF_8);
        String url = Json.stringField(json, "url");
        String token = Json.stringField(json, "token");
        String program = Json.stringField(json, "program");
        if (url == null || token == null) {
            throw new IOException("session file has no url or token: " + path);
        }
        return new SessionFile(url, token, program == null ? "" : program);
    }
}
