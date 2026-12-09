plugins {
    java
}

group = "io.huntkit"
version = "0.1.0"

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(17))
    }
}

repositories {
    mavenCentral()
}

dependencies {
    // Burp supplies the API at runtime, so it is not bundled into the jar.
    compileOnly("net.portswigger.burp.extensions:montoya-api:2023.12.1")
}

tasks.jar {
    archiveBaseName.set("huntkit-burp")
}
