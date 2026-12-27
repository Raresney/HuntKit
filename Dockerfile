# HuntKit — the whole recon toolchain, baked.
#
# The external tools HuntKit drives are Linux-native (ProjectDiscovery's Go
# stack, gowitness + chromium, nmap, …), which is why a bare Windows/macOS box
# can't run them. This image carries them all, so `docker run` works anywhere
# Docker does — no apt, no `go install`, no PATH wrangling.
#
#   docker build -t huntkit .
#   docker run --rm huntkit doctor
#
# Engagement data lives in the /data volume (HUNTKIT_HOME); mount a host dir to
# keep workspaces between runs. naabu's SYN scan needs raw sockets:
#
#   docker run --rm -v "$PWD/hk-data:/data" \
#       --cap-add=NET_ADMIN --cap-add=NET_RAW \
#       huntkit recon acme.com -p acme
#
# Authorised testing only.

# --------------------------------------------------------------------------
# stage 1 — build the Go toolchain (and grab findomain's release binary)
# --------------------------------------------------------------------------
# The ProjectDiscovery tools track the Go release closely — subfinder already
# needs >= 1.26. Pin a floor that satisfies them and keep GOTOOLCHAIN=auto so a
# tool demanding an even newer Go pulls that toolchain itself instead of failing
# the build (the official image otherwise pins GOTOOLCHAIN=local).
FROM golang:1.27-bookworm AS builder

# libpcap-dev: naabu links against it (cgo). unzip: findomain release asset.
RUN apt-get update \
    && apt-get install -y --no-install-recommends libpcap-dev unzip ca-certificates \
    && rm -rf /var/lib/apt/lists/*

ENV GOBIN=/go/bin
ENV GOTOOLCHAIN=auto
# Versions are pinned for reproducible, supply-chain-auditable builds: an
# unpinned @latest would silently absorb whatever upstream ships. Bump these
# deliberately. gowitness is left floating because it tracks chromium closely;
# pin it too once a known-good pair is chosen.
# One tool per layer would bloat the cache; a single RUN keeps the image lean
# and still fails the build loudly if any tool stops building.
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@v2.17.0 \
    && go install github.com/projectdiscovery/dnsx/cmd/dnsx@v1.3.1 \
    && go install github.com/projectdiscovery/httpx/cmd/httpx@v1.13.1 \
    && go install github.com/projectdiscovery/naabu/v2/cmd/naabu@v2.8.0 \
    && go install github.com/projectdiscovery/katana/cmd/katana@v1.9.0 \
    && go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@v3.11.1 \
    && go install github.com/projectdiscovery/chaos-client/cmd/chaos@v0.5.2 \
    && go install github.com/ffuf/ffuf/v2@v2.3.0 \
    && go install github.com/hahwul/dalfox/v2@v2.13.2 \
    && go install github.com/tomnomnom/assetfinder@v0.1.1 \
    && go install github.com/lc/gau/v2/cmd/gau@v2.2.4 \
    && go install github.com/tomnomnom/waybackurls@v0.1.0 \
    && go install github.com/hakluke/hakrawler@v1.0 \
    && go install github.com/sensepost/gowitness@latest \
    && go install github.com/owasp-amass/amass/v4/...@v4.2.0

# findomain ships a prebuilt Linux binary — cheaper than compiling. Pinned to a
# release tag so the asset can't change under us; verify the checksum against
# the upstream release when bumping.
ARG FINDOMAIN_VERSION=11.0.0
RUN curl -sSL -o /tmp/findomain.zip \
        "https://github.com/findomain/findomain/releases/download/${FINDOMAIN_VERSION}/findomain-linux.zip" \
    && unzip -o /tmp/findomain.zip -d /go/bin \
    && chmod +x /go/bin/findomain \
    && rm /tmp/findomain.zip

# --------------------------------------------------------------------------
# stage 2 — slim runtime: chromium + the apt-native tools + HuntKit
# --------------------------------------------------------------------------
FROM debian:bookworm-slim

# nmap/whatweb: apt-native. chromium: gowitness screenshots. libpcap0.8:
# naabu's runtime dep. python3 + pip: HuntKit itself. arjun (pip) is the one
# Python-native tool in the stack.
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        nmap whatweb chromium \
        python3 python3-pip \
        libpcap0.8 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Go tools + findomain from the builder, onto PATH in one dir.
COPY --from=builder /go/bin/ /usr/local/bin/

WORKDIR /opt/huntkit
COPY . .

# PEP 668 marks the system env "externally managed"; inside a container the
# system env IS the environment, so installing into it is correct.
RUN pip install --no-cache-dir --break-system-packages -e . \
    && pip install --no-cache-dir --break-system-packages arjun

# Run as an unprivileged user, not root. Raw-socket scans (naabu SYN) then need
# the caps to be granted to this user (e.g. `docker run --user root
# --cap-add=NET_RAW ...`); without them naabu falls back to a connect scan, and
# chromium headless (gowitness) is happier non-root anyway.
RUN groupadd -r huntkit \
    && useradd -r -g huntkit -m -d /home/huntkit huntkit \
    && mkdir -p /data \
    && chown -R huntkit:huntkit /data /opt/huntkit

# gowitness drives headless chromium; point it at the apt binary.
ENV HUNTKIT_HOME=/data
ENV GOWITNESS_CHROME_PATH=/usr/bin/chromium
ENV HOME=/home/huntkit
VOLUME /data

USER huntkit

# nuclei is useless without templates; fetch them at build so first run is hot.
# Run as the runtime user so the templates land in its HOME.
RUN nuclei -update-templates >/dev/null 2>&1 || true

ENTRYPOINT ["huntkit"]
CMD ["doctor"]
