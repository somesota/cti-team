# Ghidra is a project of the National Security Agency (Apache-2.0): https://github.com/NationalSecurityAgency/ghidra
# GhidrAssistMCP is a project of symgraph (MIT): https://github.com/symgraph/GhidrAssistMCP
# This file is only cti-team's recipe to run them headless in a hardened container. Neither is in this
# repository: the build downloads the two official release archives below and checks their SHA-256.
# `cti-team ghidra build --ghidra DIR --extension DIR` builds from local folders instead: the named
# contexts "ghidra" and "extension" then replace the two stages of the same name, and nothing is downloaded.
# Ghidra 12.2 needs Java 25 (`application.java.min` in its Ghidra/application.properties).
# An older Ghidra needs an older JDK: build with --build-arg JDK_IMAGE=eclipse-temurin:21-jdk-noble.
ARG JDK_IMAGE=eclipse-temurin:25-jdk-noble

FROM ${JDK_IMAGE} AS download
# The pinned releases. An upgrade changes the four values together (and `tested_with` in profile.toml).
ARG GHIDRA_URL=https://github.com/NationalSecurityAgency/ghidra/releases/download/Ghidra_12.2_build/ghidra_12.2_PUBLIC_20261016.zip
ARG GHIDRA_SHA256=2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67
ARG EXTENSION_URL=https://github.com/symgraph/GhidrAssistMCP/releases/download/3.1.0/ghidra_12.2_PUBLIC_20261118_GhidrAssistMCP-3.1.0.zip
ARG EXTENSION_SHA256=d2ac80e0e9af39cb567560f3f8bf7185eb623f1488056e595166b91136b69dc8
ADD --checksum=sha256:${GHIDRA_SHA256} ${GHIDRA_URL} /tmp/ghidra.zip
ADD --checksum=sha256:${EXTENSION_SHA256} ${EXTENSION_URL} /tmp/extension.zip
# Each archive holds one top folder: it becomes /out/ghidra and /out/extension.
RUN apt-get update && apt-get install -y --no-install-recommends unzip && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /tmp/g /tmp/e /out \
    && unzip -q /tmp/ghidra.zip -d /tmp/g && mv /tmp/g/* /out/ghidra \
    && unzip -q /tmp/extension.zip -d /tmp/e && mv /tmp/e/* /out/extension \
    && test -f /out/ghidra/support/analyzeHeadless && test -f /out/extension/extension.properties

FROM scratch AS ghidra
COPY --from=download /out/ghidra/ /
FROM scratch AS extension
COPY --from=download /out/extension/ /

FROM ${JDK_IMAGE}

# The JDK (not a JRE): Ghidra compiles the one-line launcher script of the extension at start.
COPY --from=ghidra / /ghidra/
# An extension under Ghidra/Extensions/ of the installation is loaded without any user profile.
COPY --from=extension / /ghidra/Ghidra/Extensions/GhidrAssistMCP/
COPY entrypoint.sh /entrypoint.sh
# The Ghidra folder keeps the modes of the release archive (readable by all). Only the small
# extension folder is re-moded, since Ghidra installs it private to its user.
RUN chmod 0555 /entrypoint.sh \
    && chmod -R a+rX /ghidra/Ghidra/Extensions/GhidrAssistMCP \
    && mkdir -p /projects /sample /home/ghidra

# No fixed user: `cti-team ghidra open` runs the container as the analyst (uid:gid), so the projects
# folder of the workspace stays theirs and the 0440 sample copy is readable. HOME is a tmpfs.
ENV HOME=/home/ghidra GHIDRA_INSTALL_DIR=/ghidra
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=30m --retries=3 \
    CMD bash -c 'exec 3<>/dev/tcp/127.0.0.1/8080' || exit 1
ENTRYPOINT ["/entrypoint.sh"]
