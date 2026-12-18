# Lootless runtime image. The app and the sandbox host share this image; roles are split by command and compose settings.
# Base images are pinned by digest, not tag (tags can be moved).

# Sandbox launcher: a seccomp filter that denies socket() to sandbox processes (deploy/sandbox/nosocket.c)
FROM debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS launcher
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev && rm -rf /var/lib/apt/lists/*
COPY deploy/sandbox/nosocket.c /src/nosocket.c
RUN gcc -O2 -Wall -Werror -static -o /lootless-nosocket /src/nosocket.c

FROM node:24.24.0-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8

WORKDIR /app
# Code is owned by root → the runtime user (node) can only read it. Prevents web shell installation and code tampering.
COPY --chown=root:root . /app
COPY --from=launcher --chown=root:root --chmod=755 /lootless-nosocket /usr/local/bin/lootless-nosocket
# Sandbox host socket directory (the shared volume inherits this ownership)
RUN mkdir -p /run/lootless && chown node:node /run/lootless

USER node
ENV NODE_ENV=production
