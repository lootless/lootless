# Lootless runtime image. The app and the sandbox host share this image; roles are split by command and compose settings.
# Base images are pinned by digest, not tag (tags can be moved).

# Sandbox launcher: a seccomp filter that denies socket() to sandbox processes (deploy/sandbox/nosocket.c)
FROM debian@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e AS launcher
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev && rm -rf /var/lib/apt/lists/*
COPY deploy/sandbox/nosocket.c /src/nosocket.c
RUN gcc -O2 -Wall -Werror -static -o /lootless-nosocket /src/nosocket.c

# Dependencies: installed from the lockfile, production only (no lockfile, as in the Lootless repository: none)
FROM node:24.24.0-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS deps
WORKDIR /app
COPY package.json package-lock.json* pnpm-lock.yaml* yarn.lock* bun.lock* ./
# npm only: another lockfile would leave node_modules silently empty, so the build stops instead. Workspaces need their
# package.json files copied here too. A private registry token comes in as a build secret, never as a file in the image:
#   docker build --secret id=npmrc,src=$HOME/.npmrc ...
# While the token is there, no package runs code (--ignore-scripts); their install scripts run in the next step, without it.
RUN --mount=type=secret,id=npmrc,target=/root/.npmrc,required=false \
    if [ -f pnpm-lock.yaml ] || [ -f yarn.lock ] || [ -f bun.lock ]; then echo "this stage installs with npm (package-lock.json); adapt it for your package manager" >&2; exit 1; fi && \
    mkdir -p node_modules && if [ -f package-lock.json ]; then npm ci --omit=dev --ignore-scripts --no-audit --no-fund; fi
# Native addons are built or downloaded here. Remove this line if no dependency needs an install script.
RUN if [ -f package-lock.json ]; then npm rebuild --no-audit --no-fund; fi

FROM node:24.24.0-bookworm-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8

WORKDIR /app
# Code is owned by root → the runtime user (node) can only read it. Prevents web shell installation and code tampering.
COPY --chown=root:root . /app
COPY --from=deps --chown=root:root /app/node_modules /app/node_modules
COPY --from=launcher --chown=root:root --chmod=755 /lootless-nosocket /usr/local/bin/lootless-nosocket
# Directories the runtime user writes: sockets (sandbox host, key server) and app data. Named volumes mounted there
# inherit this ownership; without it they are created root-owned and unwritable for node.
RUN mkdir -p /run/lootless /run/keyd /data && chown node:node /run/lootless /run/keyd /data

USER node
ENV NODE_ENV=production
